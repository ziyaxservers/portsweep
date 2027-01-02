import asyncio
import errno
import json
import csv
import shutil
import signal
import socket
import ssl
import subprocess
import time

import pytest

import portsweep as ps


# --- parse_ports -----------------------------------------------------------

def test_parse_ports_top_is_nonempty():
    assert ps.parse_ports("top") == list(ps.TOP_PORTS)


def test_parse_ports_all_covers_full_range():
    ports = ps.parse_ports("all")
    assert ports[0] == 1 and ports[-1] == 65535 and len(ports) == 65535


def test_parse_ports_list_and_range_sorted_deduped():
    assert ps.parse_ports("80,22,22,100-102") == [22, 80, 100, 101, 102]


def test_parse_ports_reversed_range_is_normalised():
    assert ps.parse_ports("102-100") == [100, 101, 102]


@pytest.mark.parametrize("spec", ["0", "70000", "-1,80"])
def test_parse_ports_rejects_out_of_range(spec):
    with pytest.raises(ValueError):
        ps.parse_ports(spec)


# --- expand_targets --------------------------------------------------------

def test_expand_targets_passes_through_hostnames():
    assert ps.expand_targets(["example.com"]) == ["example.com"]


def test_expand_targets_expands_cidr():
    hosts = ps.expand_targets(["10.0.0.0/30"])
    assert hosts == ["10.0.0.1", "10.0.0.2"]


def test_expand_targets_dedupes():
    hosts = ps.expand_targets(["10.0.0.1", "10.0.0.0/30"])
    assert hosts.count("10.0.0.1") == 1


def test_expand_targets_respects_exclude():
    hosts = ps.expand_targets(["10.0.0.0/29"], exclude=["10.0.0.1"])
    assert "10.0.0.1" not in hosts and "10.0.0.2" in hosts


def test_expand_targets_exclude_cidr():
    hosts = ps.expand_targets(["10.0.0.0/28"], exclude=["10.0.0.0/29"])
    assert all(not h.startswith("10.0.0.") or int(h.split(".")[-1]) >= 8 for h in hosts)


def test_expand_targets_rejects_oversized_cidr():
    with pytest.raises(ValueError):
        ps.expand_targets(["10.0.0.0/8"], limit=1024)


def test_expand_targets_bad_exclude_raises():
    with pytest.raises(ValueError):
        ps.expand_targets(["10.0.0.1"], exclude=["not-a-cidr"])


# --- read_targets_file -----------------------------------------------------

def test_read_targets_file(tmp_path):
    f = tmp_path / "t.txt"
    f.write_text("10.0.0.1\n# a comment\n\nexample.com  # trailing\n", encoding="utf-8")
    assert ps.read_targets_file(str(f)) == ["10.0.0.1", "example.com"]


# --- write_output ----------------------------------------------------------

def _sample():
    r = ps.HostResult("h", "1.2.3.4")
    r.open_ports = [{"port": 80, "service": "http", "banner": "nginx"}]
    return [r]


def test_write_output_json(tmp_path):
    p = tmp_path / "out.json"
    ps.write_output(_sample(), str(p))
    data = json.loads(p.read_text(encoding="utf-8"))
    assert data[0]["ip"] == "1.2.3.4" and data[0]["open_ports"][0]["port"] == 80


def test_write_output_csv(tmp_path):
    p = tmp_path / "out.csv"
    ps.write_output(_sample(), str(p))
    rows = list(csv.reader(p.read_text(encoding="utf-8").splitlines()))
    assert rows[0] == ["host", "ip", "port", "service", "banner"]
    assert rows[1] == ["h", "1.2.3.4", "80", "http", "nginx"]


def test_write_output_rejects_unknown_extension(tmp_path):
    with pytest.raises(ValueError):
        ps.write_output(_sample(), str(tmp_path / "out.txt"))


@pytest.mark.parametrize("name", ["out.txt", "missing-dir/out.json"])
def test_main_rejects_unwritable_output_before_scanning(monkeypatch, tmp_path, name):
    async def no_scan(*a, **k):
        raise AssertionError("scanned before checking the output file")
    monkeypatch.setattr(ps, "scan_hosts", no_scan)
    with pytest.raises(SystemExit) as e:
        ps.main(["10.0.0.1", "-p", "80", "-o", str(tmp_path / name)])
    assert e.value.code == 2


def test_check_output_keeps_existing_contents(tmp_path):
    p = tmp_path / "out.json"
    p.write_text("[]", encoding="utf-8")
    ps.check_output(str(p))
    assert p.read_text(encoding="utf-8") == "[]"


def test_ctrl_c_saves_partial_results(monkeypatch, capsys, tmp_path):
    async def fake_probe(ip, port, timeout, grab, host=""):
        if (ip, port) == ("10.0.0.2", 3):
            signal.raise_signal(signal.SIGINT)
        await asyncio.sleep(0)
        return {"port": port, "service": "x", "banner": ""}
    monkeypatch.setattr(ps, "probe", fake_probe)

    out = tmp_path / "out.json"
    argv = ["10.0.0.1", "10.0.0.2", "10.0.0.3", "-p", "1-3", "-c", "1", "-o", str(out)]
    assert ps.main(argv) == 130
    data = json.loads(out.read_text(encoding="utf-8"))
    assert [(r["ip"], r["complete"], [p["port"] for p in r["open_ports"]]) for r in data] == [
        ("10.0.0.1", True, [1, 2, 3]),
        ("10.0.0.2", False, [1, 2]),
        ("10.0.0.3", False, []),
    ]
    assert "1 of 3 host(s) fully scanned" in capsys.readouterr().err


# --- nmap_hint -------------------------------------------------------------

def test_nmap_hint_lists_ports():
    r = ps.HostResult("h", "1.2.3.4")
    r.open_ports = [{"port": 22, "service": "ssh", "banner": ""},
                    {"port": 80, "service": "http", "banner": ""}]
    assert "-p22,80" in ps.nmap_hint(r)


def test_nmap_hint_ipv6_uses_dash_6():
    r = ps.HostResult("::1", "::1")
    r.open_ports = [{"port": 22, "service": "ssh", "banner": ""}]
    assert ps.nmap_hint(r).startswith("nmap -6 -p22 ")


# --- resolution and exclusion ----------------------------------------------

V4 = (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", 0))
V6 = (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2001:db8::5", 0, 0, 0))


def _fake_dns(monkeypatch, infos):
    monkeypatch.setattr(ps.socket, "getaddrinfo", lambda *a, **k: list(infos))


def test_resolve_host_prefers_ipv4(monkeypatch):
    _fake_dns(monkeypatch, [V6, V4])
    assert ps.resolve_host("dual.example") == "10.0.0.5"


def test_resolve_host_falls_back_to_ipv6(monkeypatch):
    _fake_dns(monkeypatch, [V6])
    assert ps.resolve_host("v6only.example") == "2001:db8::5"


@pytest.mark.parametrize("exc", [socket.gaierror("nope"), UnicodeError("bad label")])
def test_resolve_host_failure_returns_none(monkeypatch, exc):
    def fail(*a, **k):
        raise exc
    monkeypatch.setattr(ps.socket, "getaddrinfo", fail)
    assert ps.resolve_host("bad.example") is None


@pytest.mark.parametrize("exclude", ["10.0.0.0/24", "::ffff:10.0.0.0/120"])
def test_exclude_matches_ipv4_mapped_ipv6(exclude):
    assert ps.expand_targets(["::ffff:10.0.0.1"], exclude=[exclude]) == []


def test_main_never_connects_to_hostname_resolving_to_excluded_ip(monkeypatch, capsys, tmp_path):
    _fake_dns(monkeypatch, [V4])

    async def no_connect(*a, **k):
        raise AssertionError("connected to an excluded address")
    monkeypatch.setattr(ps.asyncio, "open_connection", no_connect)
    out = tmp_path / "out.json"
    assert ps.main(["alias.example", "-p", "80", "--exclude", "10.0.0.0/24", "-o", str(out)]) == 0
    assert "skipping alias.example" in capsys.readouterr().err
    assert json.loads(out.read_text(encoding="utf-8")) == []


@pytest.mark.parametrize("family,addr,label", [
    (socket.AF_INET, "127.0.0.1", "127.0.0.1"),
    (socket.AF_INET6, "::1", "[::1]"),
])
def test_main_finds_open_port_on_loopback(family, addr, label, capsys):
    try:
        srv = socket.socket(family, socket.SOCK_STREAM)
        srv.bind((addr, 0))
    except OSError:
        pytest.skip(f"{addr} not available")
    with srv:
        srv.listen()
        port = srv.getsockname()[1]
        assert ps.main([addr, "-p", str(port), "--no-banner"]) == 0
    out = capsys.readouterr().out
    assert f"{label}:{port}" in out and "1 open" in out


# --- banners ---------------------------------------------------------------

@pytest.mark.parametrize("data,expected", [
    (b"", ""),
    (b"\r\n \r\n", ""),
    (b"SSH-2.0-OpenSSH_9.6\r\nmore\r\n", "SSH-2.0-OpenSSH_9.6"),
    (b"\r\n220 ready\r\n", "220 ready"),
    (b"a\x1b[2Kb\x07", r"a\x1b[2Kb\x07"),        # terminal escape, bell
    (b"a\x9b2Kb\x7f", r"a\x9b2Kb\x7f"),          # 8-bit CSI, DEL
    ("a\u202eb".encode(), r"a\xe2\x80\xaeb"),    # right-to-left override
    (b"x" * 200, "x" * 120),
    (b"\x00" * 200, r"\x00" * 30),               # limit applies once escaped
])
def test_clean_banner(data, expected):
    assert ps.clean_banner(data) == expected


def test_probe_escapes_banner_from_hostile_server():
    async def run():
        async def greet(reader, writer):
            writer.write(b"SSH-2.0-x\x1b[1A\x1b[2K\xff\r\n")
            await writer.drain()
            writer.close()
        srv = await asyncio.start_server(greet, "127.0.0.1", 0)
        async with srv:
            return await ps.probe("127.0.0.1", srv.sockets[0].getsockname()[1], 2, True)
    assert asyncio.run(run())["banner"] == r"SSH-2.0-x\x1b[1A\x1b[2K\xff"


# --- scanning many hosts ---------------------------------------------------

def test_hosts_share_one_concurrency_cap(monkeypatch, tmp_path):
    active, peak, scanned = set(), [], []

    async def fake_probe(ip, port, timeout, grab, host=""):
        active.add((ip, port))
        peak.append((len(active), len({a[0] for a in active})))
        # Later hosts answer sooner, so they finish out of order.
        await asyncio.sleep(0.02 / int(ip.rsplit(".", 1)[1]))
        active.remove((ip, port))
        scanned.append((ip, port))
        return {"port": port, "service": "x", "banner": ""}
    monkeypatch.setattr(ps, "probe", fake_probe)

    out = tmp_path / "out.json"
    assert ps.main(["10.0.0.0/29", "-p", "3,1,2", "-c", "7", "-q", "-o", str(out)]) == 0
    hosts = [f"10.0.0.{i}" for i in range(1, 7)]
    assert sorted(scanned) == [(h, p) for h in hosts for p in (1, 2, 3)]
    assert max(n for n, _ in peak) == 7
    assert max(h for _, h in peak) > 1  # more than one host in flight
    data = json.loads(out.read_text(encoding="utf-8"))
    assert [r["ip"] for r in data] == hosts
    assert all([p["port"] for p in r["open_ports"]] == [1, 2, 3] for r in data)


@pytest.mark.parametrize("argv", [["-c", "0"], ["-p", ","]])
def test_main_rejects_scans_that_would_do_nothing(argv):
    with pytest.raises(SystemExit) as e:
        ps.main(["10.0.0.1", *argv])
    assert e.value.code == 2


# --- fit_concurrency -------------------------------------------------------

class FakeResource:
    RLIMIT_NOFILE = 7
    RLIM_INFINITY = -1

    def __init__(self, soft, hard, refuse=False):
        self.limits, self.refuse = (soft, hard), refuse

    def getrlimit(self, which):
        return self.limits

    def setrlimit(self, which, limits):
        if self.refuse:
            raise ValueError("not allowed")
        self.limits = limits


@pytest.mark.parametrize("res,expected,soft_after", [
    (FakeResource(1024, 4096), 500, 1024),               # already enough
    (FakeResource(-1, -1), 500, -1),                     # unlimited
    (FakeResource(256, 4096), 500, 564),                 # soft limit raised
    (FakeResource(256, -1), 500, 564),
    (FakeResource(256, 300), 236, 300),                  # capped by hard limit
    (FakeResource(256, -1, refuse=True), 192, 256),      # cannot raise
    (FakeResource(32, 32), 1, 32),                       # never below one
])
def test_fit_concurrency(monkeypatch, res, expected, soft_after):
    monkeypatch.setattr(ps, "resource", res)
    assert ps.fit_concurrency(500) == expected
    assert res.limits[0] == soft_after


def test_fit_concurrency_without_resource_module(monkeypatch):
    monkeypatch.setattr(ps, "resource", None)
    assert ps.fit_concurrency(500) == 500


# --- TLS banners -----------------------------------------------------------

@pytest.fixture(scope="module")
def server_tls(tmp_path_factory):
    if not shutil.which("openssl"):
        pytest.skip("needs the openssl command to make a certificate")
    d = tmp_path_factory.mktemp("tls")
    cert, key = str(d / "cert.pem"), str(d / "key.pem")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
                    "-subj", "/CN=self-signed.test", "-keyout", key, "-out", cert],
                   check=True, capture_output=True)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    return ctx


def _probe_server(monkeypatch, handler, service, tls=None, host="", timeout=2.0):
    """Probe a local server whose port is hinted as `service`."""
    async def run():
        server = await asyncio.start_server(handler, "127.0.0.1", 0, ssl=tls)
        port = server.sockets[0].getsockname()[1]
        monkeypatch.setitem(ps.SERVICE_HINTS, port, service)
        try:
            return await ps.probe("127.0.0.1", port, timeout, True, host)
        finally:
            server.close()
    return asyncio.run(run())


async def _http(reader, writer):
    line = await reader.readline()
    if line.startswith(b"HEAD "):
        writer.write(b"HTTP/1.0 200 OK\r\nServer: x\r\n\r\n")
    elif line:
        writer.write(b"HTTP/1.0 400 Bad Request\r\n\r\n")
    writer.close()


async def _imap(reader, writer):
    writer.write(b"* OK IMAP ready\r\n")
    try:
        await reader.read()  # stay open until the client leaves
    except OSError:
        pass
    writer.close()


@pytest.mark.parametrize("handler, service, banner", [
    (_http, "https", "HTTP/1.0 200 OK"),
    (_imap, "imaps", "* OK IMAP ready"),
])
def test_probe_reads_banner_over_tls(monkeypatch, server_tls, handler, service, banner):
    start = time.perf_counter()
    hit = _probe_server(monkeypatch, handler, service, server_tls)
    assert hit["banner"] == banner
    assert time.perf_counter() - start < 2  # does not wait for a TLS shutdown


@pytest.mark.parametrize("host, expected", [
    ("www.example.com", "www.example.com"), ("127.0.0.1", None), ("", None),
])
def test_probe_sends_sni_for_hostnames_only(monkeypatch, server_tls, host, expected):
    names = []
    monkeypatch.setattr(server_tls, "sni_callback", lambda sock, name, ctx: names.append(name))
    _probe_server(monkeypatch, _http, "https", server_tls, host)
    assert names == [expected]


@pytest.mark.parametrize("handler, service, banner", [
    (_http, "https-alt", "HTTP/1.0 200 OK"),
    (_imap, "imaps", "* OK IMAP ready"),
])
def test_probe_falls_back_to_plaintext_on_tls_port(monkeypatch, handler, service, banner):
    assert _probe_server(monkeypatch, handler, service)["banner"] == banner


def test_probe_reports_open_port_when_tls_handshake_hangs(monkeypatch):
    async def silent(reader, writer):
        await reader.read()
        writer.close()

    hit = _probe_server(monkeypatch, silent, "https", timeout=0.2)
    assert hit["service"] == "https" and hit["banner"] == ""


def test_scan_passes_hostname_to_probe(monkeypatch):
    seen = []

    async def fake_probe(ip, port, timeout, grab, host=""):
        seen.append((ip, host))

    monkeypatch.setattr(ps, "probe", fake_probe)
    monkeypatch.setattr(ps, "resolve_host", lambda host: "192.0.2.1")
    ps.main(["www.example.com", "-p", "443", "-q"])
    assert seen == [("192.0.2.1", "www.example.com")]


# --- closed and filtered ports ---------------------------------------------

def _fake_connect(monkeypatch, outcomes):
    """Make each connection attempt raise the next outcome; "hang" never answers."""
    attempts = []

    async def connect(ip, port, **kwargs):
        outcome = outcomes[min(len(attempts), len(outcomes) - 1)]
        attempts.append(port)
        if outcome == "hang":
            await asyncio.sleep(60)
        raise outcome

    monkeypatch.setattr(ps.asyncio, "open_connection", connect)
    return attempts


@pytest.mark.parametrize("outcome, closed, filtered", [
    (ConnectionRefusedError(), 1, 0),
    (ConnectionResetError(), 1, 0),
    (OSError(errno.EHOSTUNREACH, "no route to host"), 0, 1),
    ("hang", 0, 1),
])
def test_closed_and_filtered_are_counted_apart(monkeypatch, capsys, tmp_path,
                                               outcome, closed, filtered):
    _fake_connect(monkeypatch, [outcome])
    out = tmp_path / "r.json"
    assert ps.main(["127.0.0.1", "-p", "81", "-t", "0.05", "-o", str(out)]) == 0
    assert f"0 open, {closed} closed, {filtered} filtered" in capsys.readouterr().out
    host = json.loads(out.read_text())[0]
    assert (host["closed"], host["filtered"], host["complete"]) == (closed, filtered, True)


def test_real_refused_port_is_closed(capsys):
    with socket.socket() as s:  # bound but not listening, so connections are refused
        s.bind(("127.0.0.1", 0))
        assert ps.main(["127.0.0.1", "-p", str(s.getsockname()[1]), "-t", "5"]) == 0
    assert "0 open, 1 closed, 0 filtered" in capsys.readouterr().out


@pytest.mark.parametrize("outcomes, retries, attempts, summary", [
    (["hang"], 0, 1, "0 closed, 1 filtered"),
    (["hang"], 2, 3, "0 closed, 1 filtered"),
    (["hang", ConnectionRefusedError()], 2, 2, "1 closed, 0 filtered"),
    ([ConnectionRefusedError()], 2, 1, "1 closed, 0 filtered"),
])
def test_only_unanswered_ports_are_retried(monkeypatch, capsys, outcomes, retries,
                                           attempts, summary):
    seen = _fake_connect(monkeypatch, outcomes)
    ps.main(["127.0.0.1", "-p", "81", "-t", "0.05", "--retries", str(retries)])
    assert len(seen) == attempts
    assert summary in capsys.readouterr().out


def test_retry_finds_open_port_after_lost_first_attempt(monkeypatch, capsys):
    real_connect = asyncio.open_connection
    attempts = []

    async def flaky(ip, port, **kwargs):
        attempts.append(port)
        if len(attempts) == 1:
            await asyncio.sleep(60)
        return await real_connect(ip, port, **kwargs)

    monkeypatch.setattr(ps.asyncio, "open_connection", flaky)
    with socket.create_server(("127.0.0.1", 0)) as s:
        ps.main(["127.0.0.1", "-p", str(s.getsockname()[1]), "-t", "0.3",
                 "--no-banner", "--retries", "1"])
    assert "1 open, 0 closed, 0 filtered" in capsys.readouterr().out


def test_main_rejects_negative_retries():
    with pytest.raises(SystemExit):
        ps.main(["127.0.0.1", "--retries", "-1"])
