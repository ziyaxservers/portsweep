import json
import csv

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


# --- nmap_hint -------------------------------------------------------------

def test_nmap_hint_lists_ports():
    r = ps.HostResult("h", "1.2.3.4")
    r.open_ports = [{"port": 22, "service": "ssh", "banner": ""},
                    {"port": 80, "service": "http", "banner": ""}]
    assert "-p22,80" in ps.nmap_hint(r)
