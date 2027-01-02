#!/usr/bin/env python3
"""portsweep - fast asyncio TCP port scanner with banner grabbing.

Only scan hosts you own or are authorised to test.
"""
from __future__ import annotations

import argparse
import asyncio
import csv
import functools
import ipaddress
import json
import socket
import ssl
import sys
import time
from dataclasses import asdict, dataclass, field

try:
    import resource
except ImportError:  # not available on Windows
    resource = None

__version__ = "1.6.0"

TOP_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 465, 587, 993,
    995, 1433, 1521, 1723, 2049, 2375, 3000, 3306, 3389, 5000, 5432, 5900,
    5985, 6379, 8000, 8080, 8443, 8888, 9000, 9200, 11211, 27017,
]

SERVICE_HINTS = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios", 143: "imap",
    443: "https", 445: "smb", 465: "smtps", 587: "submission", 993: "imaps",
    995: "pop3s", 1433: "mssql", 1521: "oracle", 1723: "pptp", 2049: "nfs",
    2375: "docker", 3000: "http-alt", 3306: "mysql", 3389: "rdp",
    5000: "http-alt", 5432: "postgres", 5900: "vnc", 5985: "winrm",
    6379: "redis", 8000: "http-alt", 8080: "http-proxy", 8443: "https-alt",
    8888: "http-alt", 9000: "http-alt", 9200: "elasticsearch",
    11211: "memcached", 27017: "mongodb",
}

# Services that stay silent until spoken to: send a nudge to get a banner.
PROBES = {"http": b"HEAD / HTTP/1.0\r\n\r\n", "http-alt": b"HEAD / HTTP/1.0\r\n\r\n",
          "http-proxy": b"HEAD / HTTP/1.0\r\n\r\n", "redis": b"PING\r\n",
          "https": b"HEAD / HTTP/1.0\r\n\r\n", "https-alt": b"HEAD / HTTP/1.0\r\n\r\n"}

# Services that say nothing useful until a TLS handshake is done.
TLS_SERVICES = {"https", "https-alt", "smtps", "imaps", "pop3s"}


# File descriptors kept free for stdio, the event loop, output files, etc.
FD_RESERVE = 64


@dataclass
class HostResult:
    host: str
    ip: str
    open_ports: list[dict] = field(default_factory=list)
    elapsed: float = 0.0
    complete: bool = False  # every requested port was probed
    closed: int = 0  # ports that refused the connection
    filtered: int = 0  # ports that gave no answer, or an unreachable error


class NoAnswer(Exception):
    """Neither accepted nor refused: a firewall, packet loss, or a slow or absent host."""


def parse_ports(spec: str) -> list[int]:
    if spec == "top":
        return list(TOP_PORTS)
    if spec == "all":
        return list(range(1, 65536))
    ports: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if "-" in part:
            lo, hi = (int(x) for x in part.split("-", 1))
            if lo > hi:
                lo, hi = hi, lo
            ports.update(range(lo, hi + 1))
        elif part:
            ports.add(int(part))
    bad = [p for p in ports if not 1 <= p <= 65535]
    if bad:
        raise ValueError(f"port out of range: {bad[0]}")
    return sorted(ports)


def read_targets_file(path: str) -> list[str]:
    """Read targets from a file, one per line. Blank lines and '#' comments are ignored."""
    targets: list[str] = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.split("#", 1)[0].strip()
            if line:
                targets.append(line)
    return targets


def expand_targets(targets: list[str], limit: int = 1024,
                   exclude: list[str] | None = None) -> list[str]:
    excluded = _exclude_nets(exclude or [])
    seen: set[str] = set()
    out: list[str] = []
    for t in targets:
        try:
            net = ipaddress.ip_network(t, strict=False)
        except ValueError:
            if t not in seen and not _is_excluded(t, excluded):
                seen.add(t)
                out.append(t)
            continue
        if net.num_addresses > limit:
            raise ValueError(f"{t} has {net.num_addresses} addresses (limit {limit}, raise with --max-hosts)")
        hosts = list(net.hosts()) or [net.network_address]
        for h in hosts:
            s = str(h)
            if s not in seen and not _is_excluded(h, excluded):
                seen.add(s)
                out.append(s)
    return out


def _exclude_nets(specs: list[str]) -> list[ipaddress._BaseNetwork]:
    nets = []
    for spec in specs:
        try:
            nets.append(ipaddress.ip_network(spec, strict=False))
        except ValueError:
            raise ValueError(f"invalid --exclude value: {spec}")
    return nets


def _is_excluded(host, excluded: list) -> bool:
    if not excluded:
        return False
    try:
        addr = ipaddress.ip_address(str(host))
    except ValueError:
        return False  # hostnames are checked once resolved, see main()
    # ::ffff:10.0.0.1 reaches the same host as 10.0.0.1, so match it as IPv4 too.
    forms = [addr, getattr(addr, "ipv4_mapped", None) or addr]
    return any(a in net for a in forms for net in excluded)


def resolve_host(host: str) -> str | None:
    """Resolve a hostname or IP literal to one address, preferring IPv4.

    Returns None if the name does not resolve.
    """
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):  # UnicodeError: malformed names such as "a..b"
        return None
    infos = [i for i in infos if i[0] in (socket.AF_INET, socket.AF_INET6)]
    infos.sort(key=lambda i: i[0] != socket.AF_INET)  # stable: keeps resolver order
    return infos[0][4][0] if infos else None


def fit_concurrency(wanted: int) -> int:
    """Return how many connections can be open at once, up to `wanted`.

    Running out of file descriptors makes connects fail, which would look just
    like closed ports. Raise the soft limit if possible, otherwise scan slower.
    """
    if resource is None:
        return wanted
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    need = wanted + FD_RESERVE
    if soft == resource.RLIM_INFINITY or soft >= need:
        return wanted
    target = need if hard == resource.RLIM_INFINITY else min(need, hard)
    try:
        resource.setrlimit(resource.RLIMIT_NOFILE, (target, hard))
        soft = target
    except (OSError, ValueError):
        pass  # keep the current limit
    return max(1, min(wanted, soft - FD_RESERVE))


def clean_banner(data: bytes) -> str:
    """Return the first line of a banner as printable ASCII, at most 120 characters.

    The scanned host controls these bytes. Printed as they are, terminal escape
    sequences could hide or forge results, and characters the output encoding
    lacks would abort the scan. Anything else is shown as \\xNN.
    """
    lines = data.strip().splitlines()
    if not lines:
        return ""
    return "".join(chr(b) if 0x20 <= b < 0x7F else f"\\x{b:02x}" for b in lines[0])[:120]


@functools.lru_cache(maxsize=None)
def tls_context() -> ssl.SSLContext:
    """Return a context that connects to as many servers as possible.

    Certificates are not checked and old protocols and ciphers are allowed: the
    aim is to identify the service, and no secrets are sent.
    """
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
    try:
        ctx.set_ciphers("ALL:@SECLEVEL=0")
    except ssl.SSLError:
        pass  # not OpenSSL; keep the default ciphers
    return ctx


def sni_name(host: str) -> str:
    """Return the name to send in the TLS handshake, or "" for IP addresses."""
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return host.rstrip(".")
    return ""


async def read_banner(reader, writer, service: str, timeout: float) -> str:
    try:
        if service in PROBES:
            writer.write(PROBES[service])
            await writer.drain()
        return clean_banner(await asyncio.wait_for(reader.read(256), timeout))
    except (OSError, asyncio.TimeoutError):
        return ""


async def close(writer) -> None:
    writer.close()
    try:
        await writer.wait_closed()
    except OSError:
        pass


async def read_tls_banner(ip: str, port: int, service: str, timeout: float,
                          host: str) -> str | None:
    """Return the banner sent over TLS, or None if the port does not speak TLS."""
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port, ssl=tls_context(),
                                    server_hostname=sni_name(host)), timeout)
    except asyncio.TimeoutError:  # before OSError, which includes it on 3.11+
        return ""
    except (OSError, ValueError):  # ValueError: name not usable for SNI
        return None
    try:
        return await read_banner(reader, writer, service, timeout)
    finally:
        # A clean TLS shutdown waits for the peer, up to 30 seconds.
        writer.transport.abort()


async def probe(ip: str, port: int, timeout: float, grab: bool,
                host: str = "") -> dict | None:
    """Return details of an open port, or None if it is closed.

    Raises NoAnswer if the port could not be shown to be either. `host` is the
    name to use for TLS.
    """
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout)
    except (ConnectionRefusedError, ConnectionResetError):
        return None
    except (OSError, asyncio.TimeoutError) as e:
        raise NoAnswer from e
    service = SERVICE_HINTS.get(port, "unknown")
    hit = {"port": port, "service": service, "banner": ""}
    if grab and service in TLS_SERVICES:
        # Close first, so a worker never holds more than one connection.
        await close(writer)
        banner = await read_tls_banner(ip, port, service, timeout, host or ip)
        if banner is not None:
            hit["banner"] = banner
            return hit
        # Not TLS after all (e.g. plain HTTP on 8443): try again in the clear.
        try:
            reader, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout)
        except (OSError, asyncio.TimeoutError):
            return hit
    if grab:
        hit["banner"] = await read_banner(reader, writer, service, timeout)
    await close(writer)
    return hit


async def probe_with_retries(r: HostResult, port: int, args) -> dict | None:
    """Probe a port, trying again up to args.retries times while it gives no answer."""
    for attempt in range(args.retries + 1):
        try:
            return await probe(r.ip, port, args.timeout, not args.no_banner, r.host)
        except NoAnswer:
            if attempt == args.retries:
                raise


async def scan_hosts(results: list[HostResult], ports: list[int], args, on_done) -> None:
    """Scan every host, sharing args.concurrency connections between them.

    Fills in each HostResult and calls on_done(result) as each host finishes.
    """
    # Workers pull from a lazy iterator, so memory use does not grow with
    # hosts * ports (a /22 with -p all is 67 million probes).
    jobs = ((r, p) for r in results for p in ports)
    remaining = {id(r): len(ports) for r in results}
    started: dict[int, float] = {}

    async def worker() -> None:
        for r, port in jobs:
            started.setdefault(id(r), time.perf_counter())
            try:
                hit = await probe_with_retries(r, port, args)
            except NoAnswer:
                hit = None
                r.filtered += 1
            else:
                r.closed += hit is None
            if hit:
                r.open_ports.append(hit)
                if not args.quiet:
                    label = f"[{r.host}]" if ":" in r.host else r.host
                    extra = f"  {hit['banner']}" if hit["banner"] else ""
                    print(f"  {label}:{hit['port']:<5} open  {hit['service']}{extra}")
            remaining[id(r)] -= 1
            if not remaining[id(r)]:
                r.open_ports.sort(key=lambda h: h["port"])
                r.elapsed = round(time.perf_counter() - started[id(r)], 2)
                r.complete = True
                on_done(r)

    workers = min(args.concurrency, len(results) * len(ports))
    await asyncio.gather(*(worker() for _ in range(workers)))


def check_output(path: str) -> None:
    """Raise ValueError or OSError if results could not be written to `path`.

    Called before scanning, so a typo does not cost the results of a long scan.
    """
    if not path.endswith((".json", ".csv")):
        raise ValueError("output file must end in .json or .csv")
    with open(path, "a", encoding="utf-8"):  # append: keeps existing contents
        pass


def write_output(results: list[HostResult], path: str) -> None:
    if path.endswith(".json"):
        with open(path, "w", encoding="utf-8") as f:
            json.dump([asdict(r) for r in results], f, indent=2)
    elif path.endswith(".csv"):
        with open(path, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["host", "ip", "port", "service", "banner"])
            for r in results:
                for p in r.open_ports:
                    w.writerow([r.host, r.ip, p["port"], p["service"], p["banner"]])
    else:
        raise ValueError("output file must end in .json or .csv")


def nmap_hint(r: HostResult) -> str:
    ports = ",".join(str(p["port"]) for p in r.open_ports)
    v6 = "-6 " if ":" in r.ip else ""
    return f"nmap {v6}-p{ports} -sV -sC -Pn -oA {r.ip} {r.ip}"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Fast asyncio TCP port scanner.")
    ap.add_argument("targets", nargs="*", help="hostnames, IPs or CIDR ranges")
    ap.add_argument("-iL", "--targets-file", help="read targets from a file, one per line (# comments ok)")
    ap.add_argument("--exclude", action="append", default=[], metavar="CIDR",
                    help="IP/CIDR to skip, including hostnames that resolve into it; repeatable")
    ap.add_argument("-p", "--ports", default="top", help="'top', 'all', or list like 22,80,8000-8100 (default: top)")
    ap.add_argument("-c", "--concurrency", type=int, default=500, help="simultaneous connections across all hosts (default 500)")
    ap.add_argument("-t", "--timeout", type=float, default=0.8, help="connect timeout in seconds (default 0.8)")
    ap.add_argument("-r", "--retries", type=int, default=0, metavar="N",
                    help="try ports that give no answer up to N more times (default 0)")
    ap.add_argument("-o", "--output", help="write results to .json or .csv")
    ap.add_argument("--no-banner", action="store_true", help="skip banner grabbing")
    ap.add_argument("--nmap", action="store_true", help="print a suggested nmap follow-up command")
    ap.add_argument("--max-hosts", type=int, default=1024, help="cap on hosts expanded from a CIDR")
    ap.add_argument("-q", "--quiet", action="store_true", help="only print the summary")
    ap.add_argument("-V", "--version", action="version", version=f"portsweep {__version__}")
    args = ap.parse_args(argv)

    if args.concurrency < 1:
        ap.error("--concurrency must be at least 1")
    if args.retries < 0:
        ap.error("--retries cannot be negative")

    targets = list(args.targets)
    if args.targets_file:
        try:
            targets.extend(read_targets_file(args.targets_file))
        except OSError as e:
            ap.error(f"cannot read targets file: {e}")
    if not targets:
        ap.error("no targets given (pass them as arguments or with -iL/--targets-file)")

    try:
        ports = parse_ports(args.ports)
        hosts = expand_targets(targets, args.max_hosts, args.exclude)
        excluded = _exclude_nets(args.exclude)
    except ValueError as e:
        ap.error(str(e))
    if not ports:
        ap.error("no ports given")
    if args.output:
        try:
            check_output(args.output)
        except (OSError, ValueError) as e:
            ap.error(f"cannot write results: {e}")

    usable = fit_concurrency(args.concurrency)
    if usable < args.concurrency:
        print(f"[!] open file limit allows only {usable} simultaneous connections "
              f"(wanted {args.concurrency}); raise it with 'ulimit -n'", file=sys.stderr)
        args.concurrency = usable

    def report(r: HostResult) -> None:
        print(f"[+] {r.host} ({r.ip or '?'}): {len(r.open_ports)} open, "
              f"{r.closed} closed, {r.filtered} filtered in {r.elapsed}s")
        if args.nmap and r.open_ports:
            print(f"    {nmap_hint(r)}")

    print(f"[*] scanning {len(hosts)} host(s), {len(ports)} port(s) each")
    results = []  # in target order, whatever order the hosts finish in
    for host in hosts:
        ip = resolve_host(host)
        if ip is None:
            print(f"[!] cannot resolve {host}", file=sys.stderr)
            results.append(HostResult(host, ""))
            report(results[-1])
        elif _is_excluded(ip, excluded):
            print(f"[!] skipping {host}: resolves to excluded address {ip}", file=sys.stderr)
        else:
            # Scan the address that was checked; resolving again could differ.
            results.append(HostResult(host, ip))
    scannable = [r for r in results if r.ip]
    interrupted = False
    try:
        asyncio.run(scan_hosts(scannable, ports, args, report))
    except KeyboardInterrupt:
        interrupted = True
        for r in scannable:
            r.open_ports.sort(key=lambda h: h["port"])
        done = sum(r.complete for r in scannable)
        print(f"[!] interrupted: {done} of {len(scannable)} host(s) fully scanned", file=sys.stderr)
    if args.output:
        write_output(results, args.output)
        print(f"[*] {'partial ' if interrupted else ''}results written to {args.output}")
    return 130 if interrupted else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
