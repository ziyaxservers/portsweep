#!/usr/bin/env python3
"""portsweep - fast asyncio TCP port scanner with banner grabbing.

Only scan hosts you own or are authorised to test.
"""
from __future__ import annotations

import argparse
import asyncio
import csv
import ipaddress
import json
import socket
import sys
import time
from dataclasses import asdict, dataclass, field

__version__ = "1.2.0"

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
          "http-proxy": b"HEAD / HTTP/1.0\r\n\r\n", "redis": b"PING\r\n"}


@dataclass
class HostResult:
    host: str
    ip: str
    open_ports: list[dict] = field(default_factory=list)
    elapsed: float = 0.0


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


async def probe(ip: str, port: int, timeout: float, grab: bool, sem: asyncio.Semaphore) -> dict | None:
    async with sem:
        try:
            reader, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout)
        except (OSError, asyncio.TimeoutError):
            return None
        service = SERVICE_HINTS.get(port, "unknown")
        banner = ""
        if grab:
            try:
                if service in PROBES:
                    writer.write(PROBES[service])
                    await writer.drain()
                data = await asyncio.wait_for(reader.read(256), timeout)
                banner = data.decode("utf-8", "replace").strip().splitlines()[0][:120] if data else ""
            except (OSError, asyncio.TimeoutError, IndexError):
                pass
        writer.close()
        try:
            await writer.wait_closed()
        except OSError:
            pass
        return {"port": port, "service": service, "banner": banner}


async def scan_host(host: str, ip: str, ports: list[int], args) -> HostResult:
    start = time.perf_counter()
    sem = asyncio.Semaphore(args.concurrency)
    tasks = [probe(ip, p, args.timeout, not args.no_banner, sem) for p in ports]
    result = HostResult(host, ip)
    label = f"[{host}]" if ":" in host else host
    for coro in asyncio.as_completed(tasks):
        hit = await coro
        if hit:
            result.open_ports.append(hit)
            if not args.quiet:
                extra = f"  {hit['banner']}" if hit["banner"] else ""
                print(f"  {label}:{hit['port']:<5} open  {hit['service']}{extra}")
    result.open_ports.sort(key=lambda h: h["port"])
    result.elapsed = round(time.perf_counter() - start, 2)
    return result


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
    ap.add_argument("-c", "--concurrency", type=int, default=500, help="simultaneous connections (default 500)")
    ap.add_argument("-t", "--timeout", type=float, default=0.8, help="connect timeout in seconds (default 0.8)")
    ap.add_argument("-o", "--output", help="write results to .json or .csv")
    ap.add_argument("--no-banner", action="store_true", help="skip banner grabbing")
    ap.add_argument("--nmap", action="store_true", help="print a suggested nmap follow-up command")
    ap.add_argument("--max-hosts", type=int, default=1024, help="cap on hosts expanded from a CIDR")
    ap.add_argument("-q", "--quiet", action="store_true", help="only print the summary")
    ap.add_argument("-V", "--version", action="version", version=f"portsweep {__version__}")
    args = ap.parse_args(argv)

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

    print(f"[*] scanning {len(hosts)} host(s), {len(ports)} port(s) each")
    results = []
    for host in hosts:
        ip = resolve_host(host)
        if ip is None:
            print(f"[!] cannot resolve {host}", file=sys.stderr)
            r = HostResult(host, "")
        elif _is_excluded(ip, excluded):
            print(f"[!] skipping {host}: resolves to excluded address {ip}", file=sys.stderr)
            continue
        else:
            # Scan the address that was checked; resolving again could differ.
            r = asyncio.run(scan_host(host, ip, ports, args))
        results.append(r)
        print(f"[+] {host} ({r.ip or '?'}): {len(r.open_ports)} open in {r.elapsed}s")
        if args.nmap and r.open_ports:
            print(f"    {nmap_hint(r)}")
    if args.output:
        write_output(results, args.output)
        print(f"[*] results written to {args.output}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
