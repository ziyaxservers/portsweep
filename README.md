# portsweep

Fast asyncio TCP port scanner with banner grabbing.

## Features

- asyncio connection scanning, many hosts at once, with one connection cap
  (`-c`) shared by the whole scan
- keeps within the open file limit, so ports are not missed on systems with a
  low `ulimit -n`
- service hints + banner grabbing (HTTP/Redis probes)
- banners over TLS for HTTPS, SMTPS, IMAPS and POP3S ports, with SNI for hostname
  targets; certificates are not verified. This opens a second connection to the
  port (a third if it turns out not to speak TLS); `--no-banner` avoids that
- banners are reduced to printable ASCII (other bytes shown as `\xNN`), so a
  scanned host cannot send escape sequences to your terminal
- closed ports (connection refused) are counted separately from filtered ones (no
  answer), so a firewalled or absent host does not look like one with nothing
  listening; `--retries N` tries unanswered ports again, for lossy links
- CIDR expansion with de-duplication and `--exclude` ranges
- `--exclude` also applies to hostnames that resolve to an excluded address
- IPv4 and IPv6 targets (hostnames with both are scanned over IPv4)
- targets from a file (`-iL`), JSON/CSV output, nmap follow-up command
- the output file is checked before scanning, and Ctrl-C still writes what was
  found so far (in JSON, `"complete": false` marks hosts not fully scanned)

## Usage

```
    python portsweep.py scanme.nmap.org
    python portsweep.py 10.0.0.0/24 -p top --nmap
    python portsweep.py host -p 1-1000 -o out.json
    python portsweep.py 10.0.0.0/24 --exclude 10.0.0.1 --exclude 10.0.0.128/25
    python portsweep.py -iL targets.txt -p top
    python portsweep.py 2001:db8::10 -p 22,443
    python portsweep.py 10.0.0.5 -p 1-1000 --retries 2 --timeout 2
```

Run `python portsweep.py -h` for all options.

If many ports are filtered, a longer `--timeout` may help: slow answers count as
filtered too. On Windows, refused connections can take about two seconds to be
reported, so closed ports show as filtered with the default timeout.

## Requirements

Python 3.9+ and the standard library only (no third-party packages).
Running the tests needs `pytest` (`pip install pytest`).

## Tests

```
    python -m pytest -q
```

CI runs the suite on Python 3.9, 3.11 and 3.13 on every push and pull request.

## Scope / ethics

This is a security tool. Only use it against systems you own or are explicitly
authorised to test.

## Credits & license

An independent reimplementation inspired by [dievus/threader3000](https://github.com/dievus/threader3000) by The Mayor (Joe Helle),
used under the MIT License. The original license text is kept in `LICENSE`.
This reworked version is a substantial rewrite; significant new code is
Copyright (c) 2026 and released under the same MIT License.

> **Note.** The original marks its license inconsistently (an MIT LICENSE file, a GPLv3 header). portsweep shares no code with it — it is an independent asyncio reimplementation — and is released here under MIT.
