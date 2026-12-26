<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/coffsec-scanner-dark.svg">
  <img src="docs/images/coffsec-scanner.svg" alt="COFFSec Scanner" width="420">
</picture>


**A fast TCP, SYN, UDP and ICMP port scanner with complete response
capture and a built-in management portal — in a single binary.**

[![Go](https://img.shields.io/badge/Go-1.22%2B-00ADD8?logo=go&logoColor=white)](https://go.dev)
[![Platforms](https://img.shields.io/badge/platforms-Linux%20%7C%20macOS%20%7C%20Windows-lightgrey)](#platform-support)
[![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)](#building-from-source)
[![Single binary](https://img.shields.io/badge/single%20binary-portal%20embedded-FA520A)](#management-portal)

![COFFSec Scanner portal — new scan](docs/images/preview-scan.png)

</div>

> [!WARNING]
> **Authorised use only.** Scan hosts you own, or hosts whose owner has
> given you written permission to test. Bind the portal to `127.0.0.1` —
> a scanner on an open port is a scanner for whoever finds it.

## Contents

- [Why COFFSec Scanner](#why-coffsec-scanner)
- [Features](#features)
- [Preview](#preview)
- [Demo video](#demo-video)
- [Quick start](#quick-start)
- [Management portal](#management-portal)
- [Command-line usage](#command-line-usage)
- [Protocols](#protocols)
- [Full response content](#full-response-content)
- [Output formats](#output-formats)
- [Flags](#flags)
- [Host discovery](#host-discovery)
- [Performance and large ranges](#performance-and-large-ranges)
- [Platform support](#platform-support)
- [Project layout](#project-layout)
- [Development](#development)
- [Troubleshooting](#troubleshooting)
- [Limitations](#limitations)

## Why COFFSec Scanner

Most scanners tell you a port is open. COFFSec Scanner shows you **exactly
what the service said back** — the complete response, not a clipped
first-bytes snippet — in the portal, on the CLI, and in CSV/JSON exports.
That is the difference between "`443 open`" and evidence somebody can act
on: the full HTTP response, the whole banner, the certificate details,
quoted from the wire and never interpreted.

It ships as one self-contained binary: scanner, portal, UI and fonts are
embedded, with no external dependencies, no CDN and no build step at
runtime. Copy the binary to a machine and run it.

## Features

- **Four probe types** — TCP connect, raw SYN (half-open), UDP and ICMP echo.
- **Complete response capture** — TCP/TLS responses read to the end of the
  response; UDP responses captured as the whole datagram. See
  [Full response content](#full-response-content).
- **Built-in management portal** — dashboard, scan form, live results,
  full-response viewer with copy button, content search, CSV/JSON export,
  light and dark themes.
- **Flexible targets** — IPs, hostnames, CIDRs, comma/newline/semicolon
  lists, or a target file. Duplicates are dropped automatically.
- **Host discovery** — cheap TCP probes first, ICMP last; `-Pn` to skip.
- **Scales without blowing up** — the host-by-port cross product is never
  built; jobs are produced as workers ask for them and only findings are
  kept. A `/12` costs the same memory as a single host.
- **Machine-readable output** — table, CSV or JSON, to stdout or a file.
- **Cross-platform** — Linux, macOS and Windows from one codebase.

## Preview

| Dashboard | New scan |
| --- | --- |
| ![Dashboard](docs/images/preview-dashboard.png) | ![New scan](docs/images/preview-scan.png) |

![Results with full response viewer](docs/images/preview-results.png)

<p align="center"><em>Results — every finding carries its complete response content.</em></p>

## Demo video

Scanning a `/24` in the portal — target, ports, host discovery, results,
full response content and export (43 seconds).

![Demo: scanning a /24 in the portal](docs/demo-scan-24.gif)

<p align="center"><em>Full-quality version: <a href="docs/demo-scan-24.mp4">demo-scan-24.mp4</a></em></p>

## Quick start

### Building from source

Requires Go 1.22 or later. There are no third-party dependencies.

```bash
git clone <repository-url>
cd coffsec-scanner
go build -o ports ./cmd/ports
```

Or with Make:

```bash
make build     # ./ports
make test      # go test ./...
make portal    # build, then serve the portal on 127.0.0.1:8080
make dist      # cross-compiled binaries in dist/
```

### First scan

```bash
# One host, common ports
./ports -target 10.0.0.5 -ports 22,80,443

# A subnet
./ports -target 10.0.0.0/24 -ports 22,80,443

# JSON to a file
./ports -target 10.0.0.5 -format json -out scan.json
```

## Management portal

```bash
./ports -web 127.0.0.1:8080
```

Then open <http://127.0.0.1:8080>.

The portal provides:

- **Dashboard** — scans this session, probe and finding counts, state mix,
  top open ports, recent scans.
- **New scan** — targets (one per line, commas, or CIDR), port spec,
  protocol, workers, timeout, host-discovery and include-closed options.
- **Results** — live table as findings arrive; filter by IP, port, service,
  state **or response content**; **Show full response** and **Copy** on
  every result; CSV and JSON export.

Results stream in incrementally, so large response bodies are never
re-sent on every poll.

> [!IMPORTANT]
> Bind to `127.0.0.1`, not `:8080`. The portal has no authentication by
> design — it is a local console. Exposing it exposes a scanner.

## Command-line usage

```bash
# Single host, all ports (default 1-65535)
./ports -target 10.0.0.5

# Target list: IPs, hostnames and CIDRs mixed
./ports -target 10.0.0.0/24,10.0.1.10,edge.example.com -ports 22,80,443

# Targets from a file, one per line
./ports -list targets.txt -ports 1-1024

# SYN scan (Unix, root or CAP_NET_RAW)
sudo ./ports -target 10.0.0.5 -proto syn -ports 1-65535

# Skip host discovery — behind a cloud security group this is usually right
./ports -target 10.0.0.0/16 -proto tcp -ports 22,80,443 -Pn

# UDP and ICMP
./ports -target 10.0.0.5 -proto udp -ports 53,123
./ports -target 10.0.0.0/24 -proto icmp

# Include closed and filtered ports, export as CSV
./ports -target 10.0.0.5 -all -format csv -out scan.csv
```

## Protocols

| Protocol | Flag | Privileges | Notes |
| --- | --- | --- | --- |
| TCP connect | `-proto tcp` | None | Full handshake. Reliable; captures the complete response. Default. |
| TCP SYN | `-proto syn` | Root / `CAP_NET_RAW` | Half-open, faster, no completed connection. Unix only, IPv4 only. |
| UDP | `-proto udp` | None | Sends a payload the service might answer. Silence is reported as `open\|filtered` — that is the protocol, not a bug. |
| ICMP echo | `-proto icmp` | Root / `CAP_NET_RAW` | Host discovery only; no port state. |

## Full response content

Every open port's **complete** response is captured and shown in full:

- **TCP / TLS** — read to the end of the response: connection close, HTTP
  `Content-Length`, or chunked transfer framing, so a large page arrives
  whole even on a keep-alive connection. Greeting banners (SSH, FTP, SMTP…)
  are read in full even when the service holds the connection open.
- **UDP** — the whole datagram, up to 65,535 bytes.
- **Portal** — byte count, **Show full response** toggle and **Copy**
  button per result; the filter searches inside response content.
- **CLI** — the full response printed under each finding.
- **CSV / JSON** — verbatim, in the `response` column / `detail.response`.

Bytes that are not printable text are shown as `\xNN` escapes, so binary
content is complete rather than dropped or mangled. The only limit is a
**16 MiB safety cap** per response, so a service streaming forever cannot
fill memory; a response stopped by the cap is flagged
`response_truncated` instead of being passed off as complete.

Example JSON finding (response body shortened here for readability):

```json
{
  "ip": "10.0.0.5",
  "port": 443,
  "proto": "tcp",
  "state": "open",
  "service": "https",
  "banner": "TLS 1.3 example.com",
  "detail": {
    "server": "nginx",
    "title": "Example",
    "bytes": 200173,
    "response": "HTTP/1.1 200 OK\r\nServer: nginx\r\n…complete response…",
    "tls": {
      "version": "TLS 1.3",
      "subject": "example.com",
      "issuer": "Example CA",
      "expires": "2027-01-01"
    }
  },
  "rtt": "4.2ms"
}
```

## Output formats

| Format | Flag | Description |
| --- | --- | --- |
| Table | `-format table` | Human-readable findings with full response blocks. Default. |
| CSV | `-format csv` | One row per finding, keyed by IP for joining onto an asset inventory. Includes the full `response` column. |
| JSON | `-format json` | Structured findings including `detail.response`, TLS details and RTT. |

Use `-out <file>` to write any format to a file instead of stdout.

## Flags

| Flag | Default | Description |
| --- | --- | --- |
| `-target` | — | Targets: IPs, hostnames, CIDRs; comma or newline separated |
| `-list` | — | File with one target per line |
| `-ports` | `1-65535` | Port spec: `22,80,443` or `1-1024` |
| `-proto` | `tcp` | `tcp`, `syn`, `udp` or `icmp` |
| `-workers` | `4000` | Concurrent probes |
| `-timeout` | `300ms` | Per-probe timeout |
| `-Pn` | `false` | Skip host discovery; scan every target as if it were up |
| `-all` | `false` | Include closed and filtered ports |
| `-format` | `table` | `table`, `csv` or `json` |
| `-out` | — | Write results to this file instead of stdout |
| `-web` | — | Serve the portal on this address instead of scanning |

## Host discovery

Discovery is on by default; `-Pn` turns it off. It tries TCP ports 80, 443,
22, 445 and 3389 first — a refused connection is as good a sign of life as
a reply, and needs no privilege — with ICMP echo as the last resort,
because much of the internet drops it. Behind a cloud security group that
answers nothing, `-Pn` is usually the honest choice.

## Performance and large ranges

Before trusting a five-second run:

- **Raise the descriptor limit:** `ulimit -n 8192`.
- **Workers × timeout decides the worst case.** 65,535 ports in five
  seconds needs about 13,107 × timeout-in-seconds workers, so 4,000
  workers wants a 300 ms timeout.
- A refused connection costs one round trip, not one timeout. A dropped
  one costs the full timeout — that is the case the arithmetic is about.
- Subnet scans multiply everything. A `/24` at 65,535 ports is
  16.6 million probes, so narrow the port list first. One run is capped
  at 20 million probes.

`/24`, `/16` and `/12` ranges are accepted (`/12` is the widest block:
about a million addresses). Jobs are produced as workers ask for them and
only findings are kept, so memory stays flat. Note that discovery on a
`/16` is 65,534 hosts × up to six probes before the port scan starts.

## Platform support

| Platform | TCP | UDP | ICMP | SYN | Portal |
| --- | :---: | :---: | :---: | :---: | :---: |
| Linux | ✅ | ✅ | ✅ (root) | ✅ (root) | ✅ |
| macOS | ✅ | ✅ | ✅ (root) | ✅ (root) | ✅ |
| Windows | ✅ | ✅ | ✅ (admin) | — | ✅ |

SYN scanning hand-builds packets on raw sockets, which Windows does not
offer the same way; the Windows build reports it as unsupported instead of
failing. SYN is IPv4 only — use `-proto tcp` for IPv6.

## Project layout

```text
.
├── cmd/
│   └── ports/              entry point: flags and wiring only
├── internal/
│   ├── model/              shared types: Target, Options, Result, Detail
│   ├── target/             target lists, CIDR expansion, port specs
│   ├── probe/              TCP / UDP / ICMP / SYN probes, response reader
│   ├── scan/               host discovery and the worker pool
│   ├── report/             CLI table, CSV and JSON export
│   └── web/                portal server, scan jobs, embedded UI
│       └── assets/         single-page portal UI
├── docs/
│   ├── ARCHITECTURE.md     package map and dependency rules
│   ├── demo-scan-24.gif    portal walkthrough: scanning a /24 (plays inline)
│   ├── demo-scan-24.mp4    same demo, full-quality video
│   └── images/             logo SVG (light/dark) and portal previews
├── Makefile
└── go.mod
```

Dependencies point one way only — `cmd` → `web` → `scan` → `probe` →
`model`, with `model` depending on nothing. See
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the full picture.

## Development

```bash
make build     # build ./ports
make test      # run the test suite
make vet       # go vet ./...
make fmt       # gofmt
make portal    # build and serve the portal on 127.0.0.1:8080
make dist      # Linux / macOS / Windows binaries in dist/
make clean
```

The response reader is covered by tests in
`internal/probe/content_test.go`, including large `Content-Length` bodies,
chunked encoding, held-open greeting banners and binary escaping.

## Troubleshooting

| Symptom | Likely cause | Fix |
| --- | --- | --- |
| `syn scan needs root or CAP_NET_RAW` | Raw sockets need privilege | Run with `sudo`, or grant `CAP_NET_RAW` on Linux |
| Everything shows `filtered` | Firewall dropping probes, or discovery skipped live hosts | Try `-Pn`, raise `-timeout`, check the path |
| Scan is slow on a subnet | Probes = hosts × ports; dropped ports cost a full timeout | Narrow `-ports`, raise `-workers`, raise `ulimit -n` |
| `too many probes` | Run exceeds the 20 million probe cap | Split the range or narrow the port list |
| UDP ports show `open\|filtered` | No reply and no ICMP unreachable | Expected UDP behaviour; confirm with a service-specific check |
| Portal unreachable | Bound to loopback by design | Browse from the same machine, or tunnel to it — do not expose it |

## Limitations

- SYN scanning is Unix-only and IPv4-only.
- UDP silence cannot distinguish open from filtered.
- Response capture is capped at 16 MiB per response (flagged when hit).
- One run is capped at 20 million probes; the widest CIDR accepted is `/12`.
- The portal keeps scans in memory for the session only, and shows the
  first 5,000 findings in the table (exports contain everything recorded).

---

<div align="center">

**COFFSec Scanner** — complete responses, not snippets.

</div>
