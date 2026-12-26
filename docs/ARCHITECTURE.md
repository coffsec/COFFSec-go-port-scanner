# Architecture

One binary, layered packages. Dependencies point one way only:

    cmd/ports ──► internal/web ──► internal/scan ──► internal/probe ──► internal/model
        │              │                │                                 ▲
        │              ├─► internal/target                                │
        │              └─► internal/report ───────────────────────────────┘
        └─► internal/{target,scan,report,probe,model}

## Packages

- `cmd/ports` — flags and wiring only. No scanning logic.
- `internal/model` — shared types (`Target`, `Options`, `Result`, `Detail`,
  `TLSCert`) and protocol/finding definitions. Depends on nothing.
- `internal/target` — parsing target lists, CIDR expansion, port specs.
- `internal/probe` — one target at a time: TCP connect (`probe.go`), UDP
  (`udp.go`), ICMP echo (`icmp.go`), raw SYN (`syn_unix.go`, with a
  `syn_windows.go` stub because Windows has no equivalent raw socket), and
  reading the complete response content (`content.go`, tests beside it).
  Platform differences are isolated in build-tagged files
  (`refused_unix.go` / `refused_windows.go`).
- `internal/scan` — host discovery (`discovery.go`) and the worker pool
  (`scan.go`) that runs probes over the host-by-port cross product without
  ever building it.
- `internal/report` — CLI table with full response blocks (`report.go`),
  CSV/JSON export (`export.go`).
- `internal/web` — the portal: HTTP server and routes (`server.go`), scan
  jobs (`jobs.go`), polling/export handlers (`handlers.go`), and the
  embedded single-page UI (`ui.go` + `assets/index.html`). Polling is
  incremental (`?since=N`) so full response content is not re-sent.

## Rules the structure enforces

- `model` is the only package everyone may import; it imports none of ours.
- `probe` knows nothing about concurrency, HTTP, or output formats.
- `web` and `cmd` are the only composition roots: they wire packages
  together and own no scanning logic of their own.
