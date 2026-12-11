<div align="center">

# Shodan Attack Surface Sentinel

Passive attack-surface auditor and Shodan InternetDB reconnaissance workstation that reports open ports, CPE software stacks, hostnames, and confirmed CVEs without active probing.

[![Dossier](https://img.shields.io/badge/Dossier-Zoth_Studio_v2-D4AF37?style=flat-square)](https://zoth.nullai.tech/tools/shodan-surface-sentinel)
[![Daemon](https://img.shields.io/badge/Daemon-127.0.0.1%3A8130-38BDF8?style=flat-square)](http://127.0.0.1:8130)
[![Python](https://img.shields.io/badge/Python-3.10%2B_stdlib-3776AB?style=flat-square)](server.py)
[![License: MIT](https://img.shields.io/badge/License-MIT-10B981?style=flat-square)](LICENSE)

<img src="public/og-banner.jpg" alt="Shodan Attack Surface Sentinel banner" width="720">

</div>

| Daemon | Runtime | Version | License |
| :--- | :--- | :--- | :--- |
| `127.0.0.1:8130` | Python 3.10+ standard library only (`http.server`, `socket`, `urllib`) | `3.5.0` | [MIT](LICENSE) |

Tool ID `shodan-surface-sentinel` · Category `Security & Enclave` · Dossier `https://zoth.nullai.tech/tools/shodan-surface-sentinel` · Local Studio route `http://127.0.0.1:3000/tools/shodan-surface-sentinel`

## 30-Second Quickstart

```bash
git clone https://github.com/1nc0gn30/shodan-surface-sentinel.git
cd shodan-surface-sentinel

# Start the loopback daemon (default 127.0.0.1:8130)
python3 server.py --host 127.0.0.1 --port 8130

# Health check
curl -s http://127.0.0.1:8130/health | python3 -m json.tool

# Passive scan of an IP or hostname
curl -s "http://127.0.0.1:8130/api/scan?target=1.1.1.1" | python3 -m json.tool
```

Open `http://127.0.0.1:8130` for the browser workstation, or use `./bin/shodan-surface-sentinel scan 1.1.1.1` from a checkout.

## What It Does

- Resolves a target with `socket.gethostbyname` (strips `http(s)://`, path, and port prefixes) and returns indexed exposure data for public IPv4 via `https://internetdb.shodan.io/<ip>`.
- Keeps loopback, private, link-local, reserved, multicast, and unspecified addresses local: they receive a defensive enclave report (`threat_level: SECURE`) and are never queried externally.
- Maps 25 common TCP ports (`21` FTP through `27017` MongoDB, including `2375` Docker and `11434` Ollama-AI) to service names and classifies posture as `SECURE`, `LOW`, `MEDIUM`, `HIGH`, or `CRITICAL` from confirmed CVE count and exposed administrative ports (`UNKNOWN` when the upstream query is offline).
- Serves a static browser workstation from `public/` with quick presets (`1.1.1.1`, `8.8.8.8`, `9.9.9.9`, `127.0.0.1`), port/CPE/CVE cards, a light/dark toggle, shareable `?target=` scan links (prefill only, 253-character allowlisted input), and raw JSON export. Styling is self-contained CSS with JetBrains Mono / Plus Jakarta Sans / Syne webfonts; it does not depend on Google Material 3.

```mermaid
flowchart LR
    CLI["bin/shodan-surface-sentinel"] --> API["server.py (127.0.0.1:8130)"]
    TUI["bin/shodan-surface-sentinel-tui"] --> CLI
    UI["public/index.html"] --> API
    API --> DNS["Local Socket DNS Resolver"]
    API --> ENCLAVE["Loopback / RFC1918 Enclave Guard"]
    API --> IDB["Shodan InternetDB (internetdb.shodan.io)"]
```

## CLI & API

| Command / Route | Purpose |
| :--- | :--- |
| `./bin/shodan-surface-sentinel --help` | List flags and subcommands |
| `./bin/shodan-surface-sentinel --version` | Print `shodan-surface-sentinel v3.5.0` |
| `./bin/shodan-surface-sentinel --status` | Check installation and daemon status |
| `./bin/shodan-surface-sentinel --json` | Emit JSON installation and daemon status |
| `./bin/shodan-surface-sentinel --ui` | Print the local workbench URL |
| `./bin/shodan-surface-sentinel scan <target> [--json]` | Audit an IP or domain (e.g. `scan 1.1.1.1`, `scan 127.0.0.1 --json`) |
| `./bin/shodan-surface-sentinel serve [--host 127.0.0.1] [--port 8130]` | Run the HTTP daemon |
| `./bin/shodan-surface-sentinel --electron` | Launch the Electron desktop shell (`electron/main.cjs`) |
| `./bin/shodan-surface-sentinel-tui [--json] [--benchmark] [--frames N]` | Braille (`U+2800`) telemetry view, JSON telemetry, or latency benchmark |
| `GET /health`, `GET /api/health` | Service health, port (`8130`), engine identifier, uptime in seconds |
| `GET /api/scan?target=<ip_or_host>` | Ports, service mappings, CPEs, hostnames, CVEs, and `threat_level` |
| `GET /` | Static browser workstation from `public/` |

The daemon exposes HTTP REST routes only; it does not expose a Model Context Protocol endpoint. Loopback `Host` headers are enforced (other hosts receive `403`), and responses carry `nosniff`, `Referrer-Policy`, and a `frame-ancestors` CSP allowlist covering the Studio origin on port `3000`.

## Testing & Verification

```bash
python3 -m pytest -q
```

The suite covers target URL/port stripping, `COMMON_PORTS` mappings, ephemeral-port `/health` and `/api/scan?target=127.0.0.1` responses, root HTML rendering, loopback `Host` guards with `403` rejection, RFC1918 containment, and CLI `--help` / `scan 127.0.0.1 --json` execution.

<details>
<summary>Repository tree</summary>

```
.
├── bin/
│   ├── shodan-surface-sentinel        # CLI wrapper (scan, serve, --electron)
│   └── shodan-surface-sentinel-tui    # Braille telemetry & benchmark harness
├── electron/
│   └── main.cjs                       # Desktop shell
├── public/
│   ├── index.html                     # Browser workstation
│   ├── og-banner.jpg                  # Banner asset
│   └── assets/                        # Fonts, media, showreel files
├── server.py                          # Loopback daemon (127.0.0.1:8130)
├── tests/
│   ├── test_shodan_sentinel.py
│   ├── test_loopback_guards.py
│   └── test_scan_links.py
├── netlify.toml
├── LICENSE                            # MIT
└── README.md
```

</details>

## Support & License

Free and open-source under the [MIT License](LICENSE).

- Optional support: [Buy Us a Coffee (Stripe)](https://buy.stripe.com/3cIfZg27PdKo2D64Ocfw40X)
- **Solana Tip Address**: `GG2eQbVh8ut1BK6j1A2tz7pSySdLpD38BgyEhGcxdXoK`
- Engineered by **Neal Frazier Tech (`@1nc0gn30`) • NullAI Platform** ([https://nullai.tech](https://nullai.tech)) • [GitHub Repository](https://github.com/1nc0gn30/shodan-surface-sentinel)
