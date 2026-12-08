# `sandboxwatch` — AI Agent Sandbox, DevContainer & Docker Security Auditor

**By [VIEH Security](https://github.com/viehgroup) (VIEH Group)**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-green.svg)](https://www.python.org/)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-Zero-brightgreen.svg)](#installation)

> **Check your Docker Sandboxes for `CVE-2026-136998` and audit DevContainers, Compose files, and Dockerfiles for AI agent breakout & credential-leak risks.**

`sandboxwatch` is a zero-dependency **AI Sandbox & Container Isolation Auditor** built to catch misconfigured DevContainers, Docker Compose setups, Dockerfiles, and vulnerable Docker Sandboxes (`v0.43.0`–`v0.54.x` affected by `CVE-2026-136998` where third-party AI agent kit updates can hijack proxy credential bindings).

---

## What `sandboxwatch` Checks

| Rule | Severity | What It Catches |
|---|---|---|
| `SBX001` | Critical | Vulnerable Docker Sandboxes (`0.43.0 <= v < 0.55.0`, **`CVE-2026-136998`**) |
| `SBX002` | Critical | `privileged: true` / `--privileged` in DevContainers or Compose |
| `SBX003` | High/Medium | Missing `capDrop: ["ALL"]` or `no-new-privileges:true` |
| `SBX004` | Critical/High | Sensitive host mounts (`/var/run/docker.sock`, `~/.ssh`, `~/.aws`, `~/.kube`, `$HOME`, `.env`) |
| `SBX005` | High | Host networking (`--network=host` / `network_mode: host`) |
| `SBX006` | High | Dangerous Linux capabilities (`SYS_ADMIN`, `NET_ADMIN`) |
| `SBX007` | Medium | `Dockerfile` running as `root` (missing non-root `USER`) |
| `SBX008` | High | `COPY . .` / `ADD . .` without `.dockerignore` excluding `.env` |

---

## Installation

```bash
pip install -e .
# or with pipx
pipx install .
```

Zero external runtime dependencies — pure Python 3.10+ standard library.

---

## Quick Start

```bash
# Audit workspace DevContainers, Compose files, and Dockerfiles
sandboxwatch scan .

# Also probe local 'docker sandbox version' for CVE-2026-136998
sandboxwatch scan . --check-docker

# Generate a hardened .devcontainer/devcontainer.json template
sandboxwatch harden --out .devcontainer/devcontainer.json

# Export GitHub SARIF or Dark-Mode HTML Report
sandboxwatch scan . --format sarif --out sandboxwatch.sarif --fail-on high
sandboxwatch scan . --format html --out sandboxwatch-report.html
```

---

## GitHub Actions Integration

```yaml
- uses: viehgroup/sandboxwatch@v0.1.0
  with:
    path: "."
    fail-on: "high"
    sarif-file: "sandboxwatch-results.sarif"
```

---

## Part of the VIEH Security AI-Era Suite

* **`sandboxwatch`** — **AI agent sandbox, DevContainer & Docker security auditor**
* [`credwatch`](https://github.com/viehgroup/credwatch) — Credential, AI token & service-account blast-radius auditor
* [`ciwatch`](https://github.com/viehgroup/ciwatch) — GitHub Actions security auditor & CI tampering forensics
* [`mcpwatch`](https://github.com/viehgroup/mcpwatch) — Runtime MCP firewall & anti-rug-pull proxy
* [`agentscan`](https://github.com/viehgroup/agentscan) — Static scanner for AI agent configs & MCP files
* [`ghostwatch`](https://github.com/viehgroup/ghostwatch) — Hidden prompt-injection scanner for docs, PDFs & issues
* [`slopwatch`](https://github.com/viehgroup/slopwatch) — Catch hallucinated & typosquatted packages before install
* [`bumpwatch`](https://github.com/viehgroup/bumpwatch) — Check dependency updates for hijacked releases
* [`extwatch`](https://github.com/viehgroup/extwatch) — Catch backdoored VS Code, Cursor & Windsurf extensions

---

## License

MIT License — Copyright (c) 2026 **VIEH Security (VIEH Group)**.
