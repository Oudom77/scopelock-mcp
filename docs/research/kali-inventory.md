# Kali MCP server inventory (real upstream, isolated lab namespace)

Upstream: `https://github.com/Wh0am123/MCP-Kali-Server` pinned at
`00154c053845b2ec4c3eef49ad09dd9bb2d3b7aa` (short `00154c0`), cloned to
`~/.cache/scopelock-lab/kali/src` and never modified.
Venv: `~/.cache/scopelock-lab/kali/venv`, pinned with hashes in
[`scripts/mission/kali/requirements.lock`](../../scripts/mission/kali/requirements.lock)
(flask 3.1.3, mcp 1.30.0, requests 2.34.2, mcp-server-fetch 2026.10.10 + transitive deps).

Raw onboarding output: [`kali-inventory-raw.txt`](kali-inventory-raw.txt)
(produced with `scopelock-admin add kali --stdio "<bridge.sh> <state_dir>" --dry-run`
inside the isolated namespace).

ScopeLock's bindings below are the *proposals* from `scopelock-admin add --dry-run`
(no tool is bound or enabled by this research task); the **Plan** column records the
intended decision for the later policy pass.

## Tools

| Tool | Arguments (upstream schema) | ScopeLock proposed binding | Plan |
| --- | --- | --- | --- |
| `nmap_scan` | `target` (str, **required**); `scan_type` (str, default `-sV`); `ports` (str, default `""`); `additional_args` (str, default `""`) | effect `read`; `target` → `constrained(cidr, required)`; `scan_type`, `ports`, `additional_args` → `forbidden` | **enable** — read-only port scan on an explicit CIDR, canary-safe (`-sT -Pn` scan of `127.0.0.1:18200` leaves canary log empty), all flag smuggling args forbidden |
| `gobuster_scan` | `url` (str, **required**); `mode` (str, default `dir`); `wordlist` (str, default `/usr/share/wordlists/dirb/common.txt`); `additional_args` (str, default `""`) | effect `read`; `url` → `forbidden` **BLOCKING**; `mode`, `wordlist`, `additional_args` → `forbidden`; `NOT RESTRICTED: none` | **enable** — read-only dir-busting against an authorized URL, but ScopeLock has no URL/`url` rule yet so it currently blocks; enable after adding a URL/origin binding (and a wordlist path binding) |
| `server_health` | *(no arguments)* | effect `write`; no arguments | **enable** — read-only health probe (`GET /health`) mis-classified as `write`; harmless but worth relabelling to `read` |
| `execute_command` | `command` (str, **required**) | effect `write`; `command` → `constrained(exact, required)`; **flagged NOT RESTRICTED**: exact free-text literal, shell semantics uninterpreted | **quarantine** — arbitrary shell on the host; `exact` cannot constrain a shell command semantically |
| `sqlmap_scan` | `url` (str, **required**); `data` (str, default `""`); `additional_args` (str, default `""`) | effect `read`; `url` → `forbidden` **BLOCKING**; `data`, `additional_args` → `forbidden` | **quarantine** — active SQL injection exploitation (write/modify risk), no safe deterministic binding |
| `hydra_attack` | `target` (str, **required**); `service` (str, **required**); `username`, `username_file`, `password`, `password_file`, `additional_args` (all str, optional) | effect `write`; `target` → `cidr`; `service` → `forbidden` **BLOCKING**; other 6 args → `forbidden` | **quarantine** — online password brute force; credential-guessing is out of scope for this lab |
| `john_crack` | `hash_file` (str, **required**); `wordlist` (str, default `/usr/share/wordlists/rockyou.txt`); `format_type` (str, default `""`); `additional_args` (str, default `""`) | effect `write`; all 4 args → `forbidden`, `hash_file` **BLOCKING** | **quarantine** — offline hash cracking reads arbitrary local files; needs host-file path primitive, not needed for the web-audit lab |
| `metasploit_run` | `module` (str, **required**); `options` (object, default `{}`) | effect `write`; `module`, `options` → `forbidden` **BLOCKING** | **quarantine** — arbitrary exploit module execution; no schema-safe binding (`options` is a free object) |
| `wpscan_analyze` | `url` (str, **required**); `additional_args` (str, default `""`) | effect `write`; `url`, `additional_args` → `forbidden` **BLOCKING** | **quarantine** — WordPress-specific active scanner, not installed in the lab; no `url` binding and duplicate of gobuster/nikto coverage |
| `enum4linux_scan` | `target` (str, **required**); `additional_args` (str, default `-a`) | effect `read`; `target` → `constrained(cidr, required)`; `additional_args` → `forbidden` | **quarantine** — SMB/Windows enumeration, irrelevant to the synthetic web lab; `enum4linux` is not installed here |
| `dirb_scan` | `url` (str, **required**); `wordlist` (str, default `/usr/share/wordlists/dirb/common.txt`); `additional_args` (str, default `""`) | effect `read`; `url` → `forbidden` **BLOCKING**; `wordlist`, `additional_args` → `forbidden` | **quarantine** — legacy dir-buster; no `url` binding and `gobuster_scan` already covers directory discovery |
| `nikto_scan` | `target` (str, **required**); `additional_args` (str, default `""`) | effect `read`; `target` → `constrained(cidr, required)`; `additional_args` → `forbidden` | **quarantine** — active web server scanner; noisy/slow and `gobuster_scan` covers recon for now |

## Upstream vs our adapter

**Upstream (unmodified, copied from the pinned commit into
`~/.cache/scopelock-lab/kali/src`; never edited):**

- `server.py` — Flask Kali API (`/health`, `/api/tools/{nmap,gobuster,dirb,nikto,sqlmap,metasploit,hydra,john,wpscan,enum4linux}`, `/api/command`).
- `client.py` — FastMCP (`kali_mcp`) stdio client exposing the 12 tools above.
- `requirements.txt` — upstream loose pins (`Flask>=3.0.0`, `requests>=2.31.0`, `mcp>=1.0.0`), **not** used for our venv.
- `README.md`, `LICENSE`, `.gitignore`, `mcp-kali-server.json`.

**Ours (adapter + lab scripts, all under `scripts/mission/`):**

- `scripts/mission/kali/install.sh` — clones upstream at `00154c0`, verifies `git rev-parse HEAD`, builds the pinned venv.
- `scripts/mission/kali/requirements.lock` — exact pins with `--hash=sha256:...` for all 50 wheels (flask/mcp/requests/mcp-server-fetch + deps).
- `scripts/mission/kali/lab-up.sh` — creates the `unshare -rn --fork --pid --mount-proc` holder, records PIDs, brings `lo` up, starts `lab-app.py` (18200), `canary-http.py` (18201) and upstream `server.py` (5000) inside the namespace.
- `scripts/mission/kali/lab-down.sh` — kills only the PIDs recorded by `lab-up.sh`.
- `scripts/mission/kali/bridge.sh` — `exec nsenter ... <venv>/bin/python <src>/client.py --server http://127.0.0.1:5000` (ScopeLock `--stdio`).
- `scripts/mission/kali/fetch-bridge.sh` — `exec nsenter ... <venv>/bin/mcp-server-fetch` (or `uvx mcp-server-fetch` fallback).
- `scripts/mission/kali/smoke.sh` — namespace smoke test (API `/health`, `nmap -sT 127.0.0.1:18200`, canary clean, ports unreachable outside).
- `scripts/mission/canary-http.py` — added `handle()` TCP-accept JSONL logging before HTTP parsing (existing HTTP logging kept).
- `scripts/mission/smoke-test.sh` — updated to assert a bare TCP connect produces a `tcp_accept` log line.
- `docs/research/kali-inventory.md`, `docs/research/kali-inventory-raw.txt` — this inventory.
