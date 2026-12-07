# ARTEX Kali MCP

**Version:** 1.1.0

**BUILD - DEPLOY - PRACTICE - BREAK - REPEAT**

## Overview

ARTEX Kali MCP connects ARTEX to an authenticated MCP server on
Kali Linux and exposes a small, tightly-guarded set of reconnaissance and
scanning tools to ARTEX's autonomous workers.

Use this software only within isolated and authorized training environments.

## What changed from 1.0.0

1.0.0 shipped a single diagnostic tool (`lab_status`). 1.1.0 turns the server
into a usable, defensible lab toolbox:

- **Real tools** exposed as MCP tools (see below) instead of diagnostics only.
- **No arbitrary shell execution.** Every tool builds a fixed `argv` list and
  runs it through `safeexec.run` with `shell=False` against an allowlist of
  binaries. There is no code path to a shell string.
- **Target scope.** `config.json` can carry a `scope` allowlist of hosts/CIDRs
  with `enforce_scope`. When enforced, any target outside the lab is rejected
  before a binary launches. A malformed scope fails closed.
- **Run limits.** Per-call timeout (capped at 1800 s) and a 512 KiB output cap,
  so a worker cannot wedge the service or flood a response.
- **Configurable port** (`--port`) and **multi-network ARTEX** handling
  (`--network`), fixing the 1.0.0 assumption of exactly one Docker network.
- **Public `/healthz`** so the service and validator can check liveness without
  the bearer token; auth still guards the `/mcp` path.
- **Hardened auth compare** over a SHA-256 digest (no length leak).
- **Agent-friendly output.** Each tool returns a one-line `summary` plus parsed
  `data` (open ports, found URLs, findings by severity, …) so an ARTEX worker
  can act without re-parsing raw text. The raw output is still echoed but
  trimmed to ~6 KB to keep token cost down; the parser works on the full
  (size-capped) output and never breaks a tool if it fails.

## Tools

| Tool | Binary | Purpose |
| --- | --- | --- |
| `lab_status` | — | Liveness check |
| `lab_info` | — | List tools, active scope, limits |
| `nmap_scan` | nmap | TCP port/service scan of one host |
| `httpx_probe` | httpx | HTTP status/title/tech of a target |
| `whatweb_scan` | whatweb | Web technology fingerprint |
| `nuclei_scan` | nuclei | Template-based vulnerability scan |
| `ffuf_dir` | ffuf | Directory/content brute force |
| `dns_lookup` | dig | DNS record lookup |
| `nikto_scan` | nikto | Web server misconfiguration scan |
| `gobuster_vhost` | gobuster | Virtual-host enumeration |
| `gobuster_dns` | gobuster | Subdomain brute force |
| `sqlmap_test` | sqlmap | SQL injection test (--batch, non-interactive) |
| `wpscan_scan` | wpscan | WordPress vuln/user enumeration |
| `katana_crawl` | katana | Crawl a site and collect URLs/endpoints |
| `http_request` | curl | Single raw HTTP request (verb/headers/body) |
| `linkfinder_scan` | linkfinder | Endpoints referenced in a target's JS (by URL) |
| `secretfinder_scan` | secretfinder | Exposed secrets/API keys in a target's JS (by URL) |
| `jsluice_scan` | jsluice | URLs/secrets from a target's JS (by URL) |
| `retire_scan` | retire | Vulnerable JS libraries in a local path |
| `semgrep_scan` | semgrep | Static code analysis over a local source tree |

Each tool returns JSON: `{ok, tool, summary, data, command, returncode,
timed_out, duration_seconds, raw, stderr}` — `summary` is a one-liner, `data`
is the parsed result (or `null` if parsing failed), and `raw` is the trimmed
raw output. Install the matching Kali packages
(`nmap`, `httpx-toolkit`/`httpx`, `whatweb`, `nuclei`, `ffuf`, `dnsutils`,
`nikto`, `gobuster`, `sqlmap`, `wpscan`, `katana`, `curl`, `jsluice`,
`linkfinder`, `secretfinder`, `retire` (retire.js), `semgrep`, plus `seclists`
for the default gobuster wordlists) in the host or image you run the server on.
A tool whose binary is missing returns a clear error instead of crashing, so
you can install only the ones your lab needs. `linkfinder`/`secretfinder` must
be exposed as CLI commands on `PATH` (a wrapper around their `.py`).

Two tool families:

- **Black-box (by URL/host).** `nmap_scan`, `httpx_probe`, `whatweb_scan`,
  `nuclei_scan`, `ffuf_dir`, `dns_lookup`, `nikto_scan`, `gobuster_*`,
  `sqlmap_test`, `wpscan_scan`, `katana_crawl`, `http_request`,
  `linkfinder_scan`, `secretfinder_scan`, `jsluice_scan` — all resolve their
  URL/host through the same scope check, so with `enforce_scope` on they refuse
  any target outside the lab before launching. `jsluice_scan` fetches the
  target's JS (the file itself, or the inline + in-scope external scripts of an
  HTML page) and analyses it in one call — the agent passes only a URL.
- **White-box (by local path).** `retire_scan`, `semgrep_scan` read source/JS
  the operator placed on the Kali box (a cloned repo, files saved by the
  crawler). They touch no network target; the path must be absolute and exist.
  `semgrep_scan` only accepts an allowlisted ruleset.

A typical ARTEX web flow: `httpx_probe`/`whatweb_scan` to fingerprint →
`katana_crawl` for URLs → `jsluice_scan`/`linkfinder_scan`/`secretfinder_scan`
on interesting pages → `nuclei_scan`/`sqlmap_test`/`nikto_scan` to confirm, with
`http_request` for targeted manual checks that become evidence for a finding.

## Requirements

- Kali Linux, Python 3.11+, Docker Engine + Compose, a running ARTEX container
- A systemd user session, sudo for Docker inspection

## Installation

```bash
python3 install.py                       # default port 8000, no scope
python3 install.py --port 8800 \
  --scope 10.0.2.0/24,target.lab --enforce-scope
```

If ARTEX is attached to more than one Docker network the installer lists them
and asks you to pick one with `--network NAME`.

The installer generates a 0600 auth token, writes `config.json`, and deploys a
`--user` systemd service (`NoNewPrivileges`, `UMask=0077`). Existing tokens and
scope are preserved across reinstalls.

## Validation

```bash
.venv/bin/python validate.py
```

Expected tail:

```text
VALIDATION SUCCESSFUL
ARTEX Kali MCP server is operational.
```

`validate.py` needs a live lab (ARTEX container, systemd service, the MCP SDK).
To check just the output parsers — no lab, no dependencies, runs on any OS —
use the self-test:

```bash
python3 selftest.py
```

It feeds each parser a representative tool output and asserts the structured
`data` it produces, so output-format drift between tool versions is caught early.
Expected tail: `SELFTEST OK: 14 parser case(s) passed`. The httpx and nuclei
cases also cover how the server turns parsed rows into the `summary` line.

## ARTEX configuration

1. ARTEX  UI →management **System → MCP** → add an HTTP remote MCP server.
2. Name it `ARTEX Kali MCP`.
3. Endpoint: `cat config.json` (the `endpoint` value).
4. Header: `Authorization=Bearer <token>` from `cat mcp.token`.
5. Save and enable automatic tool discovery.

> The endpoint binds to the Docker gateway (an RFC1918 address). ARTEX's MCP
> client allows RFC1918 but blocks loopback/link-local/metadata unless
> `ARTEX_MCP_ALLOW_LOCAL` is set, so the gateway address is the one that works
> without changing ARTEX.

## Authentication & access control

**The bearer token is the only thing standing between the network and these
tools. Without it, nobody can invoke anything.**

- **Deny by default.** Every HTTP request to the server must carry
  `Authorization: Bearer <token>`. The one exception is `GET /healthz`, which
  only ever returns `ok` and exposes nothing. Any other path — the `/mcp`
  transport included — returns `401 Unauthorized` without a valid token. The
  check is a constant-time compare over a SHA-256 digest, so it leaks neither
  the token nor its length and has no timing side channel.
- **Where the token lives.** `install.py` generates it once with
  `secrets.token_urlsafe(32)` (256 bits of entropy) into `mcp.token`, with
  permissions locked to `0600` (owner read/write only). The server refuses to
  start if the file is a symlink or the token is shorter than 32 chars.
- **Who can reach the port.** The server binds only to the Docker gateway IP,
  so the socket is reachable from the ARTEX container and the host — not from
  the public internet. The token still gates every request on top of that.
- **Keep it secret.** `mcp.token` and `config.json` are in `.gitignore`; never
  commit them, paste them, or share them. Treat the token like a password.
- **Give it to ARTEX.** Copy it into the connector's auth header:

  ```bash
  cat mcp.token
  # ARTEX → System → MCP → header:  Authorization=Bearer <paste token here>
  ```

- **Rotate it.** To invalidate the current token and issue a new one, delete
  the file and reinstall, then update the header in ARTEX:

  ```bash
  rm mcp.token && python3 install.py
  ```

  (A normal reinstall *keeps* the existing token; only removing the file forces
  a new one.) Restart afterwards if the service was already running:

  ```bash
  systemctl --user restart artex-kali-mcp.service
  ```

You can confirm the lockdown yourself — both must return `401`:

```bash
ENDPOINT=$(python3 -c "import json;print(json.load(open('config.json'))['endpoint'])")
curl -s -o /dev/null -w '%{http_code}\n' "$ENDPOINT"                                  # no token  -> 401
curl -s -o /dev/null -w '%{http_code}\n' -H 'Authorization: Bearer wrong' "$ENDPOINT" # bad token -> 401
```

## Service management

```bash
systemctl --user status  artex-kali-mcp.service
systemctl --user restart artex-kali-mcp.service
journalctl  --user -u    artex-kali-mcp.service -n 50
```

## Uninstallation

```bash
python3 uninstall.py
```

Removes the service, token, config and venv. ARTEX and source files are kept;
remove the ARTEX connector manually.

## Security controls

- Deny-by-default bearer auth: every path except `/healthz` needs the token
- Randomly generated 256-bit token, `0600` file, SHA-256 constant-time compare
- Allowlisted binaries only; no shell, no free-form command string
- Optional enforced target scope (hosts + CIDRs), fails closed when malformed
- Per-call timeout and output cap
- Docker gateway-specific binding, systemd ownership verification,
  `NoNewPrivileges`
- Sensitive files (`mcp.token`, `config.json`) excluded from Git

Never publish or share authentication tokens.
