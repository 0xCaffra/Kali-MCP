#!/usr/bin/env python3
"""ARTEX Kali MCP server.

Exposes a small, tightly-guarded set of reconnaissance and scanning tools over
an authenticated streamable-HTTP MCP endpoint for use inside an isolated,
authorized ARTEX training lab.

Design guarantees:
  * No arbitrary shell command execution. Every tool builds a fixed argv and
    runs it through ``safeexec.run`` with ``shell=False`` against an allowlist
    of binaries.
  * Targets are validated and, when a scope is configured, must fall inside the
    lab's allowed hosts/networks before any binary runs.
  * Bearer-token auth is deny-by-default: every HTTP path except /healthz
    requires the token, so the tools cannot be invoked without it.
  * Every run is bounded by a timeout and a returned-output cap.

Use only within isolated and authorized training environments.
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
from pathlib import Path

import uvicorn
from starlette.responses import JSONResponse, PlainTextResponse
from mcp.server.mcpserver import MCPServer

import safeexec
from safeexec import Scope, ToolError

BASE_DIR = Path(__file__).resolve().parent
TOKEN_FILE = BASE_DIR / "mcp.token"
CONFIG_FILE = BASE_DIR / "config.json"

mcp = MCPServer("ARTEX Kali MCP")

# Populated from config.json at startup; empty/unenforced by default.
SCOPE = Scope()


def _load_scope() -> Scope:
    if not CONFIG_FILE.is_file():
        return Scope()
    try:
        cfg = json.loads(CONFIG_FILE.read_text())
    except (OSError, ValueError):
        return Scope()
    entries = cfg.get("scope", []) or []
    enforce = bool(cfg.get("enforce_scope", False))
    try:
        return Scope.from_entries(entries, enforce)
    except ToolError:
        # A malformed scope must fail closed, not silently allow everything.
        return Scope.from_entries([], enforce=True)


def _result(ok: bool, **fields) -> str:
    return json.dumps({"ok": ok, **fields}, indent=2)


def _err(exc: Exception) -> str:
    return _result(False, error=str(exc))


# How much raw stdout to echo back to the agent. The parser gets the full
# (already size-capped) output; this only bounds the token cost of the raw echo.
RAW_EXCERPT_CHARS = 6000


def _excerpt(text: str, limit: int = RAW_EXCERPT_CHARS) -> str:
    text = text or ""
    if len(text) <= limit:
        return text
    return text[:limit] + f"\n[... {len(text) - limit} more chars truncated ...]"


def _envelope(tool, res, *, summary, data=None, target=None, raw=None) -> str:
    """Shape a run into the agent-facing contract: a one-line summary, parsed
    ``data`` where we could extract it, and a bounded raw echo as a fallback."""
    body = {
        "ok": True,
        "tool": tool,
        "summary": summary,
        "returncode": res.returncode,
        "timed_out": res.timed_out,
        "duration_seconds": round(res.duration_seconds, 2),
        "command": [res.binary, *res.args],
    }
    if target is not None:
        body["target"] = target
    if data is not None:
        body["data"] = data
    body["raw"] = _excerpt(res.stdout if raw is None else raw)
    err = (res.stderr or "").strip()
    if err:
        body["stderr"] = _excerpt(err, 1500)
    return json.dumps(body, indent=2)


def _parse(fn, text):
    """Run a best-effort parser. A parse failure never breaks a tool: the
    envelope still carries the raw output, so the agent loses nothing."""
    try:
        return fn(text)
    except Exception:  # noqa: BLE001
        return None


def _target(value: str) -> str:
    return SCOPE.check(value)


def _scoped_url(value: str) -> str:
    """Normalise a URL, scope-check its host, and return a safe absolute URL.

    Accepts a bare host (defaults to http://) or a full http(s) URL. Rejects
    anything whose scheme is not http/https or whose host is out of scope.
    """
    from urllib.parse import urlparse

    raw = value.strip()
    if any(c.isspace() for c in raw) or raw.startswith("-"):
        raise ToolError(f"Rejected URL: {value!r}")
    parsed = urlparse(raw if "://" in raw else f"http://{raw}")
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ToolError(f"Invalid URL: {value!r}")
    _target(parsed.hostname)
    return parsed.geturl()


def _local_path(value: str, *, must_be_dir: bool = False) -> str:
    """Validate an absolute, existing filesystem path for a white-box tool.

    These tools read source/JS the operator placed on the Kali box (a cloned
    repo, files saved by the crawler); they touch no network target, so scope
    does not apply, but the path is still constrained: absolute, no argument
    injection, and it must exist.
    """
    from pathlib import Path as _P

    raw = value.strip()
    if not raw or raw.startswith("-") or "\x00" in raw:
        raise ToolError(f"Rejected path: {value!r}")
    p = _P(raw)
    if not p.is_absolute():
        raise ToolError(f"Path must be absolute: {value!r}")
    if not p.exists():
        raise ToolError(f"Path not found: {value!r}")
    if must_be_dir and not p.is_dir():
        raise ToolError(f"Path is not a directory: {value!r}")
    return str(p)


# --- fetch helpers (for URL-driven JS analysis) -----------------------------

_FETCH_MAX_BYTES = 3 * 1024 * 1024  # total JS pulled per call
_FETCH_MAX_SCRIPTS = 15
_USER_AGENT = "ARTEX-Kali-MCP"  # generic; carries no user data


def _fetch(url: str, *, max_bytes: int, timeout: int) -> tuple[str, str]:
    """Fetch an in-scope URL and return (text, content_type). Bounded in size."""
    import urllib.request

    req = urllib.request.Request(url, headers={"User-Agent": _USER_AGENT})
    with urllib.request.urlopen(req, timeout=min(timeout, 60)) as resp:
        ctype = resp.headers.get("Content-Type", "")
        body = resp.read(max_bytes + 1)
    return body[:max_bytes].decode("utf-8", "replace"), ctype


def _collect_js(url: str, timeout: int) -> str:
    """Return JavaScript for a URL: the file itself if it is JS, otherwise the
    inline and (in-scope, same-host) external scripts of an HTML page."""
    import re
    from urllib.parse import urljoin, urlparse

    text, ctype = _fetch(url, max_bytes=_FETCH_MAX_BYTES, timeout=timeout)
    if "javascript" in ctype or url.split("?", 1)[0].endswith(".js"):
        return text

    chunks: list[str] = []
    for inline in re.findall(r"<script[^>]*>(.*?)</script>", text, re.I | re.S):
        if inline.strip():
            chunks.append(inline)

    base_host = urlparse(url).hostname
    total = sum(len(c) for c in chunks)
    srcs = re.findall(r'<script[^>]+src=["\']?([^"\'> ]+)', text, re.I)
    for src in srcs[:_FETCH_MAX_SCRIPTS]:
        if total >= _FETCH_MAX_BYTES:
            break
        abs_url = urljoin(url, src)
        p = urlparse(abs_url)
        if p.scheme not in ("http", "https") or p.hostname != base_host:
            continue
        try:
            SCOPE.check(p.hostname)
            js, _ = _fetch(abs_url, max_bytes=_FETCH_MAX_BYTES - total, timeout=timeout)
        except Exception:  # noqa: BLE001 - skip a script we cannot fetch
            continue
        chunks.append(js)
        total += len(js)
    return "\n".join(chunks)


# --- best-effort output parsers ---------------------------------------------
# The parsing logic lives in the dependency-free ``parsers`` module so it can be
# unit-tested without uvicorn/mcp (see selftest.py). Short aliases keep the tool
# bodies readable.

import parsers

_p_nmap = parsers.parse_nmap_xml
_p_jsonl = parsers.parse_jsonl
_p_lines = parsers.parse_lines
_p_gobuster = parsers.parse_gobuster


# --- tools ------------------------------------------------------------------


@mcp.tool()
def lab_status() -> str:
    """Verify MCP diagnostic server functionality."""
    return "ARTEX Kali MCP server is operational."


@mcp.tool()
def lab_info() -> str:
    """Report available tools, the enforced target scope, and run limits."""
    info = {
        "ok": True,
        "tools": [
            "nmap_scan", "httpx_probe", "whatweb_scan",
            "nuclei_scan", "ffuf_dir", "dns_lookup",
            "nikto_scan", "gobuster_vhost", "gobuster_dns",
            "sqlmap_test", "wpscan_scan", "katana_crawl", "http_request",
            "semgrep_scan", "retire_scan", "jsluice_scan",
            "linkfinder_scan", "secretfinder_scan",
        ],
        "scope_enforced": SCOPE.enforce,
        "scope_hosts": sorted(SCOPE.hosts),
        "scope_networks": [str(n) for n in SCOPE.networks],
        "max_timeout_seconds": safeexec.MAX_TIMEOUT_SECONDS,
        "max_output_bytes": safeexec.MAX_OUTPUT_BYTES,
    }
    return json.dumps(info, indent=2)


@mcp.tool()
def nmap_scan(
    target: str,
    ports: str = "",
    service_detection: bool = True,
    timeout: int = 600,
) -> str:
    """Run an nmap TCP scan against a single in-scope host or IP.

    Args:
        target: Host or IP to scan. Must be within the lab scope if one is set.
        ports: Optional nmap port spec, e.g. "1-1000" or "22,80,443". Empty
            scans nmap's default top ports.
        service_detection: Enable version/service detection (-sV).
        timeout: Seconds before the scan is killed (capped by the server).
    """
    try:
        host = _target(target)
        args = ["-Pn", "-T4"]
        if service_detection:
            args.append("-sV")
        ports = ports.strip()
        if ports:
            if not all(c.isdigit() or c in ",-" for c in ports):
                raise ToolError(f"Invalid port spec: {ports!r}")
            args += ["-p", ports]
        args += ["-oX", "-", host]
        res = safeexec.run("nmap", args, timeout=timeout)
        ports = _parse(_p_nmap, res.stdout)
        if ports is None:
            summary = "scan ran; could not parse ports (see raw)"
        else:
            listed = ",".join(str(p["port"]) for p in ports[:20])
            summary = f"{len(ports)} open port(s)" + (f": {listed}" if listed else "")
        return _envelope("nmap_scan", res, summary=summary, data=ports, target=host)
    except Exception as exc:  # noqa: BLE001 - surfaced to the caller as JSON
        return _err(exc)


@mcp.tool()
def httpx_probe(target: str, path: str = "/", timeout: int = 120) -> str:
    """Probe an HTTP(S) service with httpx and report status, title and tech.

    Args:
        target: Host or IP. Must be within the lab scope if one is set.
        path: Request path, must start with '/'.
        timeout: Seconds before the probe is killed.
    """
    try:
        host = _target(target)
        if not path.startswith("/") or any(c.isspace() for c in path):
            raise ToolError(f"Invalid path: {path!r}")
        args = [
            "-u", host, "-path", path, "-silent",
            "-status-code", "-title", "-tech-detect", "-web-server", "-json",
        ]
        res = safeexec.run("httpx", args, timeout=timeout)
        rows = _parse(_p_jsonl, res.stdout)
        summary = parsers.summarize_httpx(rows or [])
        return _envelope("httpx_probe", res, summary=summary, data=rows, target=host)
    except Exception as exc:  # noqa: BLE001
        return _err(exc)


@mcp.tool()
def whatweb_scan(target: str, timeout: int = 120) -> str:
    """Fingerprint a web target's technologies with WhatWeb.

    Args:
        target: Host, IP or URL fragment. Must be within the lab scope if set.
        timeout: Seconds before the scan is killed.
    """
    try:
        host = _target(target)
        args = ["--no-errors", "-a", "3", "--log-json=-", host]
        res = safeexec.run("whatweb", args, timeout=timeout)
        tech = _parse(parsers.parse_whatweb, res.stdout)
        summary = (f"{len(tech)} technologies: {', '.join(tech[:15])}"
                   if tech else "no technologies parsed (see raw)")
        return _envelope("whatweb_scan", res, summary=summary,
                         data=tech, target=host)
    except Exception as exc:  # noqa: BLE001
        return _err(exc)


@mcp.tool()
def nuclei_scan(
    target: str,
    severity: str = "medium,high,critical",
    tags: str = "",
    timeout: int = 900,
) -> str:
    """Run nuclei templates against an in-scope target.

    Args:
        target: Host or IP. Must be within the lab scope if one is set.
        severity: Comma list from info,low,medium,high,critical.
        tags: Optional comma list of template tags, e.g. "cve,exposure".
        timeout: Seconds before the scan is killed.
    """
    try:
        host = _target(target)
        allowed_sev = {"info", "low", "medium", "high", "critical"}
        sev = [s.strip() for s in severity.split(",") if s.strip()]
        if not sev or any(s not in allowed_sev for s in sev):
            raise ToolError(f"Invalid severity: {severity!r}")
        args = ["-u", host, "-severity", ",".join(sev), "-jsonl", "-silent"]
        tags = tags.strip()
        if tags:
            if not all(c.isalnum() or c in ",-_" for c in tags):
                raise ToolError(f"Invalid tags: {tags!r}")
            args += ["-tags", tags]
        res = safeexec.run("nuclei", args, timeout=timeout)
        findings, summary = parsers.shape_nuclei(_parse(_p_jsonl, res.stdout))
        return _envelope("nuclei_scan", res, summary=summary,
                         data=findings, target=host)
    except Exception as exc:  # noqa: BLE001
        return _err(exc)


@mcp.tool()
def ffuf_dir(
    url: str,
    wordlist: str = "/usr/share/wordlists/dirb/common.txt",
    extensions: str = "",
    timeout: int = 600,
) -> str:
    """Directory/content brute force with ffuf against an in-scope URL.

    The FUZZ keyword is appended to the URL automatically if absent.

    Args:
        url: Base URL such as http://host/ (host must be in scope).
        wordlist: Absolute path to a wordlist present in the lab image.
        extensions: Optional comma list like ".php,.bak".
        timeout: Seconds before the run is killed.
    """
    try:
        from urllib.parse import urlparse

        parsed = urlparse(url if "://" in url else f"http://{url}")
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ToolError(f"Invalid URL: {url!r}")
        _target(parsed.hostname)  # scope check on the host component
        fuzz_url = url if "FUZZ" in url else url.rstrip("/") + "/FUZZ"

        wl = Path(wordlist)
        if not wl.is_absolute() or not wl.is_file():
            raise ToolError(f"Wordlist not found: {wordlist!r}")

        args = ["-u", fuzz_url, "-w", str(wl), "-s"]
        extensions = extensions.strip()
        if extensions:
            if not all(c.isalnum() or c in ".," for c in extensions):
                raise ToolError(f"Invalid extensions: {extensions!r}")
            args += ["-e", extensions]
        res = safeexec.run("ffuf", args, timeout=timeout)
        # -s prints one matched path/word per line.
        hits = _parse(_p_lines, res.stdout) or []
        summary = f"{len(hits)} path(s) found" + (
            f": {', '.join(hits[:15])}" if hits else "")
        return _envelope("ffuf_dir", res, summary=summary,
                         data=hits, target=parsed.hostname)
    except Exception as exc:  # noqa: BLE001
        return _err(exc)


@mcp.tool()
def dns_lookup(name: str, record_type: str = "A", timeout: int = 30) -> str:
    """Resolve DNS records for an in-scope name with dig.

    Args:
        name: Hostname to resolve (must be in scope if a scope is set).
        record_type: One of A, AAAA, MX, TXT, NS, CNAME, SOA.
        timeout: Seconds before the lookup is killed.
    """
    try:
        host = _target(name)
        rtype = record_type.strip().upper()
        if rtype not in {"A", "AAAA", "MX", "TXT", "NS", "CNAME", "SOA"}:
            raise ToolError(f"Unsupported record type: {record_type!r}")
        args = ["+short", host, rtype]
        res = safeexec.run("dig", args, timeout=timeout)
        records = _parse(_p_lines, res.stdout) or []
        summary = f"{len(records)} {rtype} record(s)" + (
            f": {', '.join(records[:10])}" if records else "")
        return _envelope("dns_lookup", res, summary=summary,
                         data=records, target=host)
    except Exception as exc:  # noqa: BLE001
        return _err(exc)


# --- web tools --------------------------------------------------------------


@mcp.tool()
def nikto_scan(target: str, port: int = 80, ssl: bool = False, timeout: int = 900) -> str:
    """Run a Nikto web server scan against an in-scope host.

    Args:
        target: Host or IP (must be in scope if a scope is set).
        port: TCP port of the web service (1-65535).
        ssl: Force TLS even when the port is not the default 443.
        timeout: Seconds before the scan is killed.
    """
    try:
        host = _target(target)
        if not 1 <= int(port) <= 65535:
            raise ToolError(f"Invalid port: {port!r}")
        args = ["-host", host, "-port", str(int(port)), "-nointeractive", "-ask", "no"]
        if ssl:
            args.append("-ssl")
        # Keep Nikto inside the server's own ceiling.
        args += ["-maxtime", str(min(int(timeout), safeexec.MAX_TIMEOUT_SECONDS))]
        res = safeexec.run("nikto", args, timeout=timeout)
        findings = _parse(parsers.parse_nikto, res.stdout) or []
        summary = f"{len(findings)} Nikto item(s)"
        return _envelope("nikto_scan", res, summary=summary,
                         data=findings, target=host)
    except Exception as exc:  # noqa: BLE001
        return _err(exc)


@mcp.tool()
def gobuster_vhost(
    url: str,
    wordlist: str = "/usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt",
    timeout: int = 600,
) -> str:
    """Enumerate virtual hosts on an in-scope web server with gobuster.

    Args:
        url: Base URL such as http://host/ (host must be in scope).
        wordlist: Absolute path to a wordlist present in the lab image.
        timeout: Seconds before the run is killed.
    """
    try:
        full = _scoped_url(url)
        from pathlib import Path as _P

        wl = _P(wordlist)
        if not wl.is_absolute() or not wl.is_file():
            raise ToolError(f"Wordlist not found: {wordlist!r}")
        args = ["vhost", "-u", full, "-w", str(wl), "-q", "--no-color", "-z"]
        res = safeexec.run("gobuster", args, timeout=timeout)
        found = _parse(_p_gobuster, res.stdout) or []
        summary = f"{len(found)} vhost(s)" + (f": {', '.join(found[:15])}" if found else "")
        return _envelope("gobuster_vhost", res, summary=summary, data=found, target=full)
    except Exception as exc:  # noqa: BLE001
        return _err(exc)


@mcp.tool()
def gobuster_dns(
    domain: str,
    wordlist: str = "/usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt",
    timeout: int = 600,
) -> str:
    """Brute-force subdomains of an in-scope domain with gobuster.

    Args:
        domain: Apex domain such as lab.local (must be in scope if set).
        wordlist: Absolute path to a wordlist present in the lab image.
        timeout: Seconds before the run is killed.
    """
    try:
        host = _target(domain)
        from pathlib import Path as _P

        wl = _P(wordlist)
        if not wl.is_absolute() or not wl.is_file():
            raise ToolError(f"Wordlist not found: {wordlist!r}")
        args = ["dns", "-d", host, "-w", str(wl), "-q", "--no-color", "-z"]
        res = safeexec.run("gobuster", args, timeout=timeout)
        found = _parse(_p_gobuster, res.stdout) or []
        summary = f"{len(found)} subdomain(s)" + (f": {', '.join(found[:15])}" if found else "")
        return _envelope("gobuster_dns", res, summary=summary, data=found, target=host)
    except Exception as exc:  # noqa: BLE001
        return _err(exc)


@mcp.tool()
def sqlmap_test(
    url: str,
    data: str = "",
    level: int = 1,
    risk: int = 1,
    timeout: int = 900,
) -> str:
    """Test an in-scope URL for SQL injection with sqlmap (non-interactive).

    Runs with --batch and never escalates to OS/file takeover flags. Use only
    against lab targets you are authorized to test.

    Args:
        url: Target URL, may include query parameters (host must be in scope).
        data: Optional POST body to test, e.g. "user=a&pass=b".
        level: sqlmap test level 1-5.
        risk: sqlmap risk 1-3.
        timeout: Seconds before the run is killed.
    """
    try:
        full = _scoped_url(url)
        if not 1 <= int(level) <= 5:
            raise ToolError(f"level must be 1-5, got {level!r}")
        if not 1 <= int(risk) <= 3:
            raise ToolError(f"risk must be 1-3, got {risk!r}")
        args = [
            "-u", full, "--batch", "--disable-coloring", "--flush-session",
            "--level", str(int(level)), "--risk", str(int(risk)),
        ]
        data = data.strip()
        if data:
            if "\n" in data or "\r" in data:
                raise ToolError("Newline in POST data.")
            args += ["--data", data]
        res = safeexec.run("sqlmap", args, timeout=timeout)
        info = _parse(parsers.parse_sqlmap, res.stdout) or {}
        if info.get("vulnerable"):
            params = ", ".join(info.get("parameters", []))
            summary = f"SQL injection FOUND: {params}" if params else "SQL injection FOUND"
        else:
            summary = "no SQL injection detected"
        return _envelope("sqlmap_test", res, summary=summary, data=info, target=full)
    except Exception as exc:  # noqa: BLE001
        return _err(exc)


@mcp.tool()
def wpscan_scan(url: str, enumerate: str = "vp", timeout: int = 900) -> str:
    """Scan an in-scope WordPress site with WPScan.

    Args:
        url: WordPress base URL (host must be in scope if a scope is set).
        enumerate: WPScan --enumerate spec, e.g. "vp" (vuln plugins),
            "vt" (vuln themes), "u" (users). Letters/commas only.
        timeout: Seconds before the scan is killed.
    """
    try:
        full = _scoped_url(url)
        enum = enumerate.strip()
        if enum and not all(c.isalnum() or c == "," for c in enum):
            raise ToolError(f"Invalid enumerate spec: {enumerate!r}")
        args = ["--url", full, "--no-banner", "--format", "json",
                "--random-user-agent"]
        if enum:
            args += ["--enumerate", enum]
        res = safeexec.run("wpscan", args, timeout=timeout)
        info = _parse(parsers.parse_wpscan, res.stdout)
        if info is None:
            summary = "scan ran; could not parse JSON (see raw)"
        else:
            summary = (f"WP {info.get('wp_version') or '?'}, "
                       f"{len(info.get('plugins', []))} plugin(s), "
                       f"{info.get('vulnerability_count', 0)} vuln(s), "
                       f"{len(info.get('users', []))} user(s)")
        return _envelope("wpscan_scan", res, summary=summary, data=info, target=full)
    except Exception as exc:  # noqa: BLE001
        return _err(exc)


@mcp.tool()
def katana_crawl(url: str, depth: int = 2, js_crawl: bool = True, timeout: int = 300) -> str:
    """Crawl an in-scope site with katana and return discovered URLs.

    Args:
        url: Seed URL (host must be in scope if a scope is set).
        depth: Crawl depth, 1-5.
        js_crawl: Parse JavaScript for endpoints (-jc).
        timeout: Seconds before the crawl is killed.
    """
    try:
        full = _scoped_url(url)
        if not 1 <= int(depth) <= 5:
            raise ToolError(f"depth must be 1-5, got {depth!r}")
        args = ["-u", full, "-d", str(int(depth)), "-silent", "-nc"]
        if js_crawl:
            args.append("-jc")
        res = safeexec.run("katana", args, timeout=timeout)
        urls = _parse(_p_lines, res.stdout) or []
        summary = f"{len(urls)} URL(s) discovered"
        return _envelope("katana_crawl", res, summary=summary, data=urls, target=full)
    except Exception as exc:  # noqa: BLE001
        return _err(exc)


@mcp.tool()
def http_request(
    url: str,
    method: str = "GET",
    headers: list[str] | None = None,
    data: str = "",
    timeout: int = 60,
) -> str:
    """Send a single raw HTTP request to an in-scope URL with curl.

    Returns response headers and body (follows no redirects). Useful for probing
    a specific endpoint, header, or verb during manual-style web testing.

    Args:
        url: Target URL (host must be in scope if a scope is set).
        method: One of GET, POST, HEAD, OPTIONS, PUT, DELETE, PATCH.
        headers: Optional list of "Name: value" header strings.
        data: Optional request body (sent with -d).
        timeout: Seconds before the request is killed.
    """
    try:
        full = _scoped_url(url)
        verb = method.strip().upper()
        if verb not in {"GET", "POST", "HEAD", "OPTIONS", "PUT", "DELETE", "PATCH"}:
            raise ToolError(f"Unsupported method: {method!r}")
        args = ["-sS", "-i", "--max-time", str(min(int(timeout), 300)),
                "-X", verb]
        for h in headers or []:
            if not isinstance(h, str) or "\n" in h or "\r" in h or ":" not in h:
                raise ToolError(f"Invalid header: {h!r}")
            args += ["-H", h]
        data = data.strip()
        if data:
            if "\n" in data or "\r" in data:
                raise ToolError("Newline in request body.")
            args += ["--data", data]
        args.append(full)
        res = safeexec.run("curl", args, timeout=timeout)
        info = _parse(parsers.parse_http, res.stdout) or {}
        summary = (f"HTTP {info.get('status', '?')}, "
                   f"{info.get('body_bytes', 0)} body bytes")
        return _envelope("http_request", res, summary=summary, data=info, target=full)
    except Exception as exc:  # noqa: BLE001
        return _err(exc)


# --- JavaScript / source analysis -------------------------------------------


@mcp.tool()
def semgrep_scan(path: str, config: str = "auto", timeout: int = 900) -> str:
    """Run Semgrep static analysis over a source tree on the Kali box.

    Operates on a local path (e.g. a cloned repository), not a live URL.

    Args:
        path: Absolute path to a file or directory to scan.
        config: A Semgrep ruleset from an allowlist: auto, p/security-audit,
            p/owasp-top-ten, p/javascript, p/python, p/secrets, p/ci.
        timeout: Seconds before the scan is killed.
    """
    try:
        target_path = _local_path(path)
        allowed_cfg = {
            "auto", "p/security-audit", "p/owasp-top-ten",
            "p/javascript", "p/python", "p/secrets", "p/ci",
        }
        cfg = config.strip()
        if cfg not in allowed_cfg:
            raise ToolError(f"Config not permitted: {config!r}")
        args = ["--config", cfg, "--json", "--quiet", "--no-git-ignore", target_path]
        res = safeexec.run("semgrep", args, timeout=timeout)
        findings = _parse(parsers.parse_semgrep, res.stdout)
        if findings is None:
            summary = "scan ran; could not parse JSON (see raw)"
        else:
            by_sev = {}
            for f in findings:
                by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
            summary = f"{len(findings)} finding(s)" + (f": {by_sev}" if findings else "")
        return _envelope("semgrep_scan", res, summary=summary,
                         data=findings, target=target_path)
    except Exception as exc:  # noqa: BLE001
        return _err(exc)


@mcp.tool()
def retire_scan(path: str, timeout: int = 300) -> str:
    """Scan a local JS project/directory for vulnerable libraries with Retire.js.

    Point it at files saved by the crawler or a checked-out frontend.

    Args:
        path: Absolute path to a directory or JS file to scan.
        timeout: Seconds before the scan is killed.
    """
    try:
        target_path = _local_path(path)
        args = ["--path", target_path, "--outputformat", "json", "--outputpath", "/dev/stdout"]
        res = safeexec.run("retire", args, timeout=timeout)
        vulns = _parse(parsers.parse_retire, res.stdout)
        if vulns is None:
            summary = "scan ran; could not parse JSON (see raw)"
        else:
            summary = f"{len(vulns)} vulnerable JS component finding(s)"
        return _envelope("retire_scan", res, summary=summary,
                         data=vulns, target=target_path)
    except Exception as exc:  # noqa: BLE001
        return _err(exc)


@mcp.tool()
def jsluice_scan(url: str, mode: str = "urls", timeout: int = 120) -> str:
    """Extract URLs or secrets from a target's JavaScript with jsluice.

    URL-driven: fetches the JS (the file itself, or the inline + in-scope
    external scripts of an HTML page) and analyses it in one call.

    Args:
        url: In-scope URL (host must be in scope if a scope is set).
        mode: "urls" or "secrets".
        timeout: Seconds before the run is killed.
    """
    import os as _os
    import tempfile

    tmp = None
    try:
        full = _scoped_url(url)
        m = mode.strip().lower()
        if m not in {"urls", "secrets"}:
            raise ToolError(f"mode must be 'urls' or 'secrets', got {mode!r}")
        js = _collect_js(full, timeout)
        if not js.strip():
            raise ToolError("No JavaScript found at the target URL.")
        fd, tmp = tempfile.mkstemp(suffix=".js")
        with _os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(js)
        res = safeexec.run("jsluice", [m, tmp], timeout=timeout)
        rows = _parse(_p_jsonl, res.stdout) or []
        summary = f"{len(rows)} {m} item(s) from JS"
        return _envelope("jsluice_scan", res, summary=summary, data=rows, target=full)
    except Exception as exc:  # noqa: BLE001
        return _err(exc)
    finally:
        if tmp and _os.path.exists(tmp):
            _os.unlink(tmp)


@mcp.tool()
def linkfinder_scan(url: str, timeout: int = 180) -> str:
    """Discover endpoints referenced in a target's JavaScript with LinkFinder.

    URL-driven: LinkFinder fetches and parses the target's JS itself.

    Args:
        url: In-scope URL whose JS should be parsed (host must be in scope).
        timeout: Seconds before the run is killed.
    """
    try:
        full = _scoped_url(url)
        args = ["-i", full, "-o", "cli"]
        res = safeexec.run("linkfinder", args, timeout=timeout)
        endpoints = _parse(_p_lines, res.stdout) or []
        summary = f"{len(endpoints)} endpoint(s) found"
        return _envelope("linkfinder_scan", res, summary=summary,
                         data=endpoints, target=full)
    except Exception as exc:  # noqa: BLE001
        return _err(exc)


@mcp.tool()
def secretfinder_scan(url: str, timeout: int = 180) -> str:
    """Search a target's JavaScript for exposed secrets/API keys with SecretFinder.

    URL-driven: SecretFinder fetches and parses the target's JS itself.

    Args:
        url: In-scope URL whose JS should be parsed (host must be in scope).
        timeout: Seconds before the run is killed.
    """
    try:
        full = _scoped_url(url)
        args = ["-i", full, "-o", "cli"]
        res = safeexec.run("secretfinder", args, timeout=timeout)
        secrets_found = _parse(_p_lines, res.stdout) or []
        summary = f"{len(secrets_found)} potential secret line(s)"
        return _envelope("secretfinder_scan", res, summary=summary,
                         data=secrets_found, target=full)
    except Exception as exc:  # noqa: BLE001
        return _err(exc)


# --- auth middleware --------------------------------------------------------


# Only these HTTP paths are reachable without the bearer token. Everything
# else — the MCP transport and any other path the app might expose — is denied
# by default unless the exact token is presented.
PUBLIC_PATHS = frozenset({b"/healthz"})


class BearerAuth:
    """Deny-by-default bearer-token gate in front of the ASGI app.

    Every HTTP request must carry ``Authorization: Bearer <token>`` except the
    public liveness paths in ``PUBLIC_PATHS``. The token is never reachable from
    the outside, so without it the tools cannot be invoked at all — an
    unauthenticated request gets 401 regardless of which path it targets.
    """

    def __init__(self, app, token: str):
        self.app = app
        self.expected = f"Bearer {token}".encode()

    def _authorized(self, scope) -> bool:
        import hashlib

        supplied = dict(scope["headers"]).get(b"authorization", b"")
        # Constant-time compare on a fixed-length digest avoids leaking the
        # token length and avoids an early-exit timing side channel.
        return secrets.compare_digest(
            hashlib.sha256(supplied).digest(),
            hashlib.sha256(self.expected).digest(),
        )

    async def __call__(self, scope, receive, send):
        # Only HTTP is gated; lifespan/startup events pass through untouched.
        if scope["type"] == "http":
            path = scope.get("path", "").encode()

            if path in PUBLIC_PATHS:
                await PlainTextResponse("ok").__call__(scope, receive, send)
                return

            if not self._authorized(scope):
                await JSONResponse(
                    {"error": "Unauthorized"},
                    status_code=401,
                    headers={"WWW-Authenticate": "Bearer"},
                ).__call__(scope, receive, send)
                return

        await self.app(scope, receive, send)


def main() -> None:
    global SCOPE

    parser = argparse.ArgumentParser(description="ARTEX Kali MCP server")
    parser.add_argument("--host", required=True)
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args()

    if TOKEN_FILE.is_symlink():
        raise RuntimeError("Token file must not be a symbolic link.")
    token = TOKEN_FILE.read_text().strip()
    if len(token) < 32:
        raise RuntimeError("Invalid authentication token.")

    SCOPE = _load_scope()
    if SCOPE.enforce:
        print(f"[scope] enforcing {len(SCOPE.hosts)} host(s), "
              f"{len(SCOPE.networks)} network(s)")
    else:
        print("[scope] no target restriction configured (enforce_scope=false)")

    app = mcp.streamable_http_app(host=args.host, streamable_http_path="/mcp")
    app = BearerAuth(app, token)

    uvicorn.run(app, host=args.host, port=args.port)


if __name__ == "__main__":
    main()
