#!/usr/bin/env python3
"""Pure, dependency-free parsers for tool output.

Kept separate from ``kali_mcp_server`` (which imports uvicorn/mcp) so they can
be unit-tested in isolation by ``selftest.py`` without a running lab. Every
function takes the tool's stdout as text and returns structured data; callers
wrap them in a best-effort guard, so a parser may assume well-formed input and
simply raise on anything else.
"""

from __future__ import annotations

import json


def parse_nmap_xml(xml_text: str) -> list[dict]:
    """Open TCP/UDP ports from nmap's ``-oX -`` XML output."""
    import xml.etree.ElementTree as ET

    root = ET.fromstring(xml_text)
    ports: list[dict] = []
    for port in root.iter("port"):
        state = port.find("state")
        if state is None or state.get("state") != "open":
            continue
        svc = port.find("service")
        ports.append({
            "port": int(port.get("portid")),
            "proto": port.get("protocol"),
            "service": (svc.get("name") if svc is not None else "") or "",
            "version": " ".join(
                v for v in (
                    svc.get("product") if svc is not None else "",
                    svc.get("version") if svc is not None else "",
                ) if v
            ),
        })
    return ports


def parse_jsonl(stdout: str) -> list[dict]:
    """One JSON object per line (httpx -json, nuclei -jsonl, jsluice)."""
    out: list[dict] = []
    for line in stdout.splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                out.append(json.loads(line))
            except ValueError:
                pass
    return out


def parse_lines(stdout: str) -> list[str]:
    """Non-empty, stripped lines (ffuf -s, katana -silent, dig +short, ...)."""
    return [ln.strip() for ln in stdout.splitlines() if ln.strip()]


def parse_gobuster(stdout: str) -> list[str]:
    """Hosts/vhosts from gobuster ``-q`` output (``Found: <host> ...``).

    Only ``Found:`` lines count; progress/status noise is ignored.
    """
    out: list[str] = []
    for ln in stdout.splitlines():
        ln = ln.strip()
        if not ln.lower().startswith("found:"):
            continue
        rest = ln.split(":", 1)[1].strip()
        if rest:
            out.append(rest.split()[0])  # first token is the host/vhost
    return out


def summarize_httpx(rows: list[dict]) -> str:
    """One-line summary for httpx: status, title and detected tech."""
    if not rows:
        return "no response parsed (see raw)"
    r = rows[0]
    tech = r.get("tech") or r.get("technologies") or []
    summary = f"HTTP {r.get('status_code', '?')} {r.get('title', '') or ''}".strip()
    if tech:
        summary += f" | tech: {', '.join(tech)}"
    return summary


def shape_nuclei(rows):
    """Turn nuclei JSONL rows into (findings, summary).

    ``rows is None`` means parsing failed upstream; the summary says so and the
    findings stay ``None`` so the envelope falls back to the raw output.
    """
    if rows is None:
        return None, "scan ran; could not parse findings (see raw)"
    findings = [{
        "template": r.get("template-id") or r.get("templateID"),
        "name": (r.get("info") or {}).get("name"),
        "severity": (r.get("info") or {}).get("severity"),
        "matched_at": r.get("matched-at") or r.get("host"),
    } for r in rows]
    by_sev: dict = {}
    for f in findings:
        by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
    summary = f"{len(findings)} finding(s)" + (f": {by_sev}" if findings else "")
    return findings, summary


def parse_nikto(stdout: str) -> list[str]:
    """Nikto item lines (those beginning with ``+ ``)."""
    return [ln.strip()[2:] for ln in stdout.splitlines()
            if ln.strip().startswith("+ ")]


def parse_whatweb(stdout: str) -> list[str]:
    """Sorted technology names from WhatWeb ``--log-json`` output."""
    doc = json.loads(stdout)
    entries = doc if isinstance(doc, list) else [doc]
    return sorted({k for e in entries for k in (e.get("plugins") or {})})


def parse_sqlmap(stdout: str) -> dict:
    """Injectable parameters / types and a vulnerable flag from sqlmap text."""
    lower = stdout.lower()
    params = [ln.split(":", 1)[1].strip()
              for ln in stdout.splitlines()
              if ln.strip().lower().startswith("parameter:")]
    types = [ln.strip()[5:].strip()
             for ln in stdout.splitlines()
             if ln.strip().lower().startswith("type:")]
    vulnerable = bool(params) or "is vulnerable" in lower or "sqlmap identified" in lower
    return {"vulnerable": vulnerable, "parameters": params, "types": types}


def parse_wpscan(stdout: str) -> dict:
    """Version, plugins, vulnerability count and users from WPScan JSON."""
    doc = json.loads(stdout)
    version = (doc.get("version") or {}).get("number")
    plugins = doc.get("plugins") or {}
    vuln_count = sum(len(p.get("vulnerabilities") or []) for p in plugins.values())
    if (doc.get("version") or {}).get("vulnerabilities"):
        vuln_count += len(doc["version"]["vulnerabilities"])
    users = list((doc.get("users") or {}).keys())
    return {
        "wp_version": version,
        "plugins": list(plugins.keys()),
        "vulnerability_count": vuln_count,
        "users": users,
    }


def parse_semgrep(stdout: str) -> list[dict]:
    """Findings from Semgrep ``--json`` output."""
    doc = json.loads(stdout)
    out: list[dict] = []
    for r in doc.get("results", []):
        out.append({
            "check_id": r.get("check_id"),
            "path": r.get("path"),
            "line": (r.get("start") or {}).get("line"),
            "severity": (r.get("extra") or {}).get("severity"),
            "message": (r.get("extra") or {}).get("message"),
        })
    return out


def parse_retire(stdout: str) -> list[dict]:
    """Vulnerable component findings from Retire.js JSON output."""
    doc = json.loads(stdout)
    rows = doc.get("data", doc if isinstance(doc, list) else [])
    vulns: list[dict] = []
    for entry in rows:
        for comp in entry.get("results", []):
            for v in comp.get("vulnerabilities", []) or []:
                vulns.append({
                    "component": comp.get("component"),
                    "version": comp.get("version"),
                    "severity": (v.get("severity")
                                 or (v.get("identifiers") or {}).get("severity")),
                    "info": (v.get("identifiers") or {}).get("summary"),
                    "file": entry.get("file"),
                })
    return vulns


def parse_http(stdout: str) -> dict:
    """Status, headers and body stats from curl ``-i`` output."""
    head, _, body = stdout.partition("\r\n\r\n")
    if not body:
        head, _, body = stdout.partition("\n\n")
    lines = head.splitlines()
    status = None
    headers: dict[str, str] = {}
    if lines and lines[0].startswith("HTTP/"):
        parts = lines[0].split(None, 2)
        status = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else None
    for ln in lines[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            headers[k.strip()] = v.strip()
    return {"status": status, "headers": headers,
            "body_bytes": len(body), "body_excerpt": body[:1500]}
