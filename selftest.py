#!/usr/bin/env python3
"""Dependency-free self-test for the output parsers.

Runs without uvicorn/mcp or a live lab: it imports only ``parsers`` and asserts
that each parser turns a representative tool output into the expected structured
data. Run after install (or after changing a parser) to catch tool-version
output drift early:

    .venv/bin/python selftest.py      # or:  python3 selftest.py
"""

import sys

import parsers

CASES = []


def case(fn):
    CASES.append(fn)
    return fn


@case
def nmap():
    xml = """<?xml version="1.0"?><nmaprun><host>
      <ports>
        <port protocol="tcp" portid="22"><state state="open"/>
          <service name="ssh" product="OpenSSH" version="8.9"/></port>
        <port protocol="tcp" portid="80"><state state="open"/>
          <service name="http" product="nginx"/></port>
        <port protocol="tcp" portid="81"><state state="closed"/>
          <service name="hosts2-ns"/></port>
      </ports></host></nmaprun>"""
    ports = parsers.parse_nmap_xml(xml)
    assert [p["port"] for p in ports] == [22, 80], ports
    assert ports[0]["service"] == "ssh"
    assert ports[0]["version"] == "OpenSSH 8.9"
    assert ports[1]["version"] == "nginx"


@case
def jsonl():
    out = 'noise\n{"url":"http://a/","status_code":200}\n{"bad\n{"x":1}\n'
    rows = parsers.parse_jsonl(out)
    assert rows == [{"url": "http://a/", "status_code": 200}, {"x": 1}], rows


@case
def lines():
    assert parsers.parse_lines("  a\n\n b \n") == ["a", "b"]


@case
def httpx_shape():
    # httpx -json: one JSON object per line.
    out = ('{"url":"https://lab.local/","status_code":200,'
           '"title":"Home","webserver":"nginx","tech":["nginx","PHP"]}\n')
    rows = parsers.parse_jsonl(out)
    assert rows[0]["status_code"] == 200
    summary = parsers.summarize_httpx(rows)
    assert summary == "HTTP 200 Home | tech: nginx, PHP", summary
    # tolerate the "technologies" key some httpx builds emit, and no-tech case
    alt = parsers.summarize_httpx([{"status_code": 403, "technologies": ["IIS"]}])
    assert alt == "HTTP 403 | tech: IIS", alt
    assert parsers.summarize_httpx([]) == "no response parsed (see raw)"


@case
def nuclei_shape():
    out = (
        '{"template-id":"CVE-2021-1234","info":{"name":"RCE","severity":"critical"},'
        '"matched-at":"https://lab.local/x"}\n'
        '{"template-id":"exposed-git","info":{"name":".git","severity":"medium"},'
        '"host":"https://lab.local"}\n'
    )
    rows = parsers.parse_jsonl(out)
    findings, summary = parsers.shape_nuclei(rows)
    assert len(findings) == 2
    assert findings[0] == {
        "template": "CVE-2021-1234", "name": "RCE",
        "severity": "critical", "matched_at": "https://lab.local/x",
    }, findings[0]
    assert findings[1]["matched_at"] == "https://lab.local"  # falls back to host
    assert summary == "2 finding(s): {'critical': 1, 'medium': 1}", summary
    # parse failure path
    none_findings, none_summary = parsers.shape_nuclei(None)
    assert none_findings is None
    assert "could not parse" in none_summary


@case
def gobuster():
    out = ("Found: admin.lab.local Status: 200 [Size: 12]\n"
           "Found: api.lab.local\n"
           "Progress: 500/500\n")
    assert parsers.parse_gobuster(out) == ["admin.lab.local", "api.lab.local"]


@case
def nikto():
    out = ("- Nikto v2.5\n"
           "+ Server: nginx\n"
           "+ /admin/: Admin login page found.\n"
           "  (not a finding line)\n")
    found = parsers.parse_nikto(out)
    assert found == ["Server: nginx", "/admin/: Admin login page found."], found


@case
def whatweb():
    out = '[{"target":"http://a/","plugins":{"nginx":{},"PHP":{},"jQuery":{}}}]'
    assert parsers.parse_whatweb(out) == ["PHP", "jQuery", "nginx"]


@case
def sqlmap_vuln():
    out = ("GET parameter 'id' is vulnerable.\n"
           "Parameter: id (GET)\n"
           "    Type: boolean-based blind\n")
    info = parsers.parse_sqlmap(out)
    assert info["vulnerable"] is True
    assert info["parameters"] == ["id (GET)"]
    assert info["types"] == ["boolean-based blind"]


@case
def sqlmap_clean():
    info = parsers.parse_sqlmap("all tested parameters do not appear to be injectable")
    assert info["vulnerable"] is False
    assert info["parameters"] == []


@case
def wpscan():
    out = """{
      "version": {"number": "6.1", "vulnerabilities": [{"title": "x"}]},
      "plugins": {"contact-form-7": {"vulnerabilities": [{"t":1},{"t":2}]},
                  "akismet": {"vulnerabilities": []}},
      "users": {"admin": {}, "editor": {}}
    }"""
    info = parsers.parse_wpscan(out)
    assert info["wp_version"] == "6.1"
    assert sorted(info["plugins"]) == ["akismet", "contact-form-7"]
    assert info["vulnerability_count"] == 3  # 2 plugin + 1 core
    assert sorted(info["users"]) == ["admin", "editor"]


@case
def semgrep():
    out = """{"results": [
      {"check_id": "py.sqli", "path": "app.py",
       "start": {"line": 10},
       "extra": {"severity": "ERROR", "message": "SQL injection"}}
    ]}"""
    rows = parsers.parse_semgrep(out)
    assert rows == [{
        "check_id": "py.sqli", "path": "app.py", "line": 10,
        "severity": "ERROR", "message": "SQL injection",
    }], rows


@case
def retire():
    out = """{"data": [
      {"file": "app.js", "results": [
        {"component": "jquery", "version": "1.8.0",
         "vulnerabilities": [
           {"severity": "medium", "identifiers": {"summary": "XSS"}}]}
      ]}
    ]}"""
    vulns = parsers.parse_retire(out)
    assert len(vulns) == 1
    assert vulns[0]["component"] == "jquery"
    assert vulns[0]["severity"] == "medium"
    assert vulns[0]["file"] == "app.js"


@case
def http():
    out = ("HTTP/1.1 301 Moved Permanently\r\n"
           "Location: https://a/\r\n"
           "Content-Type: text/html\r\n"
           "\r\n"
           "<html>redirect</html>")
    info = parsers.parse_http(out)
    assert info["status"] == 301
    assert info["headers"]["Location"] == "https://a/"
    assert info["body_bytes"] == len("<html>redirect</html>")


def main() -> int:
    failures = 0
    for fn in CASES:
        try:
            fn()
            print(f"[PASS] {fn.__name__}")
        except AssertionError as exc:
            failures += 1
            print(f"[FAIL] {fn.__name__}: {exc}")
        except Exception as exc:  # noqa: BLE001
            failures += 1
            print(f"[ERROR] {fn.__name__}: {type(exc).__name__}: {exc}")

    print("=" * 50)
    if failures:
        print(f"SELFTEST FAILED: {failures}/{len(CASES)} case(s) failed")
        return 1
    print(f"SELFTEST OK: {len(CASES)} parser case(s) passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
