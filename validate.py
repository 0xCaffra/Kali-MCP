#!/usr/bin/env python3
"""Validator for the ARTEX Kali MCP server.

Checks config, token hygiene, the ARTEX container, the systemd unit, the public
health endpoint, bearer-auth enforcement, and finally a live authenticated MCP
session that runs lab_status.
"""

import json
import os
import stat
import subprocess
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
CONFIG_FILE = BASE_DIR / "config.json"
TOKEN_FILE = BASE_DIR / "mcp.token"
SERVICE = "artex-kali-mcp.service"


def passed(message):
    print(f"[PASS] {message}")


def failed(message):
    print(f"[FAIL] {message}")
    sys.exit(1)


def banner():
    print("=" * 60)
    print("ARTEX Kali MCP Validator")
    print("Version: 1.1.0")
    print("BUILD - DEPLOY - PRACTICE - BREAK - REPEAT")
    print("=" * 60)


def check_configuration():
    if not CONFIG_FILE.is_file():
        failed("Configuration file missing")
    try:
        config = json.loads(CONFIG_FILE.read_text())
    except (OSError, ValueError):
        failed("Invalid configuration file")

    for key in ("version", "container", "host", "port", "endpoint"):
        if key not in config:
            failed(f"Missing configuration value: {key}")

    passed("Configuration file validated")
    if config.get("enforce_scope"):
        passed(f"Scope enforced ({len(config.get('scope', []))} entrie(s))")
    else:
        print("[WARN] Scope not enforced")
    return config


def check_token():
    if TOKEN_FILE.is_symlink() or not TOKEN_FILE.is_file():
        failed("Missing or invalid authentication token file")
    info = TOKEN_FILE.stat()
    if stat.S_IMODE(info.st_mode) != 0o600:
        failed("Insecure token permissions")
    if info.st_uid != os.getuid():
        failed("Incorrect token ownership")
    token = TOKEN_FILE.read_text().strip()
    if len(token) < 32:
        failed("Invalid authentication token")
    passed("Authentication token validated")
    passed("Token permissions restricted to 0600")
    return token


def check_docker(config):
    container = config.get("container", "")
    if container in ("", "manual"):
        print("[SKIP] Manual bind install: no ARTEX container to inspect")
        return
    result = subprocess.run(
        ["sudo", "docker", "inspect", "--format", "{{.State.Running}}", container],
        capture_output=True, text=True,
    )
    if result.returncode != 0:
        failed("Unable to inspect ARTEX container")
    if result.stdout.strip() != "true":
        failed("ARTEX container is not running")
    passed("Docker Engine operational")
    passed("ARTEX container running")


def check_service():
    result = subprocess.run(
        ["systemctl", "--user", "is-active", SERVICE], capture_output=True, text=True
    )
    if result.stdout.strip() != "active":
        failed("MCP systemd service is not active")
    passed("MCP systemd service active")


def check_health(config):
    import urllib.request
    import urllib.error

    base = config["endpoint"].rsplit("/mcp", 1)[0]
    try:
        with urllib.request.urlopen(f"{base}/healthz", timeout=5) as resp:
            if resp.status != 200:
                failed(f"Health endpoint returned HTTP {resp.status}")
    except (urllib.error.URLError, TimeoutError):
        failed("Health endpoint unreachable")
    passed("Health endpoint reachable")


def check_authentication(config):
    import urllib.request
    import urllib.error

    endpoint = config["endpoint"]
    tests = [
        ("Missing token", {}),
        ("Invalid token", {"Authorization": "Bearer invalid-test-token"}),
    ]
    for name, headers in tests:
        request = urllib.request.Request(endpoint, headers=headers)
        try:
            with urllib.request.urlopen(request, timeout=5):
                failed(f"{name}: unauthorized access permitted")
        except urllib.error.HTTPError as error:
            if error.code != 401:
                failed(f"{name}: unexpected HTTP {error.code}")
            passed(f"{name} correctly rejected")
        except (urllib.error.URLError, TimeoutError):
            failed("MCP endpoint unreachable")
    passed("Authentication enforcement validated")


async def check_mcp(config, token):
    from mcp import ClientSession
    from mcp.client.streamable_http import (
        streamable_http_client,
        create_mcp_http_client,
    )

    headers = {"Authorization": f"Bearer {token}"}
    async with create_mcp_http_client(headers=headers) as client:
        async with streamable_http_client(config["endpoint"], http_client=client) as (reader, writer):
            async with ClientSession(reader, writer, read_timeout_seconds=15) as session:
                await session.initialize()
                passed("Authenticated MCP session initialized")

                result = await session.call_tool("lab_status", {})
                expected = "ARTEX Kali MCP server is operational."
                if getattr(result, "is_error", True):
                    raise RuntimeError("MCP tool execution failed")
                responses = [
                    item.text for item in result.content
                    if getattr(item, "type", None) == "text"
                ]
                if expected not in responses:
                    raise RuntimeError("Unexpected MCP tool response")
                passed("lab_status tool executed successfully")
                passed("MCP response verified")


def main():
    import asyncio

    banner()
    config = check_configuration()
    token = check_token()
    check_docker(config)
    check_service()
    check_health(config)
    check_authentication(config)

    try:
        asyncio.run(asyncio.wait_for(check_mcp(config, token), timeout=30))
    except Exception as error:
        failed(f"MCP validation failed: {type(error).__name__}")

    print("\n" + "=" * 60)
    print("VALIDATION SUCCESSFUL")
    print("ARTEX Kali MCP server is operational.")
    print("=" * 60)


if __name__ == "__main__":
    main()
