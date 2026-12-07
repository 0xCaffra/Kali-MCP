#!/usr/bin/env python3
"""Installer for the ARTEX Kali MCP server.

Improvements over 1.0.0:
  * Configurable port (--port) instead of a hardcoded 8000.
  * Graceful handling of ARTEX containers attached to more than one Docker
    network (--network to disambiguate, otherwise a clear listing).
  * Optional lab target scope written into config.json (--scope / --enforce-scope),
    preserved across reinstalls.
  * Systemd unit records the chosen port so reinstalls stay consistent.
"""

import argparse
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
from pathlib import Path

VERSION = "1.1.0"
BASE_DIR = Path(__file__).resolve().parent
VENV_DIR = BASE_DIR / ".venv"
TOKEN_FILE = BASE_DIR / "mcp.token"
REQUIREMENTS = BASE_DIR / "requirements.txt"
SERVER_FILE = BASE_DIR / "kali_mcp_server.py"
CONFIG_FILE = BASE_DIR / "config.json"
UNIT = "artex-kali-mcp.service"


def banner():
    print("=" * 60)
    print("ARTEX Kali MCP Installer")
    print(f"Version: {VERSION}")
    print("BUILD - DEPLOY - PRACTICE - BREAK - REPEAT")
    print("=" * 60)


def parse_args():
    p = argparse.ArgumentParser(description="Install the ARTEX Kali MCP server")
    p.add_argument("--port", type=int, default=8000, help="MCP listen port (default 8000)")
    p.add_argument("--network", default="", help="Docker network name to use when ARTEX is on several")
    p.add_argument("--container", default="", help="ARTEX container name/ID (skip auto-detection by Compose label)")
    p.add_argument("--host", default="", help="Bind address to listen on (skip ARTEX/Docker detection entirely, "
                                              "e.g. 172.17.0.1 for the default docker0 bridge, or 0.0.0.0)")
    p.add_argument("--scope", default="", help="Comma list of allowed hosts/CIDRs for the lab")
    p.add_argument("--enforce-scope", action="store_true", help="Reject targets outside --scope")
    return p.parse_args()


def check_prerequisites(port):
    print("\n[1/6] Checking prerequisites...")

    if os.geteuid() == 0:
        sys.exit("[FAIL] Run this installer as a standard user.")
    if sys.version_info < (3, 11):
        sys.exit("[FAIL] Python 3.11 or newer required.")
    print("[PASS] Python version:", sys.version.split()[0])

    if not 1 <= port <= 65535:
        sys.exit(f"[FAIL] Invalid port: {port}")

    for command in ("docker", "sudo"):
        if not shutil.which(command):
            sys.exit(f"[FAIL] Missing dependency: {command}")
        print(f"[PASS] {command} available")

    for file in (REQUIREMENTS, SERVER_FILE):
        if not file.is_file():
            sys.exit(f"[FAIL] Missing file: {file.name}")
        print(f"[PASS] {file.name} found")

    print("[PASS] Prerequisite checks completed.")


def _running_containers() -> list[str]:
    out = subprocess.check_output(
        ["sudo", "docker", "ps", "--format", "{{.Names}}"], text=True
    )
    return [n for n in out.splitlines() if n.strip()]


def check_docker(container_override: str = ""):
    print("\n[2/6] Checking Docker and ARTEX...")

    subprocess.run(["sudo", "docker", "info"], stdout=subprocess.DEVNULL, check=True)
    print("[PASS] Docker Engine operational")

    # Compose is not used by this installer (we only read `docker ps`/`inspect`);
    # the check is informational, so accept either the v2 plugin or legacy v1 and
    # never fail the install when neither is present.
    for probe in (["docker", "compose", "version"], ["docker-compose", "version"]):
        try:
            subprocess.run(probe, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, check=True)
            print("[PASS] Docker Compose available")
            break
        except (OSError, subprocess.CalledProcessError):
            continue
    else:
        print("[WARN] Docker Compose not found (not required by this installer)")

    # Explicit override wins: verify the named container is actually running.
    if container_override:
        running = _running_containers()
        if container_override not in running:
            sys.exit(
                f"[FAIL] Container {container_override!r} is not running. "
                f"Running: {', '.join(running) or '(none)'}"
            )
        print("[PASS] ARTEX container:", container_override)
        return container_override

    # Otherwise auto-detect by the Compose service label ARTEX ships with.
    result = subprocess.check_output(
        ["sudo", "docker", "ps",
         "--filter", "label=com.docker.compose.service=artex",
         "--format", "{{.Names}}"],
        text=True,
    ).strip().splitlines()

    if len(result) != 1:
        running = _running_containers()
        hint = (
            "No container carries the ARTEX Compose label. "
            if not result else
            f"Matched {len(result)} containers with the ARTEX label. "
        )
        sys.exit(
            "[FAIL] Could not auto-detect the ARTEX container. " + hint
            + f"Running containers: {', '.join(running) or '(none)'}. "
            + "Start ARTEX first, or pass --container <name> explicitly."
        )

    container = result[0]
    print("[PASS] ARTEX container:", container)
    return container


def detect_gateway(container, preferred_network):
    print("\n[3/6] Detecting Docker network gateway...")

    result = subprocess.check_output(["sudo", "docker", "inspect", container], text=True)
    details = json.loads(result)[0]
    networks = details["NetworkSettings"]["Networks"]

    health = details["State"].get("Health", {}).get("Status", "unknown")
    if health != "healthy":
        sys.exit(f"[FAIL] ARTEX health status: {health}")
    print("[PASS] ARTEX container healthy")

    if not networks:
        sys.exit("[FAIL] ARTEX container has no Docker network.")

    if preferred_network:
        if preferred_network not in networks:
            sys.exit(f"[FAIL] Network {preferred_network!r} not found. "
                     f"Available: {', '.join(networks)}")
        name = preferred_network
    elif len(networks) == 1:
        name = next(iter(networks))
    else:
        sys.exit("[FAIL] ARTEX is on multiple networks: "
                 f"{', '.join(networks)}. Re-run with --network NAME.")

    gateway = networks[name].get("Gateway")
    if not gateway:
        sys.exit(f"[FAIL] Docker gateway not found on network {name!r}.")

    print("[PASS] Docker network:", name)
    print("[PASS] Docker gateway:", gateway)
    return gateway


def setup_environment():
    print("\n[4/6] Configuring Python environment...")

    python = VENV_DIR / "bin" / "python"
    if not python.is_file():
        subprocess.run([sys.executable, "-m", "venv", str(VENV_DIR)], check=True)
        print("[PASS] Virtual environment created")
    else:
        print("[PASS] Existing virtual environment detected")

    subprocess.run([str(python), "-m", "pip", "install", "-r", str(REQUIREMENTS)], check=True)
    subprocess.run([str(python), "-m", "pip", "check"], check=True)
    print("[PASS] Python dependencies validated")
    return python


def setup_token():
    print("\n[5/6] Configuring authentication...")

    if TOKEN_FILE.is_symlink():
        sys.exit("[FAIL] Token file cannot be a symbolic link.")

    if TOKEN_FILE.exists():
        TOKEN_FILE.chmod(0o600)
        if len(TOKEN_FILE.read_text().strip()) < 32:
            sys.exit("[FAIL] Existing token is invalid.")
        print("[PASS] Existing authentication token retained")
    else:
        fd = os.open(TOKEN_FILE, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as file:
            file.write(secrets.token_urlsafe(32))
        print("[PASS] Secure authentication token generated")

    print("[PASS] Token permissions restricted to 0600")


def _merge_scope(args):
    """New --scope wins; otherwise keep whatever an earlier install wrote."""
    if args.scope.strip():
        scope = [s.strip() for s in args.scope.split(",") if s.strip()]
        return scope, args.enforce_scope
    if CONFIG_FILE.is_file():
        try:
            old = json.loads(CONFIG_FILE.read_text())
            return old.get("scope", []), bool(old.get("enforce_scope", False))
        except (OSError, ValueError):
            pass
    return [], args.enforce_scope


def configure_server(gateway, container, port, args):
    print("\n[6/6] Configuring MCP server...")

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        try:
            sock.bind((gateway, port))
        except OSError as error:
            sys.exit(f"[FAIL] Cannot bind MCP endpoint: {error}")
    print(f"[PASS] Port {port} available")

    scope, enforce = _merge_scope(args)
    config = {
        "version": VERSION,
        "container": container,
        "host": gateway,
        "port": port,
        "endpoint": f"http://{gateway}:{port}/mcp",
        "enforce_scope": enforce,
        "scope": scope,
    }

    CONFIG_FILE.write_text(json.dumps(config, indent=4))
    CONFIG_FILE.chmod(0o600)
    print("[PASS] Configuration file created")
    print("[PASS] MCP endpoint:", config["endpoint"])
    if enforce:
        print(f"[PASS] Scope enforced over {len(scope)} entrie(s)")
    else:
        print("[WARN] Scope NOT enforced; the lab may target any reachable host")


def deploy_service(python, gateway, port):
    print("\nDeploying systemd service...")

    service_dir = Path.home() / ".config/systemd/user"
    service_dir.mkdir(parents=True, exist_ok=True)
    service_file = service_dir / UNIT

    content = f"""[Unit]
Description=ARTEX Kali MCP Server

[Service]
Type=simple
WorkingDirectory={BASE_DIR}
ExecStart="{python}" "{SERVER_FILE}" --host {gateway} --port {port}
Restart=on-failure
RestartSec=5
NoNewPrivileges=true
UMask=0077

[Install]
WantedBy=default.target
"""
    service_file.write_text(content)
    service_file.chmod(0o644)

    subprocess.run(["systemctl", "--user", "daemon-reload"], check=True)
    subprocess.run(["systemctl", "--user", "enable", "--now", UNIT], check=True)

    print("[PASS] Systemd service deployed")
    print("[PASS] MCP server start requested")


def stop_existing_service(port):
    print("\nChecking existing MCP service...")

    service_file = Path.home() / ".config/systemd/user" / UNIT
    result = subprocess.run(
        ["systemctl", "--user", "show", UNIT,
         "-p", "FragmentPath", "-p", "WorkingDirectory", "-p", "ExecStart",
         "-p", "DropInPaths", "-p", "LoadState", "-p", "NeedDaemonReload"],
        capture_output=True, text=True, check=True,
    )
    properties = dict(
        line.split("=", 1) for line in result.stdout.splitlines() if "=" in line
    )

    if service_file.is_symlink():
        sys.exit("[FAIL] Symbolic service file rejected")

    if not service_file.exists():
        if properties.get("LoadState") != "not-found":
            sys.exit("[FAIL] Unexpected existing service")
        print("[PASS] No existing service detected")
        return

    if properties.get("FragmentPath") != str(service_file):
        sys.exit("[FAIL] Service path mismatch")
    if properties.get("WorkingDirectory") != str(BASE_DIR):
        sys.exit("[FAIL] Working directory mismatch")
    if properties.get("DropInPaths"):
        sys.exit("[FAIL] Service overrides detected")
    if properties.get("NeedDaemonReload") != "no":
        sys.exit("[FAIL] Systemd configuration requires reload")

    executable = str(VENV_DIR / "bin/python")
    command = properties.get("ExecStart", "")
    if (
        f"path={executable} ;" not in command
        or f"argv[]={executable} {SERVER_FILE} --host " not in command
        or f"--port {port} ;" not in command
    ):
        sys.exit("[FAIL] Service executable mismatch")

    print("[PASS] Service ownership verified")
    subprocess.run(["systemctl", "--user", "stop", UNIT], check=True)
    print("[PASS] Existing MCP service stopped safely")


def main():
    args = parse_args()
    banner()
    print("Installation directory:", BASE_DIR)
    check_prerequisites(args.port)
    if args.host:
        # Manual bind: the MCP server only serves HTTP, so it needs neither a
        # running ARTEX nor Docker to start. Add the connector in ARTEX later.
        gateway = args.host.strip()
        container = args.container or "manual"
        print("\n[2/6] Skipping ARTEX/Docker detection (--host given)")
        print("[PASS] Bind address:", gateway)
        print("[3/6] (gateway detection skipped)")
    else:
        container = check_docker(args.container)
        gateway = detect_gateway(container, args.network)
    python = setup_environment()
    setup_token()
    stop_existing_service(args.port)
    configure_server(gateway, container, args.port, args)
    deploy_service(python, gateway, args.port)


if __name__ == "__main__":
    main()
