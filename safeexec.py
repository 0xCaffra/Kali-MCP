#!/usr/bin/env python3
"""Safe, shell-free command execution for the ARTEX Kali MCP server.

Everything an MCP tool runs goes through :func:`run`. There is deliberately no
path into a shell: commands are always a list ``[binary, arg, arg, ...]`` passed
to ``subprocess.run`` with ``shell=False``. The binary must live in an explicit
allowlist, arguments are validated by the calling tool, and every run is bounded
by a timeout and an output cap.

This module enforces the "No arbitrary shell command execution" guarantee of the
project: an LLM worker can only reach the specific, pre-built invocations that a
``@mcp.tool`` exposes, never a free-form command string.
"""

from __future__ import annotations

import ipaddress
import os
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from typing import Iterable, Sequence

# --- limits -----------------------------------------------------------------

# Hard ceilings. Individual tools may ask for less, never more.
MAX_TIMEOUT_SECONDS = 1800
DEFAULT_TIMEOUT_SECONDS = 300
MAX_OUTPUT_BYTES = 512 * 1024  # 512 KiB of combined stdout/stderr returned

# Binaries an MCP tool is permitted to launch. A tool that wants a new binary
# must add it here on purpose; nothing is resolved dynamically from PATH alone.
ALLOWED_BINARIES = (
    "nmap",
    "httpx",
    "whatweb",
    "nuclei",
    "ffuf",
    "dig",
    "whois",
    "nikto",
    "gobuster",
    "sqlmap",
    "wpscan",
    "katana",
    "curl",
    "semgrep",
    "retire",
    "jsluice",
    "linkfinder",
    "secretfinder",
)

# A hostname label the scope check will accept (RFC 1123, no wildcards).
_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*$"
)


class ToolError(Exception):
    """Raised for a bad request (unknown binary, out-of-scope target, etc.)."""


@dataclass
class ExecResult:
    binary: str
    args: list[str]
    returncode: int
    stdout: str
    stderr: str
    duration_seconds: float
    timed_out: bool = False
    truncated: bool = False

    def as_dict(self) -> dict:
        return {
            "command": [self.binary, *self.args],
            "returncode": self.returncode,
            "timed_out": self.timed_out,
            "truncated": self.truncated,
            "duration_seconds": round(self.duration_seconds, 2),
            "stdout": self.stdout,
            "stderr": self.stderr,
        }


# --- scope ------------------------------------------------------------------


@dataclass
class Scope:
    """Allowlist of targets the lab is permitted to touch.

    An empty scope with ``enforce=False`` means "no restriction" — useful on a
    throwaway single-host lab. The moment a scope is configured it is enforced:
    a target that is neither a listed host nor inside a listed network is
    rejected before any binary runs.
    """

    hosts: frozenset[str] = frozenset()
    networks: tuple[ipaddress._BaseNetwork, ...] = field(default_factory=tuple)
    enforce: bool = False

    @classmethod
    def from_entries(cls, entries: Iterable[str], enforce: bool) -> "Scope":
        hosts: set[str] = set()
        networks: list[ipaddress._BaseNetwork] = []
        for raw in entries:
            entry = raw.strip().lower()
            if not entry:
                continue
            try:
                networks.append(ipaddress.ip_network(entry, strict=False))
                continue
            except ValueError:
                pass
            if _HOSTNAME_RE.match(entry):
                hosts.add(entry)
            else:
                raise ToolError(f"Invalid scope entry: {raw!r}")
        return cls(frozenset(hosts), tuple(networks), enforce)

    def check(self, target: str) -> str:
        """Return the normalised target if allowed, else raise ToolError."""
        t = target.strip().lower()
        if not t:
            raise ToolError("Empty target.")
        # Reject anything that looks like an argument or injection attempt.
        if t.startswith("-") or any(c.isspace() for c in t):
            raise ToolError(f"Rejected target: {target!r}")

        ip_obj: ipaddress._BaseAddress | None = None
        try:
            ip_obj = ipaddress.ip_address(t)
        except ValueError:
            if not _HOSTNAME_RE.match(t):
                raise ToolError(f"Target is not a valid host or IP: {target!r}")

        if not self.enforce:
            return t
        if t in self.hosts:
            return t
        if ip_obj is not None:
            for net in self.networks:
                if ip_obj.version == net.version and ip_obj in net:
                    return t
        raise ToolError(
            f"Target {target!r} is outside the configured lab scope."
        )


# --- execution --------------------------------------------------------------


def _clamp_timeout(timeout: int | None) -> int:
    if timeout is None:
        return DEFAULT_TIMEOUT_SECONDS
    try:
        timeout = int(timeout)
    except (TypeError, ValueError):
        raise ToolError("timeout must be an integer number of seconds.")
    if timeout <= 0:
        raise ToolError("timeout must be positive.")
    return min(timeout, MAX_TIMEOUT_SECONDS)


def _truncate(text: str) -> tuple[str, bool]:
    raw = text.encode("utf-8", "replace")
    if len(raw) <= MAX_OUTPUT_BYTES:
        return text, False
    clipped = raw[:MAX_OUTPUT_BYTES].decode("utf-8", "ignore")
    return clipped + "\n[... output truncated ...]", True


def resolve_binary(binary: str) -> str:
    if binary not in ALLOWED_BINARIES:
        raise ToolError(f"Binary not permitted: {binary!r}")
    path = shutil.which(binary)
    if not path:
        raise ToolError(
            f"{binary} is not installed or not on PATH in this lab."
        )
    return path


def run(
    binary: str,
    args: Sequence[str],
    *,
    timeout: int | None = None,
    stdin: str | None = None,
) -> ExecResult:
    """Run an allowlisted binary with a fixed argv. Never touches a shell.

    ``stdin`` feeds text to the process's standard input (used to pipe fetched
    JavaScript into a reader such as ``jsluice``); it never becomes a shell.
    """
    path = resolve_binary(binary)
    argv = [path]
    for a in args:
        if not isinstance(a, str):
            raise ToolError("All command arguments must be strings.")
        if "\x00" in a:
            raise ToolError("NUL byte in argument.")
        argv.append(a)

    timeout = _clamp_timeout(timeout)

    import time

    start = time.monotonic()
    timed_out = False
    try:
        proc = subprocess.run(
            argv,
            input=stdin,
            capture_output=True,
            text=True,
            timeout=timeout,
            shell=False,  # explicit: never a shell
            check=False,
            env={
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "HOME": os.environ.get("HOME", "/tmp"),
                "LANG": "C.UTF-8",
            },
        )
        stdout, stderr, rc = proc.stdout, proc.stderr, proc.returncode
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        stdout = exc.stdout or ""
        stderr = (exc.stderr or "") + f"\n[timed out after {timeout}s]"
        rc = 124
        if isinstance(stdout, bytes):
            stdout = stdout.decode("utf-8", "replace")
        if isinstance(stderr, bytes):
            stderr = stderr.decode("utf-8", "replace")
    duration = time.monotonic() - start

    stdout, t1 = _truncate(stdout)
    stderr, t2 = _truncate(stderr)

    return ExecResult(
        binary=binary,
        args=[*args],
        returncode=rc,
        stdout=stdout,
        stderr=stderr,
        duration_seconds=duration,
        timed_out=timed_out,
        truncated=t1 or t2,
    )
