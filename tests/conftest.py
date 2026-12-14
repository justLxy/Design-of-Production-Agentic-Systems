"""Shared test helpers: the MCP server as a separate process over streamable HTTP."""

import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def start_server(root: Path, inputs: Path, port: int | None = None) -> tuple[subprocess.Popen, str]:
    """Start `python -m vulnagent.server` and wait for /healthz; return (process, MCP URL)."""
    port = port or free_port()
    log = open(root / f"server-{port}.log", "ab")
    proc = subprocess.Popen([sys.executable, "-m", "vulnagent.server", "--root", str(root),
                             "--inputs", str(inputs), "--cache", str(root / f"cache-{port}"),
                             "--host", "127.0.0.1", "--port", str(port)],
                            stdout=log, stderr=subprocess.STDOUT)
    deadline = time.monotonic() + 60
    while True:
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=2) as r:
                if r.status == 200:
                    return proc, f"http://127.0.0.1:{port}/mcp"
        except OSError:
            if proc.poll() is not None or time.monotonic() > deadline:
                proc.kill()
                raise RuntimeError(f"the MCP server did not start (see {log.name})")
            time.sleep(0.2)


def stop_server(proc: subprocess.Popen) -> None:
    proc.terminate()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
