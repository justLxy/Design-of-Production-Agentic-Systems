"""The MCP host: connects to the MCP server over streamable HTTP, discovers its tools,
and routes every model tool call through the dispatcher checks and then the MCP client.

The host process never opens a target file: reads, edits, evidence checks and
patch reviews all happen in the server. When the connection is lost, for example
because the MCP Pod was deleted, the host connects again and sends the same call
again, with the same request id in _meta. The server uses the id to make an edit
only once when its reply was lost.
"""

import contextlib
import functools
import json
import sys
import time
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import anyio
import anyio.from_thread
import httpx2
import jsonschema
from mcp.client.session import ClientSession
from mcp.client.streamable_http import streamable_http_client
from mcp.shared._httpx_utils import create_mcp_http_client
from mcp.shared.exceptions import MCPError
from mcp.types import CONNECTION_CLOSED

from vulnagent.dispatcher import Observation
from vulnagent.prompts import MCP_REMEDIATION, MCP_SYSTEM_PROMPT
from vulnagent.trace import Trace

HOST_ONLY = {"open_run", "set_alert", "review_patch"}
REQUEST_ID = "vulnagent/request_id"  # the _meta key the server reads (vulnagent.server)
CALL_TIMEOUT_S = 900  # the first analysis call waits for CLDK to build
RECONNECT_FOR_S = 900  # how long a call waits for the server to come back


def log(message: str) -> None:
    print(f"[mcp] {message}", file=sys.stderr, flush=True)


def connection_lost(e: BaseException) -> bool:
    """Whether a failed call never got an answer from the server."""
    if isinstance(e, MCPError):
        return e.code == CONNECTION_CLOSED
    return isinstance(e, (httpx2.TransportError, OSError, anyio.ClosedResourceError,
                          anyio.BrokenResourceError, anyio.EndOfStream))


class McpConnection:
    """A synchronous wrapper around an MCP client session over streamable HTTP."""

    def __init__(self, url: str):
        self._stack = contextlib.ExitStack()
        try:
            self._portal = self._stack.enter_context(anyio.from_thread.start_blocking_portal())
            http = create_mcp_http_client(timeout=httpx2.Timeout(30, read=CALL_TIMEOUT_S + 60))
            self._stack.enter_context(self._portal.wrap_async_context_manager(http))
            read, write = self._stack.enter_context(self._portal.wrap_async_context_manager(
                streamable_http_client(url, http_client=http)))
            self.session = self._stack.enter_context(self._portal.wrap_async_context_manager(
                ClientSession(read, write, read_timeout_seconds=CALL_TIMEOUT_S)))
            self.server_name = self._portal.call(self.session.initialize).server_info.name
        except BaseException:
            self.close()
            raise

    def list_tools(self) -> list[Any]:
        return self._portal.call(self.session.list_tools).tools

    def call_tool(self, name: str, args: dict, meta: dict | None = None) -> tuple[bool, str]:
        """(is_error, text) of one tools/call."""
        result = self._portal.call(functools.partial(self.session.call_tool, name, args, meta=meta))
        text = "\n".join(block.text for block in result.content if getattr(block, "type", "") == "text")
        return bool(result.is_error), text

    def close(self) -> None:
        # A dead connection can fail while it shuts down; it is dropped either way.
        with contextlib.suppress(Exception):
            self._stack.close()


def refused_by(text: str) -> str | None:
    """Whether the server refused a failed call, from its error text."""
    return "server" if text.startswith("refused") else None


class McpToolbox:
    """The MCP agent's tools: whatever the server lists, minus the host-only ones."""

    via = "mcp"
    system_prompt = MCP_SYSTEM_PROMPT
    can_remediate = True
    remediation_hint = MCP_REMEDIATION
    write_tools = frozenset({"edit"})  # the runtime declines these while classifying

    def __init__(self, url: str, trace: Trace, workspace: Path, scope: list[str]):
        self.url = url
        self.trace = trace
        self.conn: McpConnection | None = None
        listed = self._retry("tools/list", lambda conn: conn.list_tools())
        self.host_only = HOST_ONLY | {t.name for t in listed if (t.meta or {}).get("host_only")}
        self.tools = {t.name: t for t in listed if t.name not in self.host_only}
        trace.discovery(self.conn.server_name, sorted(self.tools))
        is_error, text = self._call("open_run", {"workspace": str(workspace), "scope": scope})
        if is_error:
            raise RuntimeError(f"open_run failed: {text}")

    def _retry(self, what: str, fn):
        """Run fn(connection). A lost connection is opened again and fn runs again."""
        deadline = time.monotonic() + RECONNECT_FOR_S
        delay = 1.0
        while True:
            try:
                if self.conn is None:
                    self.conn = McpConnection(self.url)
                return fn(self.conn)
            except Exception as e:
                if not connection_lost(e) or time.monotonic() > deadline:
                    raise
                log(f"lost the MCP server during {what} ({type(e).__name__}: {e}); retry in {delay:.0f} s")
                if self.conn is not None:
                    self.conn.close()
                    self.conn = None
                time.sleep(delay)
                delay = min(delay * 2, 15.0)

    def _call(self, name: str, args: dict, meta: dict | None = None) -> tuple[bool, str]:
        return self._retry(name, lambda conn: conn.call_tool(name, args, meta))

    def specs(self) -> list[dict]:
        """The discovered tools in the Responses API function format."""
        return [{"type": "function", "name": t.name, "description": t.description or "", "parameters": t.input_schema}
                for t in self.tools.values()]

    def dispatch(self, alert_id: str, call_id: str, name: str, raw_args: str) -> Observation:
        """Dispatcher checks first, then the MCP call. Refusals come back as observations."""
        name = name or "(missing)"
        args, problem = _parse(raw_args)
        self.trace.tool_request(alert_id, name, args, via=self.via)
        if problem is None:
            if name in self.host_only:
                problem = f"{name} is a host-only tool and is never offered to the model"
            elif name not in self.tools:
                problem = f"unknown tool {name!r}; available tools: {', '.join(sorted(self.tools))}"
            else:
                errors = sorted(jsonschema.Draft202012Validator(self.tools[name].input_schema).iter_errors(args),
                                key=lambda e: list(e.path))
                if errors:
                    where = "/".join(str(p) for p in errors[0].path) or "arguments"
                    problem = f"bad arguments for {name}: {where}: {errors[0].message}"
        if problem is not None:
            return self._refuse(alert_id, call_id, name, problem)

        try:
            # One id for this call, the same on every retry of it.
            is_error, text = self._call(name, args, {REQUEST_ID: uuid.uuid4().hex})
        except Exception as e:
            self.trace.tool_result(alert_id, name, ok=False, error=f"{type(e).__name__}: {e}", via=self.via)
            raise
        if is_error:
            layer = refused_by(text)
            extra = {"refused_by": layer} if layer else {}
            self.trace.tool_result(alert_id, name, ok=False, error=text or "error", via=self.via, **extra)
            return Observation(call_id, name, False, text if layer else f"ERROR: {text}")
        self.trace.tool_result(alert_id, name, ok=True, via=self.via, chars=len(text))
        return Observation(call_id, name, True, text)

    def decline(self, alert_id: str, call_id: str, name: str, raw_args: str, reason: str) -> Observation:
        """Record a request the runtime will not run, as a request/result pair."""
        args, _ = _parse(raw_args)
        self.trace.tool_request(alert_id, name or "(missing)", args, via=self.via)
        return self._refuse(alert_id, call_id, name or "(missing)", reason)

    def _refuse(self, alert_id: str, call_id: str, name: str, reason: str) -> Observation:
        self.trace.tool_result(alert_id, name, ok=False, error=f"refused: {reason}", via=self.via,
                               refused_by="dispatcher")
        return Observation(call_id, name, False, f"REFUSED: {reason}")

    @contextlib.contextmanager
    def open_alert(self, alert: dict) -> Iterator[None]:
        """Point the server's per-alert rules at this alert (host-only set_alert)."""
        is_error, text = self._call("set_alert", {"alert_id": alert["alert_id"]})
        if is_error:
            raise RuntimeError(f"set_alert failed for {alert['alert_id']}: {text}")
        self.trace.state_change(alert["alert_id"], "set_alert", path=json.loads(text)["path"])
        yield

    def review(self, alert: dict) -> dict:
        """The open alert's remediation fields from the server (host-only review_patch)."""
        is_error, text = self._call("review_patch", {})
        if is_error:
            raise RuntimeError(f"review_patch failed for {alert['alert_id']}: {text}")
        review = json.loads(text)
        return {"status": review["status"], "diff": review["diff"], "checks": review["checks"]}

    def close(self) -> None:
        if self.conn is not None:
            self.conn.close()
            self.conn = None


def _parse(raw_args: str) -> tuple[dict, str | None]:
    try:
        args = json.loads(raw_args or "{}")
    except json.JSONDecodeError as e:
        return {"_raw": raw_args}, f"arguments are not valid JSON: {e}"
    if not isinstance(args, dict):
        return {"_raw": raw_args}, "arguments must be a JSON object"
    return args, None
