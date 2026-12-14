"""Append-only run trace: one JSON event per line in trace.jsonl.

A restarted process appends to the same file. Opening it reads the events already
there: the last step, the attempt of the last resume event, the usage totals, the
call_id of every model_call and the number of tool requests. A kill can cut the last
line short, so a last line with no newline is dropped first. Each event is written
with one write() call and no user-space buffer, so a finished line survives a kill of
the process.
"""

import json
import os
import time
from enum import StrEnum
from pathlib import Path

import jsonschema

from vulnagent.config import REPO_ROOT

TRACE_SCHEMA = json.loads((REPO_ROOT / "trace.schema.json").read_text())


class EventKind(StrEnum):
    MODEL_CALL = "model_call"
    TOOL_REQUEST = "tool_request"
    TOOL_RESULT = "tool_result"
    ROUTING = "routing"
    STATE_CHANGE = "state_change"
    TERMINAL = "terminal"
    DISCOVERY = "discovery"
    RESUME = "resume"


class TerminalStatus(StrEnum):
    COMPLETED = "completed"                # every alert was settled normally
    BUDGET_EXHAUSTED = "budget_exhausted"  # token budget ran out before all alerts were classified
    MAX_STEPS = "max_steps"                # failsafe: step limit reached
    NO_PROGRESS = "no_progress"            # failsafe: the agent stopped making progress


class TraceClosedError(Exception):
    """An event was emitted after the terminal event."""


class Trace:
    """Writes trace.jsonl and owns the step counter and the usage totals."""

    def __init__(self, path: Path, run_id: str):
        self.run_id = run_id
        self.closed = False
        self._step = 0
        self._usage_total = {"input": 0, "output": 0}
        self.attempt = 0  # attempt of the last resume event in the file
        self.finished = False  # the file already ends with the terminal event
        self.model_call_ids: set[str] = set()
        self.tool_requests = 0  # tool_request events in the run, for max_steps
        self._load(path)
        self._fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644)

    def _load(self, path: Path) -> None:
        if not path.exists():
            return
        data = path.read_bytes()
        if data and not data.endswith(b"\n"):
            # The process died in the middle of a line: keep only the complete lines.
            data = data[:data.rfind(b"\n") + 1]
            with open(path, "r+b") as f:
                f.truncate(len(data))
        for line in data.decode("utf-8").splitlines():
            event = json.loads(line)
            if event["run_id"] != self.run_id:
                raise ValueError(f"{path} belongs to run {event['run_id']}, not {self.run_id}")
            self._step = event["step"]
            if event["kind"] == EventKind.MODEL_CALL:
                self._add_usage(event["usage"])
                self.model_call_ids.add(event.get("call_id"))
            elif event["kind"] == EventKind.TOOL_REQUEST:
                self.tool_requests += 1
            elif event["kind"] == EventKind.RESUME:
                self.attempt = event["attempt"]
            self.finished = event["kind"] == EventKind.TERMINAL

    @property
    def used_tokens(self) -> int:
        """The budget charge: input + output summed over every model_call."""
        return self._usage_total["input"] + self._usage_total["output"]

    @property
    def usage_total(self) -> dict:
        return dict(self._usage_total)

    def _add_usage(self, usage: dict) -> None:
        for key, value in usage.items():
            self._usage_total[key] = self._usage_total.get(key, 0) + value

    def emit(self, kind: EventKind, alert_id: str | None, **fields) -> dict:
        """Validate one event and append it as one line."""
        if self.closed or self.finished:
            raise TraceClosedError(f"cannot emit {kind} after the terminal event")
        event = {
            "step": self._step + 1,
            "ts": time.time(),
            "run_id": self.run_id,
            "alert_id": alert_id,
            "kind": kind,
            **fields,
        }
        # Validate before advancing the counter
        jsonschema.validate(event, TRACE_SCHEMA)
        line = (json.dumps(event) + "\n").encode("utf-8")
        while line:
            line = line[os.write(self._fd, line):]
        self._step += 1
        return event

    # One helper per kind

    def resume(self, attempt: int, checkpoint_id: str | None, next_alert_id: str | None) -> dict:
        """The first event of every attempt."""
        event = self.emit(EventKind.RESUME, None, attempt=attempt, checkpoint_id=checkpoint_id,
                          next_alert_id=next_alert_id)
        self.attempt = attempt
        return event

    def model_call(self, alert_id: str | None, role: str, model: str, usage: dict, call_id: str,
                   **extra) -> dict:
        event = self.emit(EventKind.MODEL_CALL, alert_id, role=role, model=model, usage=usage,
                          call_id=call_id, **extra)
        self._add_usage(usage)
        self.model_call_ids.add(call_id)
        return event

    def tool_request(self, alert_id: str | None, tool: str, args: dict, **extra) -> dict:
        event = self.emit(EventKind.TOOL_REQUEST, alert_id, tool=tool, args=args, **extra)
        self.tool_requests += 1
        return event

    def tool_result(self, alert_id: str | None, tool: str, ok: bool,
                    error: str | None = None, **extra) -> dict:
        fields = {"tool": tool, "ok": ok, **extra}
        if not ok:
            fields["error"] = error or "unknown error"
        return self.emit(EventKind.TOOL_RESULT, alert_id, **fields)

    def discovery(self, server: str, tools: list[str]) -> dict:
        """The MCP host's tools/list result: the tool names offered to the model."""
        return self.emit(EventKind.DISCOVERY, None, server=server, tools=tools)

    def routing(self, alert_id: str | None, decision: str, by: str, **extra) -> dict:
        return self.emit(EventKind.ROUTING, alert_id, decision=decision, by=by, **extra)

    def state_change(self, alert_id: str | None, node: str, **extra) -> dict:
        return self.emit(EventKind.STATE_CHANGE, alert_id, node=node, **extra)

    def settle(self, alert_id: str, node: str, alert_status: str, label: int | None,
               **extra) -> dict:
        """Record an alert's final row (repeated work after a restart can record it again)."""
        return self.state_change(alert_id, node, alert_status=alert_status, label=label, **extra)

    def terminal(self, status: TerminalStatus, **extra) -> dict:
        """Write the single last event of the run and close the file."""
        event = self.emit(EventKind.TERMINAL, None, status=status,
                          usage_total=self.usage_total, **extra)
        self.close()
        return event

    def close(self) -> None:
        if not self.closed:
            self.closed = True
            os.close(self._fd)
