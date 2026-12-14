"""Tests for the MCP host: discovery, dispatcher refusals, the refused_by layer and reconnects."""

import json
import sys
import threading
from pathlib import Path

import pytest
from conftest import free_port, start_server, stop_server
from mcp.shared.exceptions import MCPError
from mcp.types import CONNECTION_CLOSED

from vulnagent.cli import copy_target
from vulnagent.config import REPO_ROOT
from vulnagent.mcp_host import McpConnection, McpToolbox
from vulnagent.trace import TerminalStatus, Trace

sys.path.insert(0, str(REPO_ROOT / "scripts"))
from check_run import check_trace  # noqa: E402

ALERT = {"alert_id": "testcode-BenchmarkTest00011-py-3-B608", "path": "testcode/BenchmarkTest00011.py"}


@pytest.fixture(scope="module")
def target(tmp_path_factory) -> Path:
    root = tmp_path_factory.mktemp("owasp")
    (root / "testcode").mkdir()
    (root / "testcode/BenchmarkTest00011.py").write_text("def f(x):\n    q = 'SELECT ' + x\n    return q\n")
    (root / "testcode/BenchmarkTest00012.py").write_text("def g(x):\n    return x\n")
    (root / "expectedresults-0.1.csv").write_text("BenchmarkTest00011,sqli,true,89\n")
    return root


def read_events(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text().splitlines()]


@pytest.fixture(scope="module")
def run(target, tmp_path_factory):
    root = tmp_path_factory.mktemp("work")
    workspace = root / "runs" / "test" / "target"
    copy_target(target, workspace)
    proc, url = start_server(root, target)
    trace_path = root / "trace.jsonl"
    trace = Trace(trace_path, "test")
    trace.resume(1, None, ALERT["alert_id"])
    toolbox = McpToolbox(url, trace, workspace, ["testcode/*.py"])
    observations = {}
    try:
        with toolbox.open_alert(ALERT):
            calls = {
                "host_only": ("set_alert", {"alert_id": "BenchmarkTest00012"}),
                "unknown": ("run_shell", {"cmd": "ls"}),
                "bad_args": ("read_file", {"path": "x.py", "colour": "red"}),
                "bad_json": ("read_file", None),
                "server": ("read_file", {"path": "testcode/BenchmarkTest00012.py"}),
                "foreign_callers": ("callers", {"name": "g"}),
                "foreign_callees": ("callees", {"name": "g"}),
                "answer_key": ("read_file", {"path": "expectedresults-0.1.csv"}),
                "ok": ("read_file", {"path": "testcode/BenchmarkTest00011.py"}),
            }
            for key, (name, args) in calls.items():
                raw = '{"path": ' if args is None else json.dumps(args)
                observations[key] = toolbox.dispatch(ALERT["alert_id"], key, name, raw)
    finally:
        toolbox.close()
        stop_server(proc)
        trace.terminal(TerminalStatus.COMPLETED)
    return toolbox, observations, read_events(trace_path)


def test_discovery_offers_listed_tools_minus_host_only(run):
    toolbox, _, events = run
    discovery = [e for e in events if e["kind"] == "discovery"]
    assert len(discovery) == 1 and discovery[0]["server"] == "vulnagent"
    offered = set(discovery[0]["tools"])
    assert {"locate", "dataflow", "read_file", "edit", "rescan", "submit"} <= offered
    assert not offered & {"open_run", "set_alert", "review_patch"}
    assert {spec["name"] for spec in toolbox.specs()} == offered


@pytest.mark.parametrize("key", ["host_only", "unknown", "bad_args", "bad_json"])
def test_dispatcher_refuses_before_the_server(run, key):
    _, observations, events = run
    assert not observations[key].ok
    result = [e for e in events if e["kind"] == "tool_result"][list(observations).index(key)]
    assert result["refused_by"] == "dispatcher" and result["via"] == "mcp"


@pytest.mark.parametrize("key", ["server", "answer_key", "foreign_callers", "foreign_callees"])
def test_server_refusals_are_marked_server(run, key):
    _, observations, events = run
    result = [e for e in events if e["kind"] == "tool_result"][list(observations).index(key)]
    assert not observations[key].ok and result["refused_by"] == "server"
    assert result["error"].startswith("refused")


def test_an_allowed_call_succeeds_and_the_trace_holds(run):
    _, observations, events = run
    assert observations["ok"].ok and "SELECT" in observations["ok"].text
    assert all(e.get("via") == "mcp" for e in events if e["kind"] in ("tool_request", "tool_result"))
    assert check_trace(events) == []


def test_a_call_is_sent_again_after_the_server_comes_back(target, tmp_path):
    workspace = tmp_path / "runs" / "test" / "target"
    copy_target(target, workspace)
    port = free_port()
    proc, url = start_server(tmp_path, target, port)
    trace = Trace(tmp_path / "trace.jsonl", "test")
    trace.resume(1, None, ALERT["alert_id"])
    toolbox = McpToolbox(url, trace, workspace, ["testcode/*.py"])
    servers = [proc]
    try:
        with toolbox.open_alert(ALERT):
            proc.kill()  # like a deleted MCP Pod
            proc.wait()
            restart = threading.Timer(3, lambda: servers.append(start_server(tmp_path, target, port)[0]))
            restart.start()
            obs = toolbox.dispatch(ALERT["alert_id"], "c1", "read_file",
                                   json.dumps({"path": "testcode/BenchmarkTest00011.py"}))
            restart.join()
    finally:
        toolbox.close()
        for p in servers:
            stop_server(p)
    trace.terminal(TerminalStatus.COMPLETED)
    events = read_events(tmp_path / "trace.jsonl")
    assert obs.ok and "SELECT" in obs.text  # the restored server still has the alert open
    assert [e["kind"] for e in events].count("discovery") == 1
    assert check_trace(events) == []


def test_an_edit_whose_reply_was_lost_is_not_made_twice(target, tmp_path, monkeypatch):
    workspace = tmp_path / "runs" / "test" / "target"
    copy_target(target, workspace)
    proc, url = start_server(tmp_path, target)
    trace = Trace(tmp_path / "trace.jsonl", "test")
    trace.resume(1, None, ALERT["alert_id"])
    toolbox = McpToolbox(url, trace, workspace, ["testcode/*.py"])
    original = McpConnection.call_tool
    sent = []

    def lose_the_first_edit_reply(conn, name, args, meta=None):
        result = original(conn, name, args, meta)
        if name == "edit":
            sent.append(meta)
            if len(sent) == 1:
                raise MCPError(CONNECTION_CLOSED, "Connection closed")  # the server made the edit
        return result

    monkeypatch.setattr(McpConnection, "call_tool", lose_the_first_edit_reply)
    try:
        with toolbox.open_alert(ALERT):
            obs = toolbox.dispatch(ALERT["alert_id"], "c1", "edit", json.dumps(
                {"path": ALERT["path"], "old": "return q", "new": "return q  # checked"}))
    finally:
        toolbox.close()
        stop_server(proc)
    trace.terminal(TerminalStatus.COMPLETED)
    assert obs.ok and len(sent) == 2 and sent[0] == sent[1]  # sent again with the same id
    assert (workspace / ALERT["path"]).read_text().count("# checked") == 1
    assert check_trace(read_events(tmp_path / "trace.jsonl")) == []
