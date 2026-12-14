"""Tests for the agent loop with a scripted model. No network calls."""

import itertools
import json
import sys
from pathlib import Path

import pytest

from langgraph.checkpoint.memory import InMemorySaver
from psycopg import OperationalError

from vulnagent.cli import stream
from vulnagent.dispatcher import LocalToolbox
from vulnagent.graph import Agent, build_graph, start_state
from vulnagent.llm import ModelReply, ToolCall
from vulnagent.trace import TerminalStatus, Trace
from vulnagent.workspace import Workspace

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))
from check_run import check_trace  # noqa: E402

OWASP = REPO_ROOT / "targets" / "owasp-benchmark-python"
pytestmark = pytest.mark.skipif(not OWASP.is_dir(), reason="OWASP target not cloned")

P11 = "testcode/BenchmarkTest00011.py"
P12 = "testcode/BenchmarkTest00012.py"


def make_alert(path: str, line: int) -> dict:
    slug = path.replace("/", "-").replace(".", "-")
    return {"alert_id": f"{slug}-{line}-B608", "test_id": "B608", "path": path, "line": line,
            "severity": "MEDIUM", "confidence": "LOW",
            "issue_text": "Possible SQL injection vector through string-based query construction.",
            "code": f"{line} sql = f'SELECT ...'"}


A11, A12 = make_alert(P11, 47), make_alert(P12, 48)
_ids = itertools.count(1)


def tool(name: str, **args) -> ToolCall:
    return ToolCall(f"call_{next(_ids)}", name, json.dumps(args))


def submit(path: str, label: int = 0, start: int = 45, end: int = 48) -> ToolCall:
    return tool("submit", label=label, rationale="The query is parameterised (line 47).",
                evidence=[{"path": path, "start_line": start, "end_line": end}])


def reply(*calls: ToolCall, text: str = "", finish: str | None = None,
          inp: int = 1000, out: int = 100) -> ModelReply:
    return ModelReply(text=text, tool_calls=list(calls),
                      finish_reason=finish or ("tool_calls" if calls else "stop"),
                      usage={"input": inp, "output": out}, output_items=[])


class ScriptedModel:
    """Plays back a fixed list of replies, one per model call."""

    model = "scripted"

    def __init__(self, replies: list[ModelReply]):
        self.replies = list(replies)
        self.calls = 0

    def complete(self, items: list[dict], tools: list[dict]) -> ModelReply:
        self.calls += 1
        return self.replies.pop(0)


class FakeStore:
    """The results table and the ledger, in memory."""

    def __init__(self):
        self.rows: dict[str, dict] = {}
        self.ledger: list[dict] = []

    def load_rows(self) -> dict[str, dict]:
        return dict(self.rows)

    def save_row(self, row: dict) -> None:
        self.rows.setdefault(row["alert_id"], row)

    def start_call(self, alert_id: str, attempt: int, role: str, model: str) -> str:
        call_id = f"call-{sum(r['status'] == 'call_started' for r in self.ledger) + 1:05d}"
        self.ledger.append({"call_id": call_id, "status": "call_started", "alert_id": alert_id, "attempt": attempt})
        return call_id

    def finish_call(self, call_id: str, alert_id: str, attempt: int, role: str, model: str, usage: dict) -> None:
        self.ledger.append({"call_id": call_id, "status": "call_finished", "alert_id": alert_id,
                            "attempt": attempt, "usage": usage})

    @property
    def calls_started(self) -> int:
        return sum(r["status"] == "call_started" for r in self.ledger)

    def ping(self) -> None:
        pass

    def retry(self, what, fn):
        return fn()


def run_graph(agent: Agent, alerts, saver=None, first: bool = True) -> TerminalStatus:
    """Run the graph to the end, as one attempt of the CLI does; return the run's status."""
    agent.trace.resume(agent.attempt, None, None)
    app = build_graph(agent).compile(checkpointer=saver or InMemorySaver())
    thread = {"configurable": {"thread_id": "test-run"}, "recursion_limit": 100}
    for _ in app.stream(start_state(list(alerts)) if first else None, thread, durability="sync"):
        pass
    return TerminalStatus(app.get_state(thread).values["status"])


def run(tmp_path, replies, alerts=(A11, A12), max_tokens=1_000_000, max_steps=100):
    """Run the agent with a scripted model; check the trace invariants; return the results."""
    cfg = {"budget": {"max_tokens": max_tokens, "output_allowance": 1000, "max_steps": max_steps}}
    trace_path = tmp_path / "trace.jsonl"
    trace = Trace(trace_path, "test-run")
    model = ScriptedModel(replies)
    with Workspace(OWASP) as ws:
        agent = Agent(cfg, LocalToolbox(ws, trace), trace, model, FakeStore())
        status = run_graph(agent, alerts)
    trace.terminal(status)

    events = [json.loads(line) for line in trace_path.read_text().splitlines()]
    assert check_trace(events, require_via=False) == []  # HW1's in-process path has no via
    settles = [e["alert_id"] for e in events if e["kind"] == "state_change" and "alert_status" in e]
    assert sorted(settles) == sorted(a["alert_id"] for a in alerts)  # each alert is settled exactly once
    return status, agent.rows, events, model


def decisions(events: list[dict]) -> list[tuple[str, str]]:
    return [(e["decision"], e["by"]) for e in events if e["kind"] == "routing"]


def test_read_then_submit_classifies_every_alert(tmp_path):
    status, rows, events, _ = run(tmp_path, [
        reply(tool("read_file", path=P11, start_line=40, end_line=50)),
        reply(submit(P11, label=0)),
        reply(submit(P12, label=1)),
    ])
    assert status is TerminalStatus.COMPLETED
    assert (rows[A11["alert_id"]]["status"], rows[A11["alert_id"]]["label"]) == ("classified", 0)
    assert (rows[A12["alert_id"]]["status"], rows[A12["alert_id"]]["label"]) == ("classified", 1)
    assert decisions(events)[:4] == [("triage", "runtime"), ("tools", "model"),
                                     ("triage", "runtime"), ("submit", "model")]


def test_a_refused_submit_goes_back_to_the_model(tmp_path):
    status, rows, events, _ = run(tmp_path, [
        reply(submit(P11, start=50, end=999)),  # evidence past the end of the file
        reply(submit(P11)),
        reply(submit(P12)),
    ])
    assert status is TerminalStatus.COMPLETED
    assert rows[A11["alert_id"]]["status"] == "classified"
    refused = [e for e in events if e["kind"] == "tool_result" and not e["ok"]]
    assert refused[0]["tool"] == "submit"


def test_a_cut_off_reply_is_an_error_and_the_run_goes_on(tmp_path):
    status, rows, _, _ = run(tmp_path, [
        reply(finish="max_output_tokens"),
        reply(submit(P12)),
    ])
    assert status is TerminalStatus.COMPLETED
    assert (rows[A11["alert_id"]]["status"], rows[A11["alert_id"]]["label"]) == ("error", None)
    assert rows[A12["alert_id"]]["status"] == "classified"


def test_text_without_a_tool_call_is_nudged(tmp_path):
    status, _, events, _ = run(tmp_path, [
        reply(text="I think this is safe."),
        reply(submit(P11)),
        reply(submit(P12)),
    ])
    assert status is TerminalStatus.COMPLETED
    assert ("nudge", "runtime") in decisions(events)


def test_the_budget_cutoff_marks_the_rest_budget_exhausted(tmp_path):
    # 54_000 + 100 used leaves 900, less than the 1000-token output allowance alone.
    status, rows, events, model = run(tmp_path, [reply(submit(P11), inp=54_000)], max_tokens=55_000)
    assert status is TerminalStatus.BUDGET_EXHAUSTED
    assert rows[A11["alert_id"]]["status"] == "classified"
    assert (rows[A12["alert_id"]]["status"], rows[A12["alert_id"]]["label"]) == ("budget_exhausted", None)
    cutoff = [e for e in events if e["kind"] == "routing" and e["decision"] == "budget_exhausted"][0]
    assert cutoff["required"] > cutoff["remaining"]
    assert model.calls == 1


def test_a_zero_budget_never_calls_the_model(tmp_path):
    status, rows, _, model = run(tmp_path, [], max_tokens=0)
    assert status is TerminalStatus.BUDGET_EXHAUSTED
    assert {r["status"] for r in rows.values()} == {"budget_exhausted"}
    assert model.calls == 0


def test_max_steps_stops_the_run(tmp_path):
    status, rows, _, _ = run(tmp_path, [
        reply(tool("list_dir")),  # step 1: model call, step 2: tool
    ], max_steps=2)
    assert status is TerminalStatus.MAX_STEPS
    assert {r["status"] for r in rows.values()} == {"error"}


@pytest.mark.parametrize("limit", [1, 2, 3])
def test_step_limit_also_applies_inside_a_batch(tmp_path, limit):
    status, rows, events, model = run(tmp_path, [
        reply(tool("list_dir"), tool("read_file", path=P11), submit(P11)),
    ], alerts=[A11], max_steps=limit)
    assert status is TerminalStatus.MAX_STEPS
    assert rows[A11["alert_id"]]["status"] == "error"
    assert model.calls + sum(e["kind"] == "tool_request" for e in events) == limit
    assert ("max_steps", "runtime") in decisions(events)


def test_repeating_the_same_request_is_no_progress(tmp_path):
    status, rows, events, _ = run(tmp_path, [reply(tool("list_dir")) for _ in range(4)])
    assert status is TerminalStatus.NO_PROGRESS
    assert {r["status"] for r in rows.values()} == {"error"}
    assert ("no_progress", "runtime") in decisions(events)

@pytest.mark.parametrize("limit", [2, 3, 4])
def test_submit_at_step_limit_keeps_classification_and_bounds_refusals(tmp_path, limit):
    status, rows, events, model = run(tmp_path, [
        reply(submit(P11), tool("list_dir"), tool("list_dir")),
    ], alerts=[A11], max_steps=limit)
    assert status == (TerminalStatus.MAX_STEPS if limit < 4 else TerminalStatus.COMPLETED)
    assert rows[A11["alert_id"]]["status"] == "classified"
    assert ("skip_remediation", "runtime") in decisions(events)
    assert model.calls + sum(e["kind"] == "tool_request" for e in events) == limit
    results = [e for e in events if e["kind"] == "tool_result" and e["tool"] == "list_dir"]
    assert len(results) == limit - 2 and all(not e["ok"] for e in results)


def test_calls_after_an_accepted_submit_are_recorded_as_refused(tmp_path):
    status, rows, events, _ = run(tmp_path, [
        reply(submit(P11), tool("unknown_tool")),
        reply(submit(P12)),
    ])
    assert status is TerminalStatus.COMPLETED
    assert rows[A11["alert_id"]]["status"] == "classified"
    request = [e for e in events if e["kind"] == "tool_request" and e["tool"] == "unknown_tool"]
    assert len(request) == 1
    result = events[request[0]["step"]]  # the line right after the request
    assert result["kind"] == "tool_result" and result["ok"] is False
    assert "already submitted" in result["error"]


def test_a_nudge_goes_back_to_triage(tmp_path):
    _, _, events, _ = run(tmp_path, [
        reply(text="I think this is safe."),
        reply(submit(P11)),
        reply(submit(P12)),
    ])
    seq = decisions(events)
    i = seq.index(("nudge", "runtime"))
    assert seq[i + 1] == ("triage", "runtime")



class ReviewingToolbox(LocalToolbox):
    """HW1's tools plus a fixed review, to test the runtime's remediation routing."""

    can_remediate = True

    def review(self, alert: dict) -> dict:
        return {"status": "accepted", "diff": "--- a/x\n+++ b/x\n",
                "checks": {"applies": True, "touches_flagged_line": True, "clean_rescan": True}}


def test_the_runtime_routes_only_label_1_to_remediation(tmp_path):
    cfg = {"budget": {"max_tokens": 1_000_000, "output_allowance": 1000, "max_steps": 100}}
    trace_path = tmp_path / "trace.jsonl"
    trace = Trace(trace_path, "test-run")
    model = ScriptedModel([
        reply(submit(P11, label=1)),
        reply(text="Replaced the string concatenation with a parameter."),  # remediation ends: no tool call
        reply(submit(P12, label=0)),
    ])
    with Workspace(OWASP) as ws:
        agent = Agent(cfg, ReviewingToolbox(ws, trace), trace, model, FakeStore())
        status = run_graph(agent, [A11, A12])
    trace.terminal(status)
    events = [json.loads(line) for line in trace_path.read_text().splitlines()]
    assert check_trace(events, require_via=False) == []  # HW1's in-process path has no via
    seq = decisions(events)
    assert ("remediate", "runtime") in seq and ("skip_remediation", "runtime") in seq
    assert ("end_remediation", "model") in seq
    remediation = [e for e in events if e["kind"] == "state_change" and e["node"] == "remediation"]
    assert [e["alert_id"] for e in remediation] == [A11["alert_id"], A12["alert_id"]]
    assert all("alert_status" not in e and "label" not in e for e in remediation)
    assert agent.rows[A11["alert_id"]]["remediation"]["status"] == "accepted"
    assert agent.rows[A12["alert_id"]]["remediation"]["status"] == "skipped"
    roles = [e["role"] for e in events if e["kind"] == "model_call"]
    assert roles == ["classifier", "remediator", "classifier"]


def test_submit_is_declined_during_remediation(tmp_path):
    cfg = {"budget": {"max_tokens": 1_000_000, "output_allowance": 1000, "max_steps": 100}}
    trace_path = tmp_path / "trace.jsonl"
    trace = Trace(trace_path, "test-run")
    model = ScriptedModel([
        reply(submit(P11, label=1)),
        reply(submit(P11, label=0)),  # tries to change its answer during remediation
        reply(text="Done."),
    ])
    with Workspace(OWASP) as ws:
        agent = Agent(cfg, ReviewingToolbox(ws, trace), trace, model, FakeStore())
        run_graph(agent, [A11])
    trace.terminal(TerminalStatus.COMPLETED)
    events = [json.loads(line) for line in trace_path.read_text().splitlines()]
    assert check_trace(events, require_via=False) == []  # HW1's in-process path has no via
    declined = [e for e in events if e["kind"] == "tool_result" and not e["ok"]]
    assert len(declined) == 1 and "classification stage" in declined[0]["error"]
    assert agent.rows[A11["alert_id"]]["label"] == 1


class WritingToolbox(ReviewingToolbox):
    """Pretends edit is a write tool, to test that the runtime declines it while classifying."""

    write_tools = frozenset({"edit"})


def test_edit_is_declined_while_classifying(tmp_path):
    cfg = {"budget": {"max_tokens": 1_000_000, "output_allowance": 1000, "max_steps": 100}}
    trace_path = tmp_path / "trace.jsonl"
    trace = Trace(trace_path, "test-run")
    edit = ToolCall("call_edit", "edit", json.dumps({"path": P11, "old": "a", "new": "b"}))
    model = ScriptedModel([
        ModelReply("", [edit], "tool_calls", {"input": 10, "output": 10}, []),
        reply(submit(P11, label=0)),
    ])
    with Workspace(OWASP) as ws:
        agent = Agent(cfg, WritingToolbox(ws, trace), trace, model, FakeStore())
        run_graph(agent, [A11])
    trace.terminal(TerminalStatus.COMPLETED)
    events = [json.loads(line) for line in trace_path.read_text().splitlines()]
    assert check_trace(events, require_via=False) == []
    declined = [e for e in events if e["kind"] == "tool_result" and not e["ok"]]
    assert len(declined) == 1 and "remediation stage" in declined[0]["error"]


class Killed(Exception):
    """Stands in for a kill: the attempt ends in the middle of a model call."""


class KillingModel(ScriptedModel):
    def __init__(self, replies, kill_on: int):
        super().__init__(replies)
        self.kill_on = kill_on

    def complete(self, items, tools):
        if self.calls + 1 == self.kill_on:
            self.calls += 1
            raise Killed()
        return super().complete(items, tools)


def test_a_restart_loads_the_checkpoint_and_repeats_only_the_open_alert(tmp_path):
    cfg = {"budget": {"max_tokens": 1_000_000, "output_allowance": 1000, "max_steps": 100}}
    saver, store = InMemorySaver(), FakeStore()
    trace = Trace(tmp_path / "trace.jsonl", "test-run")
    with Workspace(OWASP) as ws:
        # Attempt 1 settles A11 and dies in its first model call for A12.
        model = KillingModel([reply(submit(P11))], kill_on=2)
        with pytest.raises(Killed):
            run_graph(Agent(cfg, LocalToolbox(ws, trace), trace, model, store), [A11, A12], saver)
        # Attempt 2 starts from the checkpoint after A11.
        agent = Agent(cfg, LocalToolbox(ws, trace), trace, ScriptedModel([reply(submit(P12))]), store, attempt=2)
        status = run_graph(agent, [A11, A12], saver, first=False)
    trace.terminal(status)
    events = [json.loads(line) for line in (tmp_path / "trace.jsonl").read_text().splitlines()]
    assert check_trace(events, require_via=False) == []
    assert status is TerminalStatus.COMPLETED
    assert sorted(store.rows) == sorted([A11["alert_id"], A12["alert_id"]])
    settles = [e["alert_id"] for e in events if e["kind"] == "state_change" and "alert_status" in e]
    assert settles == [A11["alert_id"], A12["alert_id"]]  # A11 is not done again
    open_calls = {r["call_id"] for r in store.ledger} - {r["call_id"] for r in store.ledger
                                                          if r["status"] == "call_finished"}
    assert open_calls == {"call-00002"}  # the call the kill interrupted stays open
    assert [r["attempt"] for r in store.ledger if r["call_id"] == "call-00003"] == [2, 2]



def test_steps_before_a_kill_still_count_after_the_restart(tmp_path):
    cfg = {"budget": {"max_tokens": 1_000_000, "output_allowance": 1000, "max_steps": 5}}
    saver, store = InMemorySaver(), FakeStore()
    path = tmp_path / "trace.jsonl"
    trace = Trace(path, "test-run")
    with Workspace(OWASP) as ws:
        # Attempt 1 makes 3 steps (a call, list_dir, a call that the kill cuts off) before
        # A11 has a checkpoint, so the checkpoint that loads is the one from the start.
        model = KillingModel([reply(tool("list_dir"))], kill_on=2)
        with pytest.raises(Killed):
            run_graph(Agent(cfg, LocalToolbox(ws, trace), trace, model, store), [A11], saver)
        trace.close()
        trace = Trace(path, "test-run")  # a new process reads the trace again
        model = ScriptedModel([reply(tool("read_file", path=P11, start_line=1, end_line=5))])
        agent = Agent(cfg, LocalToolbox(ws, trace), trace, model, store, attempt=2)
        assert agent.steps == 3
        status = run_graph(agent, [A11], saver, first=False)
    trace.terminal(status)
    events = [json.loads(line) for line in path.read_text().splitlines()]
    assert check_trace(events, require_via=False) == []
    assert status is TerminalStatus.MAX_STEPS and model.calls == 1  # 2 more steps, not 5
    assert store.calls_started + sum(e["kind"] == "tool_request" for e in events) == 5


class FirstPutFails(InMemorySaver):
    """Loses Postgres during the first checkpoint write, before any checkpoint exists."""

    def __init__(self):
        super().__init__()
        self.failed = False

    def put(self, *args, **kwargs):
        if not self.failed:
            self.failed = True
            raise OperationalError("the connection was lost")
        return super().put(*args, **kwargs)


def test_a_failed_first_checkpoint_starts_again_from_the_start_state(tmp_path):
    cfg = {"budget": {"max_tokens": 1_000_000, "output_allowance": 1000, "max_steps": 100}}
    trace = Trace(tmp_path / "trace.jsonl", "test-run")
    store = FakeStore()
    trace.resume(1, None, A11["alert_id"])
    with Workspace(OWASP) as ws:
        agent = Agent(cfg, LocalToolbox(ws, trace), trace, ScriptedModel([reply(submit(P11))]), store)
        app = build_graph(agent).compile(checkpointer=FirstPutFails())
        thread = {"configurable": {"thread_id": "test-run"}, "recursion_limit": 100}
        stream(app, start_state([A11]), thread, store)  # stream(None) would raise EmptyInputError
    assert app.checkpointer.failed and app.get_state(thread).values["status"] == "completed"
    assert list(store.rows) == [A11["alert_id"]]
