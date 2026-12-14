"""End-to-end runs of the command line on Radicale with a fake model: Postgres, the MCP
server over HTTP, kills and resumes. No model calls.

Needs a Postgres server on 127.0.0.1 with user and database "agent": set TEST_POSTGRES_PORT
and POSTGRES_PASSWORD, for example for a local `docker run postgres:17-alpine`.
"""

import json
import os
import re
import socket
import sys
import uuid
from pathlib import Path

import pytest
from conftest import start_server, stop_server

from vulnagent import cli
from vulnagent.llm import ModelReply, ToolCall
from vulnagent.trace import Trace

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))
from check_run import check_ledger, check_report, check_trace  # noqa: E402

RADICALE = REPO_ROOT / "targets" / "radicale"
PG_PORT = os.environ.get("TEST_POSTGRES_PORT")
pytestmark = [pytest.mark.skipif(not RADICALE.is_dir(), reason="Radicale target not cloned"),
              pytest.mark.skipif(not PG_PORT or not os.environ.get("POSTGRES_PASSWORD"),
                                 reason="no test Postgres (TEST_POSTGRES_PORT, POSTGRES_PASSWORD)")]

CONFIG = """\
[scan]
paths = ["radicale"]
exclude = ["radicale/tests"]
min_severity = "MEDIUM"
bandit_version = "1.9.4"
max_alerts = 500

[model]
provider = "openai-compatible"
base_url = "https://llm.invalid/v1"
name = "fake"
api_key_var = "TEST_API_KEY"

[budget]
max_tokens = {max_tokens}
output_allowance = 1000
max_steps = 2000

[run]
id = "{run_id}"

[checkpoint]
durability = "sync"

[postgres]
host = "127.0.0.1"
port = {pg_port}
database = "agent"
user = "agent"
password_var = "POSTGRES_PASSWORD"

[mcp]
url = "{url}"
"""


class Killed(BaseException):
    """Stands in for kill -9: nothing in the agent catches it."""


class AutoSubmitModel:
    """Submits label 1 for every alert, citing the flagged line, and ends each remediation
    without a patch. Dies on model call `kill_on`."""

    model = "fake"

    def __init__(self, kill_on: int | None = None):
        self.calls = 0
        self.kill_on = kill_on

    def complete(self, items: list[dict], tools: list[dict]) -> ModelReply:
        self.calls += 1
        if self.calls == self.kill_on:
            raise Killed()
        usage = {"input": 2000, "output": 100}
        if any(str(item.get("content", "")).startswith("Remediation stage") for item in items):
            return ModelReply("No change.", [], "stop", usage, [])
        path, line = re.search(r"File: (\S+), line (\d+)", items[1]["content"]).groups()
        args = {"label": 1, "rationale": "Fake rationale.",
                "evidence": [{"path": path, "start_line": int(line), "end_line": int(line)}]}
        return ModelReply("", [ToolCall(f"call_{self.calls}", "submit", json.dumps(args))], "tool_calls", usage, [])


@pytest.fixture(scope="module")
def server(tmp_path_factory):
    root = tmp_path_factory.mktemp("work")
    proc, url = start_server(root, RADICALE)
    yield root, url
    stop_server(proc)


def start(server, monkeypatch, model, run_id: str, max_tokens: int = 1_000_000) -> Path:
    """Point the CLI at a fresh config for run_id, with the fake model in place of the endpoint."""
    root, url = server
    config = root / f"{run_id}.toml"
    config.write_text(CONFIG.format(max_tokens=max_tokens, run_id=run_id, pg_port=PG_PORT, url=url))
    out = root / "runs" / run_id
    monkeypatch.setenv("TEST_API_KEY", "unused")
    monkeypatch.setattr(cli, "ModelClient", lambda *args, **kwargs: model)
    monkeypatch.setattr(sys, "argv", ["vulnagent", "--input", str(RADICALE), "--output", str(out),
                                      "--config", str(config)])
    return out


def finish(out: Path) -> tuple[dict, list[dict], list[dict]]:
    """Run the agent to its normal end, then check the three outputs together."""
    with pytest.raises(SystemExit) as end:
        cli.main()
    assert end.value.code == 0
    events = [json.loads(line) for line in (out / "trace.jsonl").read_text().splitlines()]
    report = json.loads((out / "report.json").read_text())
    ledger = [json.loads(line) for line in (out / "ledger.jsonl").read_text().splitlines()]
    assert check_trace(events) == []
    assert check_report(report, events) == []
    assert check_ledger(ledger, events, report) == []
    return report, events, ledger


def new_run_id() -> str:
    return f"test-{uuid.uuid4().hex[:8]}"


def test_a_full_run_writes_a_valid_report_and_ledger(server, monkeypatch):
    run_id = new_run_id()
    report, events, ledger = finish(start(server, monkeypatch, AutoSubmitModel(), run_id))
    assert report["run_id"] == run_id and report["scan"]["alert_count"] == len(report["alerts"]) == 10
    assert report["target"]["commit"] == "eff8027f3dc4910be1659ee71f4b4a454ade5a8c"
    assert {r["status"] for r in report["alerts"]} == {"classified"}
    assert events[0]["kind"] == "resume" and events[0]["checkpoint_id"] is None
    assert events[0]["next_alert_id"] == report["alerts"][0]["alert_id"]
    assert [e["kind"] for e in events].count("discovery") == 1
    assert events[-1]["status"] == "completed"
    assert {r["status"] for r in ledger} == {"call_started", "call_finished"} and len(ledger) == 40


def test_a_killed_run_resumes_from_its_checkpoint(server, monkeypatch):
    run_id = new_run_id()
    out = start(server, monkeypatch, AutoSubmitModel(kill_on=5), run_id)  # 3rd alert's classification
    with pytest.raises(Killed):
        cli.main()
    start(server, monkeypatch, AutoSubmitModel(), run_id)
    report, events, ledger = finish(out)
    resumes = [e for e in events if e["kind"] == "resume"]
    assert [e["attempt"] for e in resumes] == [1, 2]
    assert resumes[1]["checkpoint_id"] and resumes[1]["next_alert_id"] == report["alerts"][2]["alert_id"]
    assert [e["kind"] for e in events].count("discovery") == 2
    assert len({r["alert_id"] for r in report["alerts"]}) == 10
    open_rows = {r["call_id"] for r in ledger} - {r["call_id"] for r in ledger if r["status"] == "call_finished"}
    assert open_rows == {"call-00005"}  # the interrupted call, never charged
    assert report["budget"]["used_tokens"] == 2100 * 20  # 2 calls for each of the 10 alerts


def test_a_kill_between_the_ledger_and_the_trace_is_repaired(server, monkeypatch):
    run_id = new_run_id()
    out = start(server, monkeypatch, AutoSubmitModel(), run_id)
    original = Trace.model_call

    def die_on_the_third(trace, *args, **kwargs):
        if kwargs["call_id"] == "call-00003":
            raise Killed()
        return original(trace, *args, **kwargs)

    monkeypatch.setattr(Trace, "model_call", die_on_the_third)
    with pytest.raises(Killed):
        cli.main()
    monkeypatch.setattr(Trace, "model_call", original)
    start(server, monkeypatch, AutoSubmitModel(), run_id)
    report, events, ledger = finish(out)
    repaired = [i for i, e in enumerate(events) if e.get("repaired")]
    assert len(repaired) == 1 and events[repaired[0]]["call_id"] == "call-00003"
    assert events[repaired[0] + 1]["kind"] == "resume"  # copied in before the new attempt


def test_a_low_budget_run_settles_the_rest_as_budget_exhausted(server, monkeypatch):
    report, events, _ = finish(start(server, monkeypatch, AutoSubmitModel(), new_run_id(), max_tokens=10_000))
    statuses = [r["status"] for r in report["alerts"]]
    assert statuses[0] == "classified" and statuses[-1] == "budget_exhausted"
    assert report["budget"]["exhausted"] is True and events[-1]["status"] == "budget_exhausted"


def test_a_finished_run_only_writes_its_outputs_again(server, monkeypatch):
    run_id = new_run_id()
    out = start(server, monkeypatch, AutoSubmitModel(), run_id)
    finish(out)
    before = (out / "trace.jsonl").read_text()
    (out / "report.json").unlink()
    start(server, monkeypatch, AutoSubmitModel(kill_on=1), run_id)  # any model call would fail
    finish(out)
    assert (out / "trace.jsonl").read_text() == before


def test_get_file_prints_the_denial(tmp_path, capsys):
    assert cli.test_get_file(str(tmp_path / "expectedresults-0.1.csv")) == 1
    assert capsys.readouterr().err.startswith("denied: ENOENT ")
    (tmp_path / "x.txt").write_text("x")
    assert cli.test_get_file(str(tmp_path / "x.txt")) == 0
    assert capsys.readouterr().out.startswith("allowed: ")


def test_access_host_prints_the_denial(capsys, monkeypatch):
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
        listener.listen()
        assert cli.test_access_host(f"127.0.0.1:{port}") == 0
        assert capsys.readouterr().out.startswith("allowed: ")
    assert cli.test_access_host(f"127.0.0.1:{port}") == 1  # nothing listens any more
    assert capsys.readouterr().err.startswith("denied: ECONNREFUSED ")

    def blackhole(sock, address):
        raise TimeoutError("timed out")

    monkeypatch.setattr(socket.socket, "connect", blackhole)
    assert cli.test_access_host("192.0.2.1:443") == 1
    assert capsys.readouterr().err.startswith("denied: TIMEOUT ")
