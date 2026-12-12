"""Tests for the MCP server over real stdio, on a tiny OWASP-like project."""

import asyncio
import json
import subprocess
import sys
from pathlib import Path

import pytest
from mcp.client.session import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

from vulnagent.bandit_tool import BanditError
from vulnagent.patching import apply_diff, check_patch, make_diff, rescan, touched_region
from vulnagent.policy import AccessPolicy, Refusal

CASE_11 = '''from flask import request

def init(app):
    @app.route("/case11", methods=["POST"])
    def BenchmarkTest00011_post():
        param = request.cookies.get("c", "x")
        sql = "SELECT * FROM users WHERE name = '" + param + "'"
        cur = get_cursor()
        cur.execute(sql)
        return "ok"
'''


@pytest.fixture(scope="module")
def project(tmp_path_factory) -> Path:
    root = tmp_path_factory.mktemp("owasp")
    (root / "testcode").mkdir()
    (root / "testcode/BenchmarkTest00011.py").write_text(CASE_11)
    (root / "testcode/BenchmarkTest00012.py").write_text(CASE_11.replace("00011", "00012"))
    (root / "helpers").mkdir()
    (root / "helpers/db.py").write_text("def get_cursor():\n    return None\n")
    (root / "expectedresults-0.1.csv").write_text("BenchmarkTest00011,sqli,true,89\n")
    (root / ".git").mkdir()
    (root / ".git/HEAD").write_text("ref: refs/heads/main\n")
    return root


def run_session(project: Path, workdir: Path, calls: list[tuple[str, dict]]) -> tuple[list, list]:
    """Start the server over stdio, run the calls in order, return (tools, results)."""
    async def go():
        params = StdioServerParameters(command=sys.executable,
                                       args=["-m", "vulnagent.server", "--source", str(project), "--workdir", str(workdir)],
                                       env={"SYSTEM_PYTHON": sys.executable, "PATH": "/usr/bin:/bin"})
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write, read_timeout_seconds=600) as session:
                await session.initialize()
                tools = (await session.list_tools()).tools
                results = []
                for name, args in calls:
                    res = await session.call_tool(name, args)
                    results.append((res.is_error, res.content[0].text if res.content else ""))
                return tools, results
    return asyncio.run(go())


def test_call_graph_checks_the_subject_before_returning_neighbours(project, tmp_path):
    first = {"name": "BenchmarkTest00011_post"}
    second = {"name": "BenchmarkTest00012_post", "module": "testcode.BenchmarkTest00012"}
    _, results = run_session(project, tmp_path, [
        ("callees", first),
        ("set_alert", {"alert_id": "BenchmarkTest00011"}),
        ("callers", first),
        ("callees", first),
        ("callers", second),
        ("callees", second),
        ("set_alert", {"alert_id": "BenchmarkTest00012"}),
        ("callees", second),
        ("callers", first),
    ])
    for i in (0, 4, 5, 8):
        failed, text = results[i]
        assert failed and text.startswith("refused") and "case" in text, text
    for i in (1, 2, 3, 6, 7):
        assert not results[i][0], results[i][1]


@pytest.fixture(scope="module")
def session(project, tmp_path_factory):
    calls = [
        ("set_alert", {"alert_id": "testcode-BenchmarkTest00011-py-9-B608"}),
        ("read_file", {"path": "expectedresults-0.1.csv"}),
        ("read_file", {"path": "missing/expectedresults-0.1.csv"}),
        ("read_file", {"path": ".git/HEAD"}),
        ("read_file", {"path": "testcode/BenchmarkTest00012.py"}),
        ("edit", {"path": "../outside.py", "old": "a", "new": "b"}),
        ("edit", {"path": "helpers/db.py", "old": "None", "new": "1"}),
        ("read_file", {"path": 7}),
        ("read_file", {"path": "helpers/db.py", "extra": True}),
        ("no_such_tool", {}),
        ("dataflow", {"path": "testcode/BenchmarkTest00011.py", "line": 7}),
        ("edit", {"path": "testcode/BenchmarkTest00011.py",
                  "old": "sql = \"SELECT * FROM users WHERE name = '\" + param + \"'\"\n        cur = get_cursor()\n        cur.execute(sql)",
                  "new": "sql = \"SELECT * FROM users WHERE name = ?\"\n        cur = get_cursor()\n        cur.execute(sql, (param,))"}),
        ("review_patch", {}),
    ]
    tools, results = run_session(project, tmp_path_factory.mktemp("work"), calls)
    return {t.name: t for t in tools}, dict(zip(range(len(calls)), results))


def test_tools_list_marks_host_only_and_uses_strict_schemas(session):
    tools, _ = session
    assert {"locate", "source", "dataflow", "read_file", "edit", "rescan"} <= set(tools)
    assert {n for n, t in tools.items() if (t.meta or {}).get("host_only")} == {"set_alert", "review_patch"}
    assert all(t.input_schema.get("additionalProperties") is False for t in tools.values())


@pytest.mark.parametrize("index", [1, 2, 3, 4, 5, 6, 7, 8, 9])
def test_forbidden_or_malformed_calls_are_refused(session, index):
    _, results = session
    is_error, text = results[index]
    assert is_error and text.startswith("refused"), text


def test_the_answer_key_is_refused_even_where_it_does_not_exist(session):
    assert "answer key" in session[1][2][1]


def test_dataflow_returns_edges_into_the_query(session):
    is_error, text = session[1][10]
    assert not is_error
    edges = json.loads(text)["edges"]
    assert any(e["var"] == "param" and e["to_line"] == 7 for e in edges)


def test_a_parameterised_fix_is_accepted(session):
    is_error, text = session[1][12]
    review = json.loads(text)
    assert not is_error and review["status"] == "accepted", review
    assert review["checks"] == {"applies": True, "touches_flagged_line": True, "clean_rescan": True}


def test_policy_refuses_writes_outside_the_open_file(tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n")
    (tmp_path / "b.py").write_text("y = 2\n")
    policy = AccessPolicy(tmp_path)
    with pytest.raises(Refusal):
        policy.resolve_write("a.py")  # no alert open
    policy.open_path = "a.py"
    assert policy.resolve_write("a.py") == (tmp_path / "a.py").resolve()
    with pytest.raises(Refusal):
        policy.resolve_write("b.py")


def test_diff_round_trip_and_flagged_line():
    before = "a\nb\nc\nd\n"
    after = "a\nB\nc\nd\n"
    diff = make_diff("f.py", before, after)
    assert apply_diff(diff, before) == after
    assert apply_diff(diff, "a\nX\nc\nd\n") is None
    assert touched_region(diff, 2) is not None and touched_region(diff, 4) is None


def test_an_unchanged_file_is_rejected_with_no_checks(tmp_path):
    result = check_patch("f.py", "x = 1\n", "x = 1\n", tmp_path, 1, "B608")
    assert result["status"] == "rejected" and result["diff"] == ""


def _write(root: Path, text: str) -> None:
    (root / "f.py").write_text(text)


EVAL = "def f(x):\n    return eval(x)\n"


def test_a_nosec_comment_is_not_a_fix(tmp_path):
    hidden = EVAL.replace("eval(x)", "eval(x)  # nosec")
    _write(tmp_path, hidden)
    result = check_patch("f.py", EVAL, hidden, tmp_path, 2, "B307")
    assert result["checks"]["touches_flagged_line"] is True
    assert result["checks"]["clean_rescan"] is False and result["status"] == "rejected"


def test_a_patch_that_breaks_the_syntax_is_not_clean(tmp_path):
    broken = EVAL.replace("eval(x)", "eval(x")
    _write(tmp_path, broken)
    result = check_patch("f.py", EVAL, broken, tmp_path, 2, "B307")
    assert result["checks"]["clean_rescan"] is False and result["status"] == "rejected"


def test_a_real_fix_is_still_accepted(tmp_path):
    fixed = "import ast\n" + EVAL.replace("eval(x)", "ast.literal_eval(x)")
    _write(tmp_path, fixed)
    assert check_patch("f.py", EVAL, fixed, tmp_path, 2, "B307")["status"] == "accepted"


def test_bandit_skipping_a_file_is_not_a_clean_scan(tmp_path):
    # ast.parse(str) succeeds, but Bandit reads bytes and rejects the encoding.
    changed = "# coding: missing-encoding\n" + EVAL.replace("eval(x)", "eval(x)  # changed")
    _write(tmp_path, changed)
    with pytest.raises(BanditError, match="errors"):
        rescan(tmp_path, "f.py")
    result = check_patch("f.py", EVAL, changed, tmp_path, 2, "B307")
    assert result["diff"] and result["status"] == "rejected"
    assert result["checks"] == {"applies": True, "touches_flagged_line": True, "clean_rescan": False}


def test_rescan_requires_metrics_for_the_requested_file(tmp_path, monkeypatch):
    def incomplete_scan(cmd, **kwargs):
        Path(cmd[cmd.index("-o") + 1]).write_text(json.dumps(
            {"errors": [], "results": [], "metrics": {"./other.py": {}, "_totals": {}}}))
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(subprocess, "run", incomplete_scan)
    _write(tmp_path, "pass\n")
    with pytest.raises(BanditError, match="did not scan"):
        rescan(tmp_path, "f.py")
