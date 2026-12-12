"""Command line: vulnagent --input <checkout> --output <dir> --config <config.toml>."""

import argparse
from contextlib import closing
import time
from pathlib import Path
import shutil

from dotenv import load_dotenv

from vulnagent.bandit_tool import run_bandit
from vulnagent.config import load_config
from vulnagent.graph import Agent
from vulnagent.llm import ModelClient
from vulnagent.report import build_report, summary, target_commit, write_report
from vulnagent.trace import TerminalStatus, Trace
from vulnagent.config import REPO_ROOT
from vulnagent.codeact import CodeActToolbox
from vulnagent.mcp_host import McpToolbox


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="vulnagent")
    parser.add_argument("--input", required=True, type=Path, help="Root of the target checkout")
    parser.add_argument("--output", required=True, type=Path,
                        help="Directory for report.json and trace.jsonl")
    parser.add_argument("--config", required=True, type=Path, help="Configuration file in .toml format")
    return parser.parse_args()


def discover(input_dir: Path, scan: dict, trace: Trace) -> list[dict]:
    """Discovery: run Bandit over the [scan] scope.

    The runtime runs Bandit itself, not through the dispatcher, so it is recorded
    as a state_change rather than a tool_request/tool_result pair (those carry via).
    """
    args = {"paths": scan["paths"], "exclude": scan["exclude"], "min_severity": scan["min_severity"]}
    try:
        alerts = run_bandit(input_dir, scan)
    except BaseException as e:
        trace.state_change(None, "discover", tool="bandit", args=args, ok=False, error=f"{type(e).__name__}: {e}")
        raise
    trace.state_change(None, "discover", tool="bandit", args=args, ok=True, alerts=len(alerts))
    return alerts


def image_commit() -> str | None:
    """The pinned commit the sandbox image recorded at build time (the sandbox hides .git)."""
    path = Path("/etc/vulnagent-target-commit")
    return path.read_text().strip() if path.is_file() else None


def make_toolbox(cfg: dict, input_dir: Path, trace: Trace):
    """The agent's tools for [agent] kind."""
    kind = cfg["agent"]["kind"]
    if kind == "mcp":
        return McpToolbox(REPO_ROOT / cfg["mcp"]["config"], input_dir, trace, analysis_scope=cfg["scan"]["paths"])
    if kind == "codeact":
        return CodeActToolbox(cfg, input_dir, trace)
    raise ValueError(f"unknown agent kind {kind!r}")


def main() -> None:
    load_dotenv()
    args = parse_args()
    cfg = load_config(args.config)
    args.output.mkdir(parents=True, exist_ok=True)
    # save a copy of the config next to the outputs
    saved_config = args.output / "config.toml"
    if args.config.resolve() != saved_config.resolve():
        shutil.copyfile(args.config, saved_config)
    trace = Trace(args.output / "trace.jsonl", f"{args.input.resolve().name}-{int(time.time())}")

    agent: Agent | None = None
    alerts: list[dict] = []
    status = TerminalStatus.CRASHED  # replaced only if agent.run() returns
    try:
        model = cfg["model"]
        client = ModelClient(model["provider"], model["name"], cfg["budget"]["output_allowance"],
                             model.get("reasoning_effort"))
        with closing(make_toolbox(cfg, args.input, trace)) as toolbox:
            # Create the agent before discovery so a later crash can settle every alert.
            agent = Agent(cfg, toolbox, trace, client)
            alerts = agent.alerts = discover(args.input, cfg["scan"], trace)
            status = agent.run(alerts)
    except BaseException as e:
        status = TerminalStatus.CRASHED
        if agent is not None:
            agent.settle_remaining("error", f"Not classified: the run crashed ({type(e).__name__}: {e}).",
                                   node="crash")
        raise
    finally:
        # always write the terminal event and report.json, also after a crash
        trace.terminal(status)
        commit = image_commit() or cfg.get("target", {}).get("commit") or target_commit(args.input)
        report = build_report(
            str(args.input), commit, cfg["scan"], alerts,
            agent.rows if agent is not None else {},
            cfg["budget"]["max_tokens"], trace.used_tokens,
            agent.budget.exhausted if agent is not None else False,
        )
        write_report(args.output / "report.json", report)
        print(f"{status}: {summary(report)}")
