"""Command line.

    vulnagent --input <dir> --output <dir> --config <config.toml>
    vulnagent --config <config.toml> --test-get-file <path>
    vulnagent --config <config.toml> --test-access-host <host:port>

A scan is one run, named by [run] id, which is also the LangGraph thread_id. Each
start of the process is one attempt: it loads the run's last checkpoint from
Postgres, if there is one, writes a resume event and continues the same run.
"""

import argparse
import errno
import os
import shutil
import socket
import sys
from pathlib import Path, PurePosixPath

from dotenv import load_dotenv
from langgraph.checkpoint.postgres import PostgresSaver

from vulnagent.bandit_tool import cap_alerts, run_bandit
from vulnagent.config import load_config
from vulnagent.graph import Agent, build_graph, start_state
from vulnagent.llm import ModelClient
from vulnagent.mcp_host import McpToolbox
from vulnagent.policy import withheld_reason
from vulnagent.report import build_report, summary, target_commit, write_report
from vulnagent.store import UNAVAILABLE, Store, conninfo, log
from vulnagent.trace import TerminalStatus, Trace

CONNECT_TIMEOUT_S = 5
RECURSION_LIMIT = 10_000  # graph steps in one attempt: one per alert, at most 500 alerts
TARGET_ENTRIES = ("testcode", "helpers", "app.py", "radicale", "python", "scripts")  # what the tools may see


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="vulnagent")
    parser.add_argument("--input", type=Path, help="Root of the target checkout (read only)")
    parser.add_argument("--output", type=Path,
                        help="Directory for report.json, trace.jsonl, ledger.jsonl and the workspace copy")
    parser.add_argument("--config", required=True, type=Path, help="Configuration file in .toml format")
    parser.add_argument("--test-get-file", metavar="PATH", help="Try to read PATH, which should be denied")
    parser.add_argument("--test-access-host", metavar="HOST:PORT",
                        help="Try to connect to HOST:PORT, which should be denied")
    args = parser.parse_args()
    if args.test_get_file is None and args.test_access_host is None and (args.input is None or args.output is None):
        parser.error("a scan needs --input and --output")
    return args


# The two test commands. They make no model call, no Postgres write and no MCP call.

def errno_name(e: OSError) -> str:
    return errno.errorcode.get(e.errno, str(e.errno)) if e.errno else type(e).__name__


def test_get_file(path: str) -> int:
    try:
        with open(path, "rb") as f:
            size = len(f.read())
    except OSError as e:
        print(f"denied: {errno_name(e)} {e.strerror or e}: {path}", file=sys.stderr)
        return 1
    print(f"allowed: read {size} bytes from {path}")
    return 0


def test_access_host(target: str) -> int:
    host, _, port = target.rpartition(":")
    host = host.strip("[]")
    try:
        family, kind, proto, _, address = socket.getaddrinfo(host, int(port), type=socket.SOCK_STREAM)[0]
        with socket.socket(family, kind, proto) as sock:
            sock.settimeout(CONNECT_TIMEOUT_S)
            sock.connect(address)
    except TimeoutError:
        print(f"denied: TIMEOUT no connection to {target} within {CONNECT_TIMEOUT_S} s", file=sys.stderr)
        return 1
    except socket.gaierror as e:
        names = {v: k for k, v in vars(socket).items() if k.startswith("EAI_")}
        print(f"denied: {names.get(e.errno, 'EAI')} {e.strerror}: {host}", file=sys.stderr)
        return 1
    except OSError as e:
        print(f"denied: {errno_name(e)} {e.strerror or e}: {target}", file=sys.stderr)
        return 1
    print(f"allowed: connected to {target} ({address[0]})")
    return 0


# The scan

def copy_target(inputs: Path, workspace: Path) -> None:
    """Copy the allowed files from the read-only input to the run's workspace, once per run.

    The copy is made in a temp directory and renamed, so a kill leaves no half copy.
    """
    if workspace.exists():
        return
    tmp = workspace.with_name(workspace.name + ".tmp")
    shutil.rmtree(tmp, ignore_errors=True)
    tmp.mkdir(parents=True)

    def ignore(directory: str, names: list[str]) -> set[str]:
        rel = PurePosixPath(Path(directory).relative_to(inputs).as_posix())
        return {n for n in names if withheld_reason(rel / n) is not None}

    for entry in TARGET_ENTRIES:
        src = inputs / entry
        if src.is_dir():
            shutil.copytree(src, tmp / entry, symlinks=True, ignore=ignore)
        elif src.is_file():
            shutil.copy2(src, tmp / entry)
    tmp.rename(workspace)


def next_alert(values: dict, rows: dict[str, dict]) -> str | None:
    """The first alert the agent will work on in this attempt, or None if none remains."""
    if values["status"] != "running":
        return None
    return next((a["alert_id"] for a in values["alerts"][values["cursor"]:] if a["alert_id"] not in rows), None)


def stream(app, payload, thread: dict, store: Store) -> None:
    """Run the graph to the end. If Postgres goes away, wait for it and continue from the last
    checkpoint. If the first checkpoint was never written, start again from the start state."""
    while True:
        try:
            for _ in app.stream(payload, thread, durability="sync"):
                pass
            return
        except UNAVAILABLE as e:
            log(f"Postgres unavailable during the graph ({type(e).__name__}: {e}); waiting for it")
            store.ping()
            # stream(None) with no checkpoint raises EmptyInputError, so keep the start state then.
            if store.retry("load checkpoint", lambda: app.checkpointer.get_tuple(thread)) is not None:
                payload = None


def write_outputs(args: argparse.Namespace, cfg: dict, store: Store, trace: Trace, values: dict) -> dict:
    """report.json from the results table, and the ledger export."""
    report = build_report(cfg["run"]["id"], str(args.input), target_commit(args.input), cfg["scan"],
                          values["alerts"], store.load_rows(), cfg["budget"]["max_tokens"], trace.used_tokens,
                          values["status"] == TerminalStatus.BUDGET_EXHAUSTED)
    write_report(args.output / "report.json", report)
    store.export_ledger(args.output / "ledger.jsonl")
    return report


def env(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        sys.exit(f"vulnagent: the environment variable {name} is not set")
    return value


def scan(args: argparse.Namespace, cfg: dict) -> int:
    run_id = cfg["run"]["id"]
    args.output.mkdir(parents=True, exist_ok=True)
    saved_config = args.output / "config.toml"
    if args.config.resolve() != saved_config.resolve():
        shutil.copyfile(args.config, saved_config)

    model = cfg["model"]
    client = ModelClient(model["provider"], model["name"], cfg["budget"]["output_allowance"],
                         model.get("reasoning_effort"), base_url=model["base_url"],
                         api_key=env(model["api_key_var"]))
    store = Store(conninfo(cfg["postgres"], env(cfg["postgres"]["password_var"])), run_id)
    store.setup()
    saver = PostgresSaver(store.pool)
    store.retry("checkpoint setup", saver.setup)
    thread = {"configurable": {"thread_id": run_id}, "recursion_limit": RECURSION_LIMIT}
    checkpoint = store.retry("load checkpoint", lambda: saver.get_tuple(thread))
    trace = Trace(args.output / "trace.jsonl", run_id)

    if checkpoint is None:
        alerts = cap_alerts(run_bandit(args.input, cfg["scan"]), cfg["scan"]["max_alerts"])
        values = start_state(alerts)
    else:
        saved = checkpoint.checkpoint["channel_values"]
        # The first checkpoint holds the start state as the graph input.
        values = saved if "alerts" in saved else saved["__start__"]

    if trace.finished:
        # The run already ended. A restart only writes the outputs again.
        print(f"{run_id} already finished: {summary(write_outputs(args, cfg, store, trace, values))}")
        return 0

    # A kill between the call_finished row and its model_call event leaves a call that
    # the trace lacks. Copy it in before the resume event, in the attempt it belongs to.
    for call in store.finished_calls():
        if call["call_id"] not in trace.model_call_ids:
            trace.model_call(call["alert_id"], call["role"], call["model"], call["usage"],
                             call_id=call["call_id"], repaired=True)

    attempt = trace.attempt + 1
    next_alert_id = next_alert(values, store.load_rows())
    trace.resume(attempt, checkpoint.config["configurable"]["checkpoint_id"] if checkpoint else None,
                 next_alert_id)
    if checkpoint is None:
        trace.state_change(None, "discover", tool="bandit", ok=True, alerts=len(values["alerts"]),
                           args={k: cfg["scan"][k] for k in ("paths", "exclude", "min_severity", "max_alerts")})

    toolbox = None
    if next_alert_id is not None:
        workspace = args.output / "target"
        copy_target(args.input, workspace)
        toolbox = McpToolbox(cfg["mcp"]["url"], trace, workspace, cfg["scan"]["paths"])
    try:
        agent = Agent(cfg, toolbox, trace, client, store, attempt)
        app = build_graph(agent).compile(checkpointer=saver)
        stream(app, values if checkpoint is None else None, thread, store)
        values = store.retry("load final state", lambda: app.get_state(thread).values)
    finally:
        if toolbox is not None:
            toolbox.close()

    status = TerminalStatus(values["status"])
    trace.terminal(status)
    report = write_outputs(args, cfg, store, trace, values)
    store.close()
    print(f"{status}: {summary(report)}")
    return 0


def main() -> None:
    load_dotenv()
    args = parse_args()
    if args.test_get_file is not None:
        sys.exit(test_get_file(args.test_get_file))
    if args.test_access_host is not None:
        sys.exit(test_access_host(args.test_access_host))
    sys.exit(scan(args, load_config(args.config)))
