"""Check a run's trace.jsonl, report.json and ledger.jsonl against the HW3 invariants.

Usage: python scripts/check_run.py <trace.jsonl> [<report.json> [<ledger.jsonl>]]
"""

import json
import sys
from pathlib import Path

import jsonschema

REPO_ROOT = Path(__file__).resolve().parents[1]
TRACE_SCHEMA = json.loads((REPO_ROOT / "trace.schema.json").read_text())
REPORT_SCHEMA = json.loads((REPO_ROOT / "report.schema.json").read_text())
LEDGER_SCHEMA = json.loads((REPO_ROOT / "ledger.schema.json").read_text())


def load_lines(path: Path) -> tuple[list[dict], list[str]]:
    """Invariant 1 (part): the file parses line by line."""
    items, errors = [], []
    for i, line in enumerate(path.read_text().splitlines(), 1):
        try:
            items.append(json.loads(line))
        except json.JSONDecodeError as e:
            errors.append(f"{path.name} line {i}: not valid JSON: {e}")
    return items, errors


def attempts_of(events: list[dict]) -> list[int | None]:
    """The attempt of each event: the attempt of the last resume event at or before it."""
    out, current = [], None
    for event in events:
        if event.get("kind") == "resume":
            current = event.get("attempt")
        out.append(current)
    return out


def check_trace(events: list[dict], require_via: bool = True) -> list[str]:
    errors = []

    # Invariant 1: every line validates against trace.schema.json.
    for i, event in enumerate(events, 1):
        try:
            jsonschema.validate(event, TRACE_SCHEMA)
        except jsonschema.ValidationError as e:
            errors.append(f"line {i}: schema: {e.message}")

    # Invariant 2: step starts at 1 and goes up by exactly 1, also across restarts.
    for i, event in enumerate(events, 1):
        if event.get("step") != i:
            errors.append(f"line {i}: step is {event.get('step')}, expected {i}")
            break

    # Invariant 7: the first event is a resume with attempt 1; each later resume adds 1.
    if not events or events[0].get("kind") != "resume" or events[0].get("attempt") != 1:
        errors.append("the first event is not a resume event with attempt 1")
    attempts = [e.get("attempt") for e in events if e.get("kind") == "resume"]
    if attempts != list(range(1, len(attempts) + 1)):
        errors.append(f"resume attempts are {attempts}, expected 1, 2, 3, ...")

    # Invariant 3: exactly one terminal event, and it is the last line.
    terminals = [i for i, e in enumerate(events, 1) if e.get("kind") == "terminal"]
    if len(terminals) != 1:
        errors.append(f"expected exactly 1 terminal event, found {len(terminals)}")
    elif terminals[0] != len(events):
        errors.append(f"terminal event is on line {terminals[0]}, not the last line")

    # Invariant 4 (trace side): usage_total equals the per-counter sum over model_call events.
    sums: dict[str, int] = {}
    for event in events:
        if event.get("kind") == "model_call":
            for key, value in event.get("usage", {}).items():
                sums[key] = sums.get(key, 0) + value
    if terminals:
        total = events[terminals[0] - 1].get("usage_total", {})
        for key in sorted(set(sums) | set(total)):
            if total.get(key, 0) != sums.get(key, 0):
                errors.append(f"usage_total.{key} is {total.get(key, 0)}, "
                              f"sum over model_call is {sums.get(key, 0)}")

    # Invariant 6: a tool_request is followed by its tool_result, or by a resume after a kill.
    for i, event in enumerate(events, 1):
        if event.get("kind") == "tool_request":
            nxt = events[i] if i < len(events) else {}
            if nxt.get("kind") != "resume" and (nxt.get("kind") != "tool_result" or nxt.get("tool") != event.get("tool")):
                errors.append(f"line {i}: tool_request is not immediately followed by its tool_result")

    # At most one discovery event in each attempt.
    found = [a for a, e in zip(attempts_of(events), events) if e.get("kind") == "discovery"]
    if len(found) != len(set(found)):
        errors.append("an attempt has more than one discovery event")

    # Every dispatched call went through MCP, and every refusal says who refused it.
    for i, event in enumerate(events, 1):
        if require_via and event.get("kind") in ("tool_request", "tool_result") and event.get("via") != "mcp":
            errors.append(f"line {i}: {event['kind']} has no via mcp")
        if event.get("kind") == "tool_result" and event.get("ok") is False and "refused_by" not in event \
                and str(event.get("error", "")).lower().startswith("refused"):
            errors.append(f"line {i}: refused tool_result has no refused_by")

    return errors


def check_report(report: dict, events: list[dict]) -> list[str]:
    errors = []

    try:
        jsonschema.validate(report, REPORT_SCHEMA)
    except jsonschema.ValidationError as e:
        errors.append(f"report schema: {e.message}")

    if {e.get("run_id") for e in events} != {report.get("run_id")}:
        errors.append("the trace and report.json do not share one run_id")

    alerts = report.get("alerts", [])
    alert_count = report.get("scan", {}).get("alert_count")
    if len(alerts) != alert_count:
        errors.append(f"report has {len(alerts)} rows, scan.alert_count is {alert_count}")
    ids = [a.get("alert_id") for a in alerts]
    if len(ids) != len(set(ids)):
        errors.append("an alert_id appears twice in report.json")

    keys = [(a.get("path", ""), a.get("line", 0), a.get("test_id", "")) for a in alerts]
    if keys != sorted(keys):
        errors.append("rows are not ordered by path, then line, then test_id")

    # Invariant 4 (report side): used_tokens is exactly the sum of input + output.
    charged = sum(e["usage"]["input"] + e["usage"]["output"]
                  for e in events if e.get("kind") == "model_call")
    used = report.get("budget", {}).get("used_tokens")
    if used != charged:
        errors.append(f"budget.used_tokens is {used}, sum of input + output is {charged}")

    # Invariant 5: work after a checkpoint can repeat, so an alert can be settled more than
    # once. The last settling state_change and the last remediation state_change match the row.
    for alert in alerts:
        aid = alert.get("alert_id")
        mine = [e for e in events if e.get("kind") == "state_change" and e.get("alert_id") == aid]
        settles = [e for e in mine if "alert_status" in e]
        if not settles:
            errors.append(f"{aid}: no settling state_change")
        elif (settles[-1]["alert_status"], settles[-1]["label"]) != (alert.get("status"), alert.get("label")):
            errors.append(f"{aid}: last state_change says ({settles[-1]['alert_status']}, {settles[-1]['label']}), "
                          f"row says ({alert.get('status')}, {alert.get('label')})")
        remediation = alert.get("remediation", {})
        states = [e for e in mine if e.get("node") == "remediation"]
        if not states or states[-1].get("checks") != remediation.get("checks"):
            errors.append(f"{aid}: the last remediation checks in the trace differ from report.json")

        # The runtime routes the alert: only label 1 is remediated.
        decisions = [e for e in events if e.get("kind") == "routing" and e.get("alert_id") == aid
                     and e.get("decision") in ("remediate", "skip_remediation")]
        labelled_1 = alert.get("status") == "classified" and alert.get("label") == 1
        if not decisions or decisions[-1].get("by") != "runtime":
            errors.append(f"{aid}: no remediate/skip_remediation routing by the runtime")
        elif (decisions[-1]["decision"] == "remediate") != labelled_1:
            errors.append(f"{aid}: routed to {decisions[-1]['decision']} but label is {alert.get('label')}")
        if not labelled_1 and remediation.get("status") != "skipped":
            errors.append(f"{aid}: remediation is {remediation.get('status')} but the row is not labelled 1")

    return errors


def check_ledger(rows: list[dict], events: list[dict], report: dict | None = None) -> list[str]:
    errors = []
    for i, row in enumerate(rows, 1):
        try:
            jsonschema.validate(row, LEDGER_SCHEMA)
        except jsonschema.ValidationError as e:
            errors.append(f"ledger line {i}: schema: {e.message}")
    stamps = [r.get("ts", 0) for r in rows]
    if any(b <= a for a, b in zip(stamps, stamps[1:])):
        errors.append("ledger ts does not go up from row to row")

    started, finished = {}, {}
    for row in rows:
        seen = started if row.get("status") == "call_started" else finished
        if row.get("call_id") in seen:
            errors.append(f"{row.get('call_id')}: two {row.get('status')} rows")
        seen[row.get("call_id")] = row
    for call_id, row in finished.items():
        if call_id not in started or started[call_id]["ts"] >= row["ts"]:
            errors.append(f"{call_id}: call_finished without an earlier call_started")
        elif started[call_id]["attempt"] != row["attempt"]:
            errors.append(f"{call_id}: call_started and call_finished have different attempts")

    # Each call_finished row has one model_call event with the same call_id, usage and attempt.
    calls = {}
    for attempt, event in zip(attempts_of(events), events):
        if event.get("kind") == "model_call":
            if event.get("call_id") in calls:
                errors.append(f"{event.get('call_id')}: two model_call events")
            calls[event.get("call_id")] = (attempt, event)
    if set(calls) != set(finished):
        errors.append(f"model_call events and call_finished rows differ: "
                      f"{sorted(set(calls) ^ set(finished))[:5]}")
    for call_id, (attempt, event) in calls.items():
        row = finished.get(call_id)
        if row is not None and (row.get("usage") != event.get("usage") or row.get("attempt") != attempt):
            errors.append(f"{call_id}: the ledger row and the model_call event differ in usage or attempt")

    if report is not None:
        charged = sum(r["usage"]["input"] + r["usage"]["output"] for r in finished.values())
        if charged != report.get("budget", {}).get("used_tokens"):
            errors.append(f"ledger charge {charged} differs from budget.used_tokens")
        if {r.get("run_id") for r in rows} - {report.get("run_id")}:
            errors.append("a ledger row has another run_id than report.json")
    return errors


def main() -> None:
    if len(sys.argv) not in (2, 3, 4):
        print(__doc__)
        sys.exit(2)

    events, errors = load_lines(Path(sys.argv[1]))
    errors += check_trace(events)
    summary = f"{len(events)} events"
    report = None
    if len(sys.argv) >= 3:
        report = json.loads(Path(sys.argv[2]).read_text())
        errors += check_report(report, events)
        summary += f", {len(report.get('alerts', []))} rows"
    if len(sys.argv) == 4:
        rows, more = load_lines(Path(sys.argv[3]))
        errors += more + check_ledger(rows, events, report)
        open_rows = {r["call_id"] for r in rows if r.get("status") == "call_started"} \
            - {r["call_id"] for r in rows if r.get("status") == "call_finished"}
        summary += f", {len(rows)} ledger rows ({len(open_rows)} open)"

    if errors:
        print(f"FAIL ({summary})")
        for error in errors:
            print(f"  - {error}")
        sys.exit(1)
    print(f"OK ({summary})")


if __name__ == "__main__":
    main()
