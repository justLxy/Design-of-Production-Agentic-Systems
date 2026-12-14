"""The MCP server: CLDK analysis, text, edit and rescan tools over the run's workspace copy.

    python -m vulnagent.server [--root /work] [--inputs /inputs] [--host 0.0.0.0] [--port 8000]

The server runs in its own Pod and speaks the MCP streamable HTTP transport. It
serves the workspace that the host opens with the host-only open_run tool: the
copy of the allowed target files that the agent made under --root. --inputs is
the read-only pinned source. set_alert resets the open file from it, and edit and
review_patch diff against it. The open run and the open alert are saved in
<root>/mcp-state.json, so a new server Pod serves the same workspace and alert
after a Pod delete. The CLDK cache stays inside the Pod, in --cache.

The host sends each tool call with a request id in _meta, and the same id when it
sends the call again after a lost connection. edit saves the id in mcp-state.json
before it writes the file, so an edit whose reply was lost is not made twice, also
by a new server Pod. Files are written to a temporary file and renamed, so a kill
leaves the old or the new file, never half of one.

Every path goes through AccessPolicy. Refusals are tool errors whose text starts
with "refused".

Parts of this file follow the lecture 6 reference server (reference/cldk_mcp_server.py).
"""

import argparse
import functools
import hashlib
import json
import os
import re
import shutil
import sys
import threading
import time
from pathlib import Path, PurePosixPath
from typing import Annotated, Any, Literal, TypedDict

import jsonschema
from mcp.server import MCPServer
from mcp.server.mcpserver import Context
from mcp.server.mcpserver.exceptions import ToolError
from pydantic import Field
from starlette.responses import PlainTextResponse

from vulnagent import tools as text_tools
from vulnagent.bandit_tool import BanditError
from vulnagent.patching import check_patch, make_diff, rescan as bandit_rescan
from vulnagent.policy import AccessPolicy, Refusal, case_of, withheld_reason

SERVER_NAME = "vulnagent"
HOST_ONLY = ("open_run", "set_alert", "review_patch")
STATE_FILE = "mcp-state.json"
REQUEST_ID = "vulnagent/request_id"  # _meta key: the host's id for one tool call, kept on every retry
MAX_SITES = 100
ANALYSIS_WAIT_S = 900
CLDK_NAME_ERRORS = ("AmbiguousName", "SelectorNotInGraph")
ALERT_ID = re.compile(r"^(?P<slug>.+)-(?P<line>\d+)-(?P<test_id>B\d{3})$")
CASE_NAME = re.compile(r"^BenchmarkTest\d+$")


def log(message: str) -> None:
    print(f"[{SERVER_NAME}] {message}", file=sys.stderr, flush=True)


def write_atomic(path: Path, data: bytes) -> None:
    """Write a temporary file next to path, then rename it over path."""
    tmp = path.with_name(path.name + ".tmp")
    with open(tmp, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# CLDK, built in the background so initialize answers at once

FULL_ANALYSIS_MAX_BYTES = 5_000_000  # OWASP 2.2 MB and Radicale 1.6 MB of .py; SGLang 20 MB


def analysis_files(workspace: Path, scope: list[str]) -> list[str] | None:
    """The files CLDK should analyse: None (the whole project) unless the project is too big.

    CLDK on all of SGLang needs more than half an hour and about 25 GB of memory, so a
    big project is analysed only within scope (the [scan] paths, as globs).
    CLDK's own target_files takes a single file, so Analysis copies these files, at the
    same relative paths, into a separate project directory and analyses that.
    """
    sources = [p for p in workspace.rglob("*.py")
               if withheld_reason(PurePosixPath(p.relative_to(workspace).as_posix())) is None]
    if not scope or sum(p.stat().st_size for p in sources) <= FULL_ANALYSIS_MAX_BYTES:
        return None
    chosen: set[str] = set()
    for pattern in scope:
        for hit in workspace.glob(pattern):
            found = hit.rglob("*.py") if hit.is_dir() else [hit] if hit.suffix == ".py" else []
            chosen |= {p.relative_to(workspace).as_posix() for p in found if p in sources or p.resolve() in sources}
    return sorted(chosen) or None


class Analysis:
    def __init__(self, root: Path, cache: Path, files: list[str] | None = None):
        self.root = root  # the workspace; results use paths relative to it
        self.cache = cache  # CLDK's cache, and the copy of the files in scope, inside this Pod
        self.files = files
        self.ready = threading.Event()
        self.error: Exception | None = None
        self.an: Any = None
        self.overview: dict[str, Any] = {}
        threading.Thread(target=self._build, daemon=True).start()

    def _build(self) -> None:
        started = time.time()
        try:
            from cldk import CLDK
            from cldk.analysis.commons.backend_config import PyCodeAnalyzerConfig
            project = self.root
            if self.files is not None:
                project = self.cache / "project"
                for rel in self.files:
                    (project / rel).parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(self.root / rel, project / rel)
            # The cache is per Pod: a new server Pod builds again instead of reading
            # a cache that the deleted Pod may have left half written.
            self.an = CLDK.python(project_path=str(project), analysis_level="program_dependency_graph",
                                  backend=PyCodeAnalyzerConfig(cache_dir=str(self.cache)))
            self.overview = {o.signature: o for o in self.an.get_callables_overview()}
            scope = "the whole project" if self.files is None else f"{len(self.files)} files in scope"
            log(f"CLDK ready: {len(self.overview)} callables ({scope}) in {time.time() - started:.0f} s")
        except Exception as e:  # reported to every analysis call
            self.error = e
            log(f"CLDK failed: {type(e).__name__}: {e}")
        finally:
            self.ready.set()

    def get(self) -> Any:
        if not self.ready.wait(ANALYSIS_WAIT_S):
            raise ToolError("the CLDK analysis is still being built; try again later")
        if self.error is not None:
            raise ToolError(f"the CLDK analysis failed: {type(self.error).__name__}: {self.error}")
        return self.an


class Served:
    """The run the host opened: its workspace copy, access policy, analysis and open alert."""

    def __init__(self, workspace: Path, scope: list[str], cache_root: Path):
        self.workspace = workspace
        self.scope = scope
        self.policy = AccessPolicy(workspace)
        cache = cache_root / re.sub(r"[^A-Za-z0-9]+", "-", str(workspace)).strip("-")
        self.analysis = Analysis(workspace, cache, analysis_files(workspace, scope))
        self.alert_id: str | None = None
        self.line: int | None = None
        self.test_id: str | None = None
        self.edits: dict[str, dict] = {}  # request id -> the open alert's edit with that id


# Result shapes (the SDK validates every result against these)

class Located(TypedDict):
    path: str
    line: int
    signature: str | None
    name: str | None
    start_line: int | None
    end_line: int | None


class Source(TypedDict):
    signature: str
    path: str
    start_line: int
    end_line: int
    text: str


class Edge(TypedDict):
    from_line: int | None  # None: the value enters at the callable's entry (a parameter or a global)
    to_line: int | None
    var: str


class Dataflow(TypedDict):
    signature: str
    edges: list[Edge]


class Site(TypedDict):
    path: str
    line: int
    signature: str
    external: bool


class Sites(TypedDict):
    sites: list[Site]
    hidden: int


class EntryPoint(TypedDict):
    path: str
    line: int
    signature: str


class EntryPoints(TypedDict):
    entry_points: list[EntryPoint]
    total: int
    hidden: int
    frameworks: list[str]
    unresolved: dict[str, int]
    errors: list[str]


class Text(TypedDict):
    text: str


class Listing(TypedDict):
    path: str
    entries: list[str]


class Edited(TypedDict):
    path: str
    diff: str


class Finding(TypedDict):
    test_id: str
    line: int
    severity: str
    confidence: str
    issue_text: str


class Rescan(TypedDict):
    path: str
    alerts: list[Finding]


class EvidenceRange(TypedDict):
    path: str
    start_line: Annotated[int, Field(ge=1)]
    end_line: Annotated[int, Field(ge=1)]


class Submitted(TypedDict):
    alert_id: str
    label: int
    evidence: int


class Opened(TypedDict):
    alert_id: str
    path: str
    case: str | None


class Checks(TypedDict):
    applies: bool | None
    touches_flagged_line: bool | None
    clean_rescan: bool | None


class Review(TypedDict):
    path: str
    status: str
    diff: str
    checks: Checks


Line = Annotated[int, Field(ge=1)]


class RunOpened(TypedDict):
    workspace: str


def build_server(root: Path, pristine: Path, cache_root: Path) -> MCPServer:
    """root: only workspaces under it can be opened. pristine: the pinned source the copies come from."""
    root = root.resolve()
    state_file = root / STATE_FILE
    current: dict[str, Served | None] = {"run": None}
    lock = threading.Lock()  # sync tools run in worker threads; a retry must not overlap its first try

    def refused(message: str) -> ToolError:
        return ToolError(f"refused: {message}")

    def guarded(fn):
        """Turn rule violations into refusals."""
        @functools.wraps(fn)
        def wrapper(*args, **kwargs):
            try:
                return fn(*args, **kwargs)
            except (Refusal, text_tools.ToolError, text_tools.PathEscapeError) as e:
                raise refused(str(e)) from e
        return wrapper

    def served() -> Served:
        if current["run"] is None:
            raise Refusal("no run is open (the host opens one with open_run)")
        return current["run"]

    def save_state() -> None:
        s = current["run"]
        write_atomic(state_file, json.dumps({"workspace": str(s.workspace), "scope": s.scope,
                                             "alert_id": s.alert_id, "edits": s.edits}).encode())

    def visible(s: Served, path: str) -> bool:
        return bool(path) and s.policy.readable(path)

    def sites(s: Served, nodes) -> Sites:
        shown: list[Site] = []
        hidden = 0
        for node in nodes:
            external = node.kind == "external"
            if not external and not visible(s, node.file):
                hidden += 1
                continue
            shown.append({"path": node.file, "line": node.line, "signature": node.callable, "external": external})
        return {"sites": shown[:MAX_SITES], "hidden": hidden + max(0, len(shown) - MAX_SITES)}

    def enclosing(s: Served, path: str, line: int):
        rel = s.policy.resolve(path).relative_to(s.workspace).as_posix()
        hit = s.analysis.get().locate(rel, line)
        if any(d.code == "file_not_in_graph" for d in hit.diagnostics or []):
            raise Refusal(f"{rel} is not in the analysed project")
        return rel, hit

    def alert_lookup(s: Served, alert_id: str) -> tuple[str, int | None, str | None]:
        workspace = s.workspace
        if CASE_NAME.match(alert_id):
            rel = f"testcode/{alert_id}.py"
            if not (workspace / rel).is_file():
                raise Refusal(f"no case named {alert_id}")
            return rel, None, None
        match = ALERT_ID.match(alert_id)
        if not match:
            raise Refusal(f"{alert_id} is not an alert id or an OWASP case name")
        slug = match["slug"]
        found = [p.relative_to(workspace).as_posix() for p in workspace.rglob("*.py")
                 if re.sub(r"[^A-Za-z0-9]+", "-", p.relative_to(workspace).as_posix()).strip("-") == slug
                 and withheld_reason(PurePosixPath(p.relative_to(workspace).as_posix())) is None]
        if len(found) != 1:
            raise Refusal(f"{alert_id} matches {len(found)} files in the workspace")
        return found[0], int(match["line"]), match["test_id"]

    def open_alert(s: Served, alert_id: str, reset: bool) -> str:
        rel, line, test_id = alert_lookup(s, alert_id)
        # Every alert starts from the pinned file, so its diff holds only its own fix
        # (two alerts in one file would otherwise see and re-report each other's edits).
        if reset and (pristine / rel).is_file():
            write_atomic(s.workspace / rel, (pristine / rel).read_bytes())
        s.policy.open_path = rel
        s.alert_id, s.line, s.test_id = alert_id, line, test_id
        return rel

    def name_error(s: Served, e: Exception) -> str:
        """CLDK's message for an ambiguous or unknown name, in this tool's terms and without
        the names of OWASP cases the model may not read."""
        text = str(e).replace("in_module=", "module=")
        open_case = case_of(s.policy.open_path) if s.policy.open_path else None
        return re.sub(r"BenchmarkTest\d+", lambda m: m[0] if m[0] == open_case else "BenchmarkTest<hidden>", text)

    # A new server Pod continues with the workspace and the alert that the last one had open.
    # The open file is not reset: it may hold the patch of the alert in progress.
    if state_file.is_file():
        try:
            saved = json.loads(state_file.read_text())
            if Path(saved["workspace"]).is_dir():
                current["run"] = Served(Path(saved["workspace"]), saved["scope"], cache_root)
                if saved["alert_id"]:
                    open_alert(current["run"], saved["alert_id"], reset=False)
                current["run"].edits = saved.get("edits", {})
                log(f"restored {saved['workspace']} with alert {saved['alert_id']}")
        except (OSError, ValueError, KeyError, Refusal) as e:
            current["run"] = None
            log(f"ignored {state_file}: {type(e).__name__}: {e}")

    mcp = MCPServer(SERVER_NAME, instructions=(
        "Analysis, text, edit and rescan tools over a disposable copy of the target. "
        "open_run, set_alert and review_patch are for the host only."))

    @mcp.custom_route("/healthz", methods=["GET"])
    async def healthz(request) -> PlainTextResponse:
        """Readiness and liveness probes."""
        return PlainTextResponse("ok")

    # Analysis tools (CLDK 2.0)

    @mcp.tool(description="The callable that encloses a line: its signature and line span, or nulls for module scope.")
    @guarded
    def locate(path: str, line: Line) -> Located:
        s = served()
        rel, hit = enclosing(s, path, line)
        if hit.callable is None:
            return {"path": rel, "line": line, "signature": None, "name": None, "start_line": None, "end_line": None}
        ov = s.analysis.overview.get(hit.callable.signature)
        return {"path": rel, "line": line, "signature": hit.callable.signature, "name": hit.callable.name,
                "start_line": ov.start_line if ov else None, "end_line": ov.end_line if ov else None}

    @mcp.tool(description="The numbered source of a callable, by the signature that locate returns.")
    @guarded
    def source(signature: Annotated[str, Field(min_length=1)]) -> Source:
        s = served()
        s.analysis.get()
        ov = s.analysis.overview.get(signature)
        if ov is None:
            raise Refusal(f"no callable has the signature {signature!r}; use locate to find one")
        s.policy.resolve(ov.path)
        body = s.analysis.an.get_method_bodies([signature]).get(signature, "")
        numbered = "\n".join(f"{n:>5}| {text}" for n, text in enumerate(body.splitlines(), ov.start_line))
        return {"signature": signature, "path": ov.path, "start_line": ov.start_line, "end_line": ov.end_line,
                "text": numbered}

    @mcp.tool(description=("Data-dependence edges inside the callable that encloses a line: each edge says the "
                           "value of var defined at from_line is used at to_line. from_line null means the value "
                           "enters at the callable's entry (a parameter, global or request object)."))
    @guarded
    def dataflow(path: str, line: Line) -> Dataflow:
        s = served()
        _, hit = enclosing(s, path, line)
        if hit.callable is None:
            raise Refusal(f"line {line} of {path} is at module scope, in no callable")
        page = s.analysis.an.get_ddg(hit.callable.signature, page_size=5000)

        def line_of(node_id: str) -> int | None:
            m = re.search(r"@(\d+):\d+$", node_id)
            return int(m.group(1)) if m else None

        edges = [{"from_line": line_of(e.src), "to_line": line_of(e.dst), "var": e.var} for e in page.edges]
        edges.sort(key=lambda e: (e["from_line"] or 0, e["to_line"] or 0, e["var"]))
        return {"signature": hit.callable.signature, "edges": edges}

    def related_sites(name: str, module: str | None, *, incoming: bool) -> Sites:
        # The queried callable and its neighbours are separate access decisions.
        # In particular, external callees have no file to filter by.
        s = served()
        an = s.analysis.get()
        try:
            subject = an.resolve_callable(name, in_module=module)
            if not subject.file:
                raise Refusal("the callable has no workspace file")
            s.policy.resolve(subject.file)
            query = an.callers_of if incoming else an.callees_of
            return sites(s, query(name, in_module=module))
        except Exception as e:
            if type(e).__name__ in CLDK_NAME_ERRORS:
                raise Refusal(name_error(s, e)) from e
            raise

    @mcp.tool(description=("Call sites that call a callable, by name. Add module (dotted, e.g. helpers.db_sqlite) "
                           "when the name is ambiguous. Sites in files you may not read are counted in hidden."))
    @guarded
    def callers(name: Annotated[str, Field(min_length=1)], module: str | None = None) -> Sites:
        return related_sites(name, module, incoming=True)

    @mcp.tool(description=("What a callable calls, by name, including library calls (external: true). Add module "
                           "when the name is ambiguous."))
    @guarded
    def callees(name: Annotated[str, Field(min_length=1)], module: str | None = None) -> Sites:
        return related_sites(name, module, incoming=False)

    @mcp.tool(description=("Route handlers and other entry points in files you may read, with CLDK's "
                           "entry-point coverage report (check it before trusting an empty list)."))
    @guarded
    def entry_points() -> EntryPoints:
        s = served()
        an = s.analysis.get()
        found = an.get_entrypoints()
        shown = [{"path": e.path, "line": e.start_line, "signature": e.signature} for e in found if visible(s, e.path)]
        cov = an.get_entrypoint_coverage()
        return {"entry_points": shown[:MAX_SITES], "total": len(found), "hidden": len(found) - len(shown[:MAX_SITES]),
                "frameworks": list(cov.frameworks_detected or []),
                "unresolved": {str(k): int(v) for k, v in (cov.unresolved or {}).items()},
                "errors": [str(x) for x in (cov.errors or [])]}

    # Text tools (HW1)

    @mcp.tool(description=f"Numbered lines of one file, at most {text_tools.MAX_READ_LINES} per call.")
    @guarded
    def read_file(path: str, start_line: Line = 1, end_line: Line | None = None) -> Text:
        return {"text": text_tools.read_file(served().policy, path, start_line, end_line)}

    @mcp.tool(description=f"Python regex over the files you may read; up to {text_tools.MAX_SEARCH_MATCHES} 'path:line: text' matches.")
    @guarded
    def search(pattern: Annotated[str, Field(min_length=1)], path: str = ".") -> Text:
        return {"text": text_tools.search(served().policy, pattern, path)}

    @mcp.tool(description="Entries of a directory you may read; directories end with '/'.")
    @guarded
    def list_dir(path: str = ".") -> Listing:
        s = served()
        directory = s.policy.resolve(path)
        if not directory.is_dir():
            raise Refusal(f"not a directory: {path}")
        rel = directory.relative_to(s.workspace)
        names = sorted(p.name + ("/" if p.is_dir() else "") for p in directory.iterdir()
                       if s.policy.readable((rel / p.name).as_posix()))
        return {"path": rel.as_posix() or ".", "entries": names[:text_tools.MAX_LIST_ENTRIES]}

    # Write tools

    @mcp.tool(description=("Replace the one exact occurrence of old with new in the open alert's file "
                           "(the only file you may edit). Returns the file's diff against the pinned commit."))
    @guarded
    def edit(path: str, old: Annotated[str, Field(min_length=1)], new: str, ctx: Context) -> Edited:
        request_id = (ctx.request_context.meta or {}).get(REQUEST_ID)
        if request_id is not None and (not isinstance(request_id, str) or not request_id):
            raise Refusal("invalid edit request id")
        with lock:
            s = served()
            target = s.policy.resolve_write(path)
            rel = target.relative_to(s.workspace).as_posix()
            data = target.read_bytes()
            current_hash = sha256(data)
            request_hash = sha256(json.dumps([rel, old, new]).encode())
            done = s.edits.get(request_id) if request_id else None
            if done is not None:
                if done.get("request") != request_hash:
                    raise Refusal("edit request id does not match the recorded arguments")
                if current_hash not in (done["before"], done["after"]):
                    raise Refusal("file changed unexpectedly since the edit was recorded")
            # Before the rename, finish the pending write. After it, only return the diff.
            if done is None or current_hash != done["after"]:
                text = data.decode("utf-8")
                count = text.count(old)
                if count != 1:
                    raise Refusal(f"old occurs {count} times in {path}; it must occur exactly once")
                data = text.replace(old, new, 1).encode("utf-8")
                if request_id and done is None:
                    s.edits[request_id] = {"request": request_hash, "before": current_hash, "after": sha256(data)}
                    try:
                        save_state()
                    except OSError:
                        del s.edits[request_id]
                        raise
                write_atomic(target, data)
            before = (pristine / rel).read_text(encoding="utf-8")
            return {"path": rel, "diff": make_diff(rel, before, target.read_text(encoding="utf-8"))}

    @mcp.tool(description="Bandit 1.9.4 (MEDIUM and up) on one file of the workspace, as it is now.")
    @guarded
    def rescan(path: str) -> Rescan:
        s = served()
        target = s.policy.resolve(path)
        if not target.is_file():
            raise Refusal(f"not a file: {path}")
        rel = target.relative_to(s.workspace).as_posix()
        try:
            return {"path": rel, "alerts": bandit_rescan(s.workspace, rel)}
        except BanditError as e:
            raise ToolError(f"bandit failed: {e}") from e

    # The answer for the open alert

    @mcp.tool(description=("Submit the label for the open alert: 1 = potential vulnerability, 0 = not a "
                           "vulnerability, with a short rationale that cites line numbers and 1 to 5 evidence "
                           "ranges you read. Evidence must be in files you may read."))
    @guarded
    def submit(label: Literal[0, 1], rationale: Annotated[str, Field(min_length=1, max_length=2000)],
               evidence: Annotated[list[EvidenceRange], Field(min_length=1, max_length=5)]) -> Submitted:
        s = served()
        if s.alert_id is None:
            raise Refusal("no alert is open")
        text_tools.submit(s.policy, label, rationale, [dict(e) for e in evidence])
        return {"alert_id": s.alert_id, "label": label, "evidence": len(evidence)}

    # Host-only controls

    @mcp.tool(description=("Host only: serve a workspace copy under the server's root. scope (the [scan] paths) "
                           "limits CLDK on a big project. Opening the open workspace again keeps its analysis."),
              meta={"host_only": True})
    @guarded
    def open_run(workspace: Annotated[str, Field(min_length=1)], scope: list[str]) -> RunOpened:
        path = Path(workspace).resolve()
        if not path.is_relative_to(root) or not path.is_dir():
            raise Refusal(f"{workspace} is not a directory under {root}")
        with lock:
            s = current["run"]
            if s is None or s.workspace != path or s.scope != scope:
                current["run"] = Served(path, scope, cache_root)
                save_state()
        return {"workspace": str(path)}

    @mcp.tool(description="Host only: open an alert by its id (or an OWASP case name) for the per-alert rules.",
              meta={"host_only": True})
    @guarded
    def set_alert(alert_id: Annotated[str, Field(min_length=1)]) -> Opened:
        s = served()
        with lock:
            rel = open_alert(s, alert_id, reset=True)
            s.edits = {}  # the file is back to the pinned text, and only this alert's edits are sent again
            save_state()
        return {"alert_id": alert_id, "path": rel, "case": case_of(rel)}

    @mcp.tool(description="Host only: the open alert's diff against the pinned commit and the three patch checks.",
              meta={"host_only": True})
    @guarded
    def review_patch() -> Review:
        s = served()
        if s.policy.open_path is None or s.line is None:
            raise Refusal("no alert id is open (set_alert with an alert id first)")
        rel = s.policy.open_path
        before = (pristine / rel).read_text(encoding="utf-8")
        after = (s.workspace / rel).read_text(encoding="utf-8")
        result = check_patch(rel, before, after, s.workspace, s.line, s.test_id)
        return {"path": rel, **result}

    mcp.middleware.append(strict_contracts(mcp))
    return mcp


def strict_contracts(mcp: MCPServer):
    """Middleware: strict argument schemas, and refusal text that starts with "refused".

    The SDK builds each input schema from the function signature but lets extra
    arguments through and prefixes errors with "Error executing tool <name>: ".
    Here every schema gets additionalProperties false, tools/list advertises that
    strict schema, and tools/call is validated against it before the tool runs.
    """
    schemas: dict[str, dict] = {}

    async def load() -> dict[str, dict]:
        if not schemas:
            for tool in await mcp.list_tools():
                schemas[tool.name] = {**tool.input_schema, "additionalProperties": False}
        return schemas

    def error(text: str) -> dict:
        return {"content": [{"type": "text", "text": text}], "isError": True}

    async def middleware(ctx, call_next):
        if ctx.method == "tools/call" and isinstance(ctx.params, dict):
            known = await load()
            name = ctx.params.get("name")
            args = ctx.params.get("arguments") or {}
            if name not in known:
                return error(f"refused: unknown tool {name!r}")
            problems = sorted(jsonschema.Draft202012Validator(known[name]).iter_errors(args), key=lambda e: list(e.path))
            if problems:
                where = "/".join(str(p) for p in problems[0].path) or "arguments"
                return error(f"refused: bad arguments for {name}: {where}: {problems[0].message}")
            result = await call_next(ctx)
            if isinstance(result, dict) and result.get("isError"):
                prefix = f"Error executing tool {name}: "
                for block in result.get("content", []):
                    if block.get("type") == "text" and block["text"].startswith(prefix):
                        block["text"] = block["text"][len(prefix):]
            return result
        result = await call_next(ctx)
        if ctx.method == "tools/list" and isinstance(result, dict):
            known = await load()
            for tool in result.get("tools", []):
                if tool.get("name") in known:
                    tool["inputSchema"] = known[tool["name"]]
        return result

    return middleware


def main() -> None:
    parser = argparse.ArgumentParser(prog="vulnagent.server")
    parser.add_argument("--root", type=Path, default=Path("/work"),
                        help="The agent's volume: only workspaces under it can be opened")
    parser.add_argument("--inputs", type=Path, default=Path("/inputs"), help="The read-only pinned target source")
    parser.add_argument("--cache", type=Path, default=Path("/tmp/cldk"), help="CLDK cache, inside the Pod")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args()
    os.environ.setdefault("SYSTEM_PYTHON", sys.executable)
    mcp = build_server(args.root, args.inputs.resolve(), args.cache)
    # Stateless: every request stands alone, so the agent can send the next call to a new server Pod.
    mcp.run(transport="streamable-http", host=args.host, port=args.port, stateless_http=True, json_response=True)


if __name__ == "__main__":
    main()
