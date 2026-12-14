"""Postgres: the LangGraph checkpoints, the results table and the ledger, in one database.

results: one row per finished alert. The key is (run_id, alert_id), so inside a run
an alert_id can have only one row, and two runs on the same target can share the
database.

ledger: two rows per model call, call_started before the request and call_finished
with the provider's usage after the reply. The key is (run_id, call_id, status), so a
call has at most one row of each status. A call_started row with no call_finished row
is open: the process died during the call, or the call failed.

Every statement is retried while Postgres is unreachable (for example while the
StatefulSet replaces a deleted Pod), so the agent waits instead of losing state. The
inserts use ON CONFLICT DO NOTHING, so a retried insert cannot add a second row.
"""

import json
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from psycopg import InterfaceError, OperationalError
from psycopg.conninfo import make_conninfo
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from psycopg_pool import ConnectionPool, PoolTimeout

RETRY_FOR_S = 900  # how long one statement waits for Postgres before the run gives up
UNAVAILABLE = (OperationalError, InterfaceError, PoolTimeout)

TABLES = ["""
CREATE TABLE IF NOT EXISTS results (
    run_id   TEXT NOT NULL,
    alert_id TEXT NOT NULL,
    row      JSONB NOT NULL,
    PRIMARY KEY (run_id, alert_id)
)""", """
CREATE TABLE IF NOT EXISTS ledger (
    run_id   TEXT NOT NULL,
    call_id  TEXT NOT NULL,
    status   TEXT NOT NULL CHECK (status IN ('call_started', 'call_finished')),
    alert_id TEXT NOT NULL,
    attempt  INTEGER NOT NULL,
    ts       DOUBLE PRECISION NOT NULL,
    usage    JSONB,
    role     TEXT NOT NULL,
    model    TEXT NOT NULL,
    PRIMARY KEY (run_id, call_id, status)
)"""]


def log(message: str) -> None:
    print(f"[store] {message}", file=sys.stderr, flush=True)


def conninfo(pg: dict, password: str) -> str:
    """A libpq connection string from the [postgres] table and the password."""
    return make_conninfo(host=pg["host"], port=pg["port"], dbname=pg["database"], user=pg["user"],
                         password=password, connect_timeout=10)


class Store:
    def __init__(self, dsn: str, run_id: str):
        self.run_id = run_id
        # PostgresSaver needs autocommit and dict rows. check_connection replaces a
        # connection that died with the old Postgres Pod before it is handed out.
        self.pool = ConnectionPool(dsn, min_size=1, max_size=4, open=True, timeout=30,
                                   check=ConnectionPool.check_connection,
                                   kwargs={"autocommit": True, "prepare_threshold": 0, "row_factory": dict_row})
        self._calls = 0
        self._last_ts = 0.0

    def close(self) -> None:
        self.pool.close()

    @property
    def calls_started(self) -> int:
        """The call_started rows of this run, open ones included."""
        return self._calls

    def retry(self, what: str, fn: Callable[[], Any]) -> Any:
        """Run fn(), waiting and retrying while Postgres is unreachable."""
        deadline = time.monotonic() + RETRY_FOR_S
        delay = 1.0
        while True:
            try:
                return fn()
            except UNAVAILABLE as e:
                if time.monotonic() > deadline:
                    raise
                log(f"Postgres unavailable during {what} ({type(e).__name__}: {e}); retry in {delay:.0f} s")
                time.sleep(delay)
                delay = min(delay * 2, 15.0)

    def _sql(self, what: str, query: str, params: tuple = (), fetch: bool = False) -> list[dict] | None:
        def go():
            with self.pool.connection() as conn:
                cur = conn.execute(query, params)
                return cur.fetchall() if fetch else None
        return self.retry(what, go)

    def ping(self) -> None:
        """Return once Postgres answers again."""
        self._sql("ping", "SELECT 1")

    def setup(self) -> None:
        """Create the tables if they do not exist, and continue the call numbering of this run."""
        for table in TABLES:
            self._sql("setup", table)
        started = self._sql("setup", "SELECT count(*) AS n FROM ledger WHERE run_id = %s AND status = 'call_started'",
                            (self.run_id,), fetch=True)
        last = self._sql("setup", "SELECT coalesce(max(ts), 0) AS ts FROM ledger WHERE run_id = %s",
                         (self.run_id,), fetch=True)
        self._calls, self._last_ts = started[0]["n"], last[0]["ts"]

    # Ledger

    def _ts(self) -> float:
        """Unix time that goes up from row to row, even if the clock steps back."""
        self._last_ts = max(time.time(), self._last_ts + 1e-6)
        return self._last_ts

    def start_call(self, alert_id: str, attempt: int, role: str, model: str) -> str:
        """Write the call_started row before a model request; return the new call_id."""
        self._calls += 1
        call_id = f"call-{self._calls:05d}"
        ts = self._ts()
        self._sql("call_started",
                  "INSERT INTO ledger (run_id, call_id, status, alert_id, attempt, ts, role, model) "
                  "VALUES (%s, %s, 'call_started', %s, %s, %s, %s, %s) ON CONFLICT DO NOTHING",
                  (self.run_id, call_id, alert_id, attempt, ts, role, model))
        return call_id

    def finish_call(self, call_id: str, alert_id: str, attempt: int, role: str, model: str,
                    usage: dict) -> None:
        """Write the call_finished row with the usage the provider reported."""
        ts = self._ts()
        self._sql("call_finished",
                  "INSERT INTO ledger (run_id, call_id, status, alert_id, attempt, ts, usage, role, model) "
                  "VALUES (%s, %s, 'call_finished', %s, %s, %s, %s, %s, %s) ON CONFLICT DO NOTHING",
                  (self.run_id, call_id, alert_id, attempt, ts, Jsonb(usage), role, model))

    def finished_calls(self) -> list[dict]:
        """The call_finished rows of this run, in ts order."""
        return self._sql("read ledger", "SELECT call_id, alert_id, attempt, usage, role, model FROM ledger "
                         "WHERE run_id = %s AND status = 'call_finished' ORDER BY ts", (self.run_id,), fetch=True)

    def export_ledger(self, path: Path) -> int:
        """Write this run's ledger as JSON Lines in ts order (ledger.schema.json); return the row count."""
        rows = self._sql("export ledger", "SELECT call_id, run_id, alert_id, attempt, status, ts, usage FROM ledger "
                         "WHERE run_id = %s ORDER BY ts", (self.run_id,), fetch=True)
        lines = []
        for row in rows:
            if row["usage"] is None:
                del row["usage"]
            lines.append(json.dumps(row) + "\n")
        tmp = path.with_name(path.name + ".tmp")
        tmp.write_text("".join(lines))
        tmp.replace(path)
        return len(lines)

    # Results table

    def save_row(self, row: dict) -> None:
        self._sql("save result", "INSERT INTO results (run_id, alert_id, row) VALUES (%s, %s, %s) "
                  "ON CONFLICT DO NOTHING", (self.run_id, row["alert_id"], Jsonb(row)))

    def load_rows(self) -> dict[str, dict]:
        """alert_id -> row, for every alert of this run that already has a row."""
        rows = self._sql("load results", "SELECT alert_id, row FROM results WHERE run_id = %s",
                         (self.run_id,), fetch=True)
        return {r["alert_id"]: r["row"] for r in rows}
