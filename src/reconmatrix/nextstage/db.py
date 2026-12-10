"""Tiny sqlite3 persistence for next-stage findings + scanner runs.

Deliberately stdlib-only. The recon side uses SQLAlchemy for a 40-table schema; the
next-stage side has three tables, so a ~100-line sqlite3 wrapper keeps the module
boundary small and the dependency surface tiny.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from reconmatrix.nextstage.findings import VulnFinding

_SCHEMA = """
CREATE TABLE IF NOT EXISTS vuln_finding (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    scanner     TEXT NOT NULL,
    finding_type TEXT NOT NULL,
    severity    TEXT NOT NULL,
    url         TEXT,
    host        TEXT,
    parameter   TEXT,
    title       TEXT,
    description TEXT,
    evidence    TEXT,
    cve         TEXT,
    cwe         TEXT,
    cvss        REAL,
    validation  TEXT NOT NULL,
    extra       TEXT,
    discovered_at TEXT NOT NULL,
    UNIQUE(scanner, finding_type, url, parameter, evidence)
);
CREATE INDEX IF NOT EXISTS ix_vuln_severity ON vuln_finding(severity);
CREATE INDEX IF NOT EXISTS ix_vuln_scanner ON vuln_finding(scanner);
CREATE INDEX IF NOT EXISTS ix_vuln_host ON vuln_finding(host);

CREATE TABLE IF NOT EXISTS scanner_run (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    scanner       TEXT NOT NULL,
    status        TEXT NOT NULL,    -- running|success|failed|skipped|timed_out
    started_at    TEXT NOT NULL,
    finished_at   TEXT,
    duration_sec  REAL,
    target_count  INTEGER DEFAULT 0,
    findings      INTEGER DEFAULT 0,
    error_message TEXT,
    note          TEXT
);
CREATE INDEX IF NOT EXISTS ix_run_scanner ON scanner_run(scanner);

CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT
);
"""


class NextStageDB:
    """Minimal sqlite-backed store. Not thread-hot; serialise writes through the
    orchestrator. Safe-by-default: foreign keys on, WAL journal for durability."""

    def __init__(self, path: Path) -> None:
        self._path = path
        self._conn = sqlite3.connect(str(path))
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys = ON")
        self._conn.execute("PRAGMA journal_mode = WAL")
        self._conn.executescript(_SCHEMA)
        self._conn.commit()

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        try:
            yield self._conn
            self._conn.commit()
        except Exception:
            self._conn.rollback()
            raise

    def close(self) -> None:
        self._conn.close()

    # ----- finding writes ----------------------------------------------------
    def add_finding(self, finding: VulnFinding) -> bool:
        """Insert a finding. Returns False if deduped against an existing row."""
        row = finding.to_dict()
        extra_json = json.dumps(row.get("extra") or {}, ensure_ascii=False, default=str)
        try:
            with self.transaction() as conn:
                conn.execute(
                    """INSERT INTO vuln_finding
                       (scanner, finding_type, severity, url, host, parameter, title,
                        description, evidence, cve, cwe, cvss, validation, extra, discovered_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        row["scanner"],
                        row["finding_type"],
                        row["severity"],
                        row.get("url"),
                        row.get("host"),
                        row.get("parameter"),
                        row.get("title") or "",
                        row.get("description") or "",
                        row.get("evidence") or "",
                        row.get("cve"),
                        row.get("cwe"),
                        row.get("cvss"),
                        row["validation"],
                        extra_json,
                        row["discovered_at"],
                    ),
                )
            return True
        except sqlite3.IntegrityError:
            return False

    # ----- scanner run writes -----------------------------------------------
    def start_run(
        self, scanner: str, started_at: str, target_count: int
    ) -> int:
        with self.transaction() as conn:
            cur = conn.execute(
                """INSERT INTO scanner_run (scanner, status, started_at, target_count)
                   VALUES (?, 'running', ?, ?)""",
                (scanner, started_at, int(target_count)),
            )
            return int(cur.lastrowid or 0)

    def finish_run(
        self,
        run_id: int,
        *,
        status: str,
        finished_at: str,
        duration_sec: float,
        findings: int,
        error_message: str | None = None,
        note: str | None = None,
    ) -> None:
        with self.transaction() as conn:
            conn.execute(
                """UPDATE scanner_run
                   SET status=?, finished_at=?, duration_sec=?,
                       findings=?, error_message=?, note=?
                   WHERE id=?""",
                (
                    status,
                    finished_at,
                    float(duration_sec),
                    int(findings),
                    error_message,
                    note,
                    int(run_id),
                ),
            )

    # ----- read helpers ------------------------------------------------------
    def list_findings(self) -> list[dict[str, Any]]:
        rows = self._conn.execute(
            """SELECT * FROM vuln_finding ORDER BY
                 CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1
                               WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END,
                 scanner, finding_type"""
        ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            row = dict(r)
            if row.get("extra"):
                try:
                    row["extra"] = json.loads(row["extra"])
                except json.JSONDecodeError:
                    row["extra"] = {}
            out.append(row)
        return out

    def list_runs(self) -> list[dict[str, Any]]:
        rows = self._conn.execute(
            "SELECT * FROM scanner_run ORDER BY started_at"
        ).fetchall()
        return [dict(r) for r in rows]

    def set_meta(self, key: str, value: str) -> None:
        with self.transaction() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO meta(key, value) VALUES (?, ?)",
                (key, value),
            )

    def get_meta(self, key: str) -> str | None:
        row = self._conn.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return row["value"] if row else None
