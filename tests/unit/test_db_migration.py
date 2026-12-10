"""Additive-column migration: a database created by an older schema must keep working when
reopened by code that added columns (backward compatibility + resume across upgrades)."""

from __future__ import annotations

from pathlib import Path

from sqlalchemy import create_engine, inspect, text

from reconmatrix.infrastructure.persistence.db import create_session_factory


def test_missing_column_is_added_on_open(tmp_path: Path) -> None:
    db_path = tmp_path / "old.db"
    # Simulate an *old* database: a screenshot table without the newer OCR columns.
    engine = create_engine(f"sqlite:///{db_path}")
    with engine.begin() as conn:
        conn.execute(
            text(
                "CREATE TABLE screenshot ("
                "id INTEGER PRIMARY KEY, scan_id TEXT, host_id INTEGER, "
                "file_path TEXT, status TEXT)"
            )
        )
        conn.execute(
            text(
                "INSERT INTO screenshot (id, scan_id, host_id, file_path, status) "
                "VALUES (1, 's', 1, 'screenshots/a.png', 'captured')"
            )
        )
    engine.dispose()

    # Opening via the app's factory must add the missing columns, not crash.
    create_session_factory(db_path)

    columns = {c["name"] for c in inspect(create_engine(f"sqlite:///{db_path}")).get_columns("screenshot")}
    assert "ocr_text" in columns
    assert "ocr_json" in columns
