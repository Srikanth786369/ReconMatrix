"""SQLAlchemy engine/session setup. One SQLite file lives inside each scan's workspace
and is the single source of truth — every workspace .txt/.json/.csv export is generated
from it, never written independently (see infrastructure/workspace/exporters.py).
"""

from __future__ import annotations

from pathlib import Path

from sqlalchemy import Engine, create_engine, event, inspect, text
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker


class Base(DeclarativeBase):
    pass


def _add_missing_columns(engine: Engine) -> None:
    """Additive, idempotent schema upgrade for existing databases.

    ``create_all`` creates missing *tables* but never adds a column to an existing one, so a
    workspace DB created by an older ReconMatrix would break the moment the code SELECTs a
    newly-added column (e.g. ``screenshot.ocr_text``). This walks each existing table and
    ``ALTER TABLE ... ADD COLUMN`` for any model column it's missing — added as nullable so
    existing rows simply carry NULL (every repository already tolerates that for the optional
    fields it adds this way). Preserves backward compatibility and resume across upgrades.
    """
    inspector = inspect(engine)
    existing_tables = set(inspector.get_table_names())
    with engine.begin() as connection:
        for table in Base.metadata.sorted_tables:
            if table.name not in existing_tables:
                continue  # create_all already made it fresh with every column
            present = {column["name"] for column in inspector.get_columns(table.name)}
            for column in table.columns:
                if column.name in present:
                    continue
                column_type = column.type.compile(dialect=engine.dialect)
                connection.execute(
                    text(f'ALTER TABLE "{table.name}" ADD COLUMN "{column.name}" {column_type}')
                )


def _enable_sqlite_foreign_keys(engine: Engine) -> None:
    @event.listens_for(engine, "connect")
    def _set_sqlite_pragma(dbapi_connection: object, _connection_record: object) -> None:
        cursor = dbapi_connection.cursor()  # type: ignore[attr-defined]
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()


def create_engine_for(db_path: Path) -> Engine:
    engine = create_engine(f"sqlite:///{db_path}", future=True)
    _enable_sqlite_foreign_keys(engine)
    return engine


def create_session_factory(db_path: Path) -> sessionmaker[Session]:
    """Create the engine, ensure schema exists, and return a session factory."""
    # Imported here (not at module scope) so importing db.py alone doesn't force-load
    # every ORM model — models.py imports Base from this module, not the reverse.
    from reconmatrix.infrastructure.persistence import models  # noqa: F401

    engine = create_engine_for(db_path)
    Base.metadata.create_all(engine)
    _add_missing_columns(engine)  # upgrade pre-existing DBs with any newly-added columns
    return sessionmaker(bind=engine, expire_on_commit=False, future=True)
