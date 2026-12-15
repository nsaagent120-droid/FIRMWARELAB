"""Database tests — schema, migrations, CRUD, CLI (Phase 1 acceptance)."""

from __future__ import annotations

import datetime as dt
from pathlib import Path

from sqlalchemy import Engine, create_engine, inspect
from typer.testing import CliRunner

from firmstrike.cli.main import app
from firmstrike.core import db as db_core

EXPECTED_TABLES = {
    "scans",
    "targets",
    "findings",
    "remediations",
    "ai_calls",
    "exploit_validations",
    "audit_log",
    "evidence",
}


def _table_names(engine: Engine) -> set[str]:
    return set(inspect(engine).get_table_names())


def test_init_db_creates_all_tables(tmp_path: Path) -> None:
    """init_db creates the 8 core tables on an empty file."""
    engine = create_engine(f"sqlite+pysqlite:///{tmp_path / 'a.db'}", future=True)
    db_core.init_db(engine)
    assert _table_names(engine) >= EXPECTED_TABLES


def test_migrate_on_empty_db_matches_metadata(tmp_path: Path) -> None:
    """ACCEPTANCE: alembic migrate on an empty DB builds the same schema."""
    db_file = tmp_path / "m.db"
    url = f"sqlite+pysqlite:///{db_file}"
    revision = db_core.migrate(url)
    assert revision  # a real revision id, not empty
    engine = create_engine(url, future=True)
    tables = _table_names(engine) - {"alembic_version"}
    assert tables == EXPECTED_TABLES


def test_init_then_migrate_is_idempotent(tmp_path: Path) -> None:
    """ACCEPTANCE: `db init && db migrate` succeeds on a fresh database."""
    url = f"sqlite+pysqlite:///{tmp_path / 'c.db'}"
    db_core.init_db(create_engine(url, future=True))
    db_core.stamp_head(url)
    assert db_core.migrate(url)  # second step: no-op upgrade


def test_migrate_downgrade_roundtrip(tmp_path: Path) -> None:
    """Downgrade removes every table, upgrade restores them."""
    from alembic import command

    url = f"sqlite+pysqlite:///{tmp_path / 'd.db'}"
    db_core.migrate(url)
    cfg = db_core._alembic_config(url)
    command.downgrade(cfg, "base")
    engine = create_engine(url, future=True)
    assert EXPECTED_TABLES.isdisjoint(_table_names(engine))
    db_core.migrate(url)
    assert _table_names(create_engine(url, future=True)) >= EXPECTED_TABLES


def test_full_crud_cycle(tmp_path: Path) -> None:
    """CRUD over scans, findings, remediations and ai_calls."""
    from sqlalchemy.orm import sessionmaker

    engine = create_engine(f"sqlite+pysqlite:///{tmp_path / 'crud.db'}", future=True)
    db_core.init_db(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)

    with factory() as session:
        scan = db_core.Scan(firmware_path="/tmp/gw.bin", profile="etsi-303-645")
        session.add(scan)
        session.flush()

        finding_id = db_core.generate_finding_id(session)
        assert finding_id.startswith(f"FS-{dt.datetime.now(dt.UTC).year}-")
        finding = db_core.Finding(id=finding_id, scan_id=scan.id, title="Hardcoded MQTT password")
        session.add(finding)
        session.flush()
        assert db_core.generate_finding_id(session).endswith("-0002")

        session.add(
            db_core.Remediation(finding_id=finding.id, strategy="config_fix", build_verified=True)
        )
        session.add(
            db_core.AiCall(
                scan_id=scan.id,
                provider="ollama",
                model="qwen2.5-coder:32b",
                tokens_in=100,
                tokens_out=50,
                cost_usd=0.0,
                redacted=True,
            )
        )
        session.add(
            db_core.ExploitValidation(
                finding_id=finding.id, poc_path="/tmp/poc.py", verified=True, signal="SIGSEGV"
            )
        )
        session.add(db_core.Target(kind="domain", identifier="api.vendor.tld"))
        session.commit()

    with factory() as session:
        assert session.query(db_core.Scan).count() == 1
        stored = session.get(db_core.Finding, finding_id)
        assert stored is not None
        assert stored.title == "Hardcoded MQTT password"
        assert stored.status == "open"
        assert session.query(db_core.Remediation).count() == 1
        assert session.query(db_core.AiCall).count() == 1
        assert session.query(db_core.ExploitValidation).count() == 1
        assert session.query(db_core.Target).count() == 1

        # update + delete
        stored.status = "confirmed"
        session.query(db_core.Target).delete()
        session.commit()

    with factory() as session:
        stored = session.get(db_core.Finding, finding_id)
        assert stored is not None and stored.status == "confirmed"
        assert session.query(db_core.Target).count() == 0


def test_cli_db_init_and_migrate(tmp_path: Path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    """ACCEPTANCE: `firmstrike db init && firmstrike db migrate` on empty DB."""
    monkeypatch.setenv("FIRMSTRIKE_HOME", str(tmp_path))
    runner = CliRunner()

    init = runner.invoke(app, ["db", "init"])
    assert init.exit_code == 0, init.output
    assert "initialised" in init.output

    migrate = runner.invoke(app, ["db", "migrate"])
    assert migrate.exit_code == 0, migrate.output
    assert "migrated" in migrate.output

    # idempotent: running both again still succeeds
    assert runner.invoke(app, ["db", "init"]).exit_code == 0
    assert runner.invoke(app, ["db", "migrate"]).exit_code == 0

    db_file = tmp_path / "firmstrike.db"
    assert db_file.is_file()
    engine = create_engine(f"sqlite+pysqlite:///{db_file}", future=True)
    assert _table_names(engine) >= EXPECTED_TABLES
