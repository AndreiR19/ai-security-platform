import io
import json
import os
from collections.abc import Iterator
from pathlib import Path

import psycopg
import pytest
from psycopg import conninfo, sql

from src.storage.loader import LoadError, read_records, store
from tests.unit.test_storage_records import analysis, line

DSN = os.environ.get("AISOC_TEST_DSN")
SCHEMA = Path(__file__).resolve().parents[2] / "db" / "schema.sql"
LOADER_PASSWORD = "integration-test-only-password"

pytestmark = pytest.mark.skipif(DSN is None, reason="AISOC_TEST_DSN not set (throwaway database only)")


@pytest.fixture(scope="module")
def loader_dsn() -> Iterator[str]:
    assert DSN is not None
    with psycopg.connect(DSN, autocommit=True) as admin:
        admin.execute("DROP SCHEMA IF EXISTS aisoc CASCADE")
        admin.execute("DROP ROLE IF EXISTS it_loader")
        for role in ("aisoc_loader", "aisoc_reader"):
            admin.execute(f"DROP ROLE IF EXISTS {role}")
        admin.execute(SCHEMA.read_text(encoding="utf-8"))
        admin.execute(
            sql.SQL("CREATE ROLE it_loader LOGIN PASSWORD {} IN ROLE aisoc_loader").format(
                sql.Literal(LOADER_PASSWORD)
            )
        )
    info = conninfo.conninfo_to_dict(DSN)
    info.update(user="it_loader", password=LOADER_PASSWORD)
    yield conninfo.make_conninfo(**{k: str(v) for k, v in info.items()})


def load(dsn: str, *rows: dict[str, object]) -> None:
    stream = io.BytesIO(b"".join(json.dumps(row).encode() + b"\n" for row in rows))
    records = read_records(stream).records
    with psycopg.connect(dsn, autocommit=True) as conn, conn.transaction(), conn.cursor() as cur:
        cur.execute("SET search_path = aisoc")
        store(cur, records)


def query(dsn: str, sql: str) -> list[tuple[object, ...]]:
    with psycopg.connect(dsn) as conn:
        return conn.execute(sql).fetchall()


def test_load_upsert_and_append_analysis(loader_dsn: str) -> None:
    spray = line(rule_id="password_spraying", severity="medium", mitre_technique="T1110.003",
                 username=None, distinct_users=5, event_count=5, source_ip="2001:db8::7",
                 analysis=analysis(severity_assessment="medium"))
    load(loader_dsn, line(), spray)
    grown = spray | {"event_count": 9, "distinct_users": 8, "last_seen": "2026-10-01T03:05:00Z"}
    shrunk = line(event_count=2, last_seen="2026-10-01T03:00:10Z", analysis=None)
    load(loader_dsn, grown, shrunk)

    rows = query(loader_dsn, "SELECT rule_id, host(source_ip), username, event_count, distinct_users, "
                             "last_seen::text FROM aisoc.alerts ORDER BY rule_id")
    assert rows == [
        ("brute_force", "203.0.113.10", "root", 6, 1, "2026-10-01 03:00:40+00"),
        ("password_spraying", "2001:db8::7", None, 9, 8, "2026-10-01 03:05:00+00"),
    ]
    counts = query(loader_dsn, "SELECT a.rule_id, count(n.id) FROM aisoc.alerts a "
                               "JOIN aisoc.analyses n ON n.alert_id = a.id GROUP BY 1 ORDER BY 1")
    assert counts == [("brute_force", 1), ("password_spraying", 2)]


def test_failed_load_rolls_back_everything(loader_dsn: str) -> None:
    before = query(loader_dsn, "SELECT count(*) FROM aisoc.alerts")[0][0]
    stream = io.BytesIO(json.dumps(line(source_ip="192.0.2.50")).encode() + b"\n")
    records = read_records(stream).records
    with (
        pytest.raises(psycopg.errors.InsufficientPrivilege),
        psycopg.connect(loader_dsn, autocommit=True) as conn,
        conn.transaction(),
        conn.cursor() as cur,
    ):
        store(cur, records)
        cur.execute("DELETE FROM aisoc.alerts")
    assert query(loader_dsn, "SELECT count(*) FROM aisoc.alerts")[0][0] == before


def test_upsert_refuses_to_merge_into_a_different_severity(loader_dsn: str) -> None:
    assert DSN is not None
    with psycopg.connect(DSN, autocommit=True) as admin:
        admin.execute(
            "INSERT INTO aisoc.alerts (rule_id, severity, mitre_technique, source_ip, username, "
            "first_seen, last_seen, event_count) VALUES ('brute_force', 'low', 'T1110.001', "
            "'198.51.100.9', 'root', '2026-10-01T03:00:00Z', '2026-10-01T03:00:40Z', 6)"
        )
    before = query(loader_dsn, "SELECT count(*) FROM aisoc.analyses")[0][0]
    with pytest.raises(LoadError):
        load(loader_dsn, line(source_ip="198.51.100.9"))
    assert query(loader_dsn, "SELECT severity FROM aisoc.alerts WHERE source_ip = '198.51.100.9'") == [("low",)]
    assert query(loader_dsn, "SELECT count(*) FROM aisoc.analyses")[0][0] == before
