import io
import json
import logging
from pathlib import Path
from typing import Any

import pytest

from src.storage import loader
from src.storage.loader import (
    INSERT_ANALYSIS,
    UPSERT_ALERT,
    LoadError,
    read_password,
    read_records,
    store,
)
from tests.unit.test_storage_records import analysis, line


def jsonl(*rows: object) -> io.BytesIO:
    return io.BytesIO(b"".join(json.dumps(row).encode() + b"\n" for row in rows))


class FakeCursor:
    def __init__(self, ids: list[int] | None = None) -> None:
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.ids = ids if ids is not None else [1, 2, 3, 4, 5]

    def execute(self, query: str, params: dict[str, Any]) -> None:
        self.calls.append((query, params))

    def fetchone(self) -> tuple[int] | None:
        return (self.ids.pop(0),) if self.ids else None


def test_read_records_accepts_valid_lines_and_skips_blank() -> None:
    result = read_records(io.BytesIO(json.dumps(line()).encode() + b"\n\n   \n"))
    assert len(result.records) == 1
    assert result.rejected == 0


def test_read_records_counts_rejected_lines(caplog: pytest.LogCaptureFixture) -> None:
    hostile = line(username="<script>alert(1)</script> x")
    stream = io.BytesIO(
        json.dumps(line()).encode() + b"\n" + json.dumps(hostile).encode() + b"\nnot json\n\xff\xfe\n"
    )
    with caplog.at_level(logging.WARNING):
        result = read_records(stream)
    assert len(result.records) == 1
    assert result.rejected == 3
    assert "<script>" not in caplog.text
    assert "line 2 rejected: string_pattern_mismatch" in caplog.text


def test_rejected_extra_key_name_is_not_logged(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING):
        read_records(jsonl(line(**{"FORGED\nINFO ok": 1})))
    assert "FORGED" not in caplog.text
    assert "extra_forbidden" in caplog.text


def test_read_records_rejects_overlong_line(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(loader, "MAX_LINE_BYTES", 50)
    with pytest.raises(LoadError, match="longer than 50 bytes"):
        read_records(io.BytesIO(b"x" * 51 + b"\n"))


def test_read_records_accepts_line_at_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(loader, "MAX_LINE_BYTES", 50)
    result = read_records(io.BytesIO(b" " * 49 + b"\n"))
    assert result.records == () and result.rejected == 0


def test_read_records_rejects_too_many_lines(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(loader, "MAX_LINES", 3)
    read_records(io.BytesIO(b"\n" * 3))
    with pytest.raises(LoadError, match="more than 3 lines"):
        read_records(io.BytesIO(b"\n" * 4))


def test_store_upserts_alert_then_inserts_analysis() -> None:
    records = read_records(jsonl(line(), line(analysis=None, source_ip="198.51.100.4"))).records
    cursor = FakeCursor(ids=[7, 8])
    result = store(cursor, records)
    assert (result.alerts, result.analyses) == (2, 1)
    assert [query for query, _ in cursor.calls] == [UPSERT_ALERT, INSERT_ANALYSIS, UPSERT_ALERT]
    assert cursor.calls[1][1]["alert_id"] == 7
    assert cursor.calls[1][1]["recommended_actions"] == ["Review the evidence"]
    assert str(cursor.calls[2][1]["source_ip"]) == "198.51.100.4"


def test_store_passes_values_only_as_parameters() -> None:
    hostile = "x'||pg_sleep(9)||'"
    records = read_records(jsonl(line(analysis=analysis(summary=hostile)))).records
    cursor = FakeCursor()
    store(cursor, records)
    assert all(hostile not in query for query, _ in cursor.calls)
    assert cursor.calls[1][1]["summary"] == hostile


def test_store_fails_when_upsert_returns_nothing() -> None:
    records = read_records(jsonl(line())).records
    with pytest.raises(LoadError):
        store(FakeCursor(ids=[]), records)


def test_upsert_keeps_counters_growing() -> None:
    assert "GREATEST(a.event_count, EXCLUDED.event_count)" in UPSERT_ALERT
    assert "GREATEST(a.last_seen, EXCLUDED.last_seen)" in UPSERT_ALERT
    update_set = UPSERT_ALERT.split("DO UPDATE SET")[1].split("WHERE")[0]
    assert "severity" not in update_set
    assert "mitre_technique" not in update_set


def test_upsert_refuses_to_merge_a_different_severity() -> None:
    guard = UPSERT_ALERT.split("DO UPDATE SET")[1].split("WHERE")[1]
    assert "a.severity = EXCLUDED.severity" in guard
    assert "a.mitre_technique = EXCLUDED.mitre_technique" in guard


def test_nul_username_is_a_counted_reject() -> None:
    result = read_records(jsonl(line(), line(username="ro\u0000ot")))
    assert len(result.records) == 1
    assert result.rejected == 1


def test_read_password(tmp_path: Path) -> None:
    secret = tmp_path / "pw"
    secret.write_bytes(b"correct-horse-battery\n")
    assert read_password(secret) == "correct-horse-battery"


@pytest.mark.parametrize("content", [b"", b"\n", b"a\nb", b"a\x00b", b"\xff\xfe", b"x" * 1025])
def test_read_password_rejects_bad_files(tmp_path: Path, content: bytes) -> None:
    secret = tmp_path / "pw"
    secret.write_bytes(content)
    with pytest.raises(LoadError) as error:
        read_password(secret)
    assert "x" * 20 not in str(error.value)
