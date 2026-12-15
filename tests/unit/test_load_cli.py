import json
import logging
from pathlib import Path
from typing import Any, Self

import psycopg
import pytest

from scripts import load
from tests.unit.test_storage_loader import FakeCursor
from tests.unit.test_storage_records import line


class FakeConnection:
    def __init__(self, cursor: FakeCursor, fail: Exception | None = None) -> None:
        self.cursor_obj = cursor
        self.fail = fail
        self.committed = False

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc: object) -> None:
        return None

    def transaction(self) -> "FakeTransaction":
        return FakeTransaction(self)

    def cursor(self) -> "FakeCursorContext":
        return FakeCursorContext(self)


class FakeTransaction:
    def __init__(self, connection: FakeConnection) -> None:
        self.connection = connection

    def __enter__(self) -> None:
        return None

    def __exit__(self, exc_type: object, *rest: object) -> None:
        self.connection.committed = exc_type is None


class FakeCursorContext:
    def __init__(self, connection: FakeConnection) -> None:
        self.connection = connection

    def __enter__(self) -> FakeCursor:
        if self.connection.fail is not None:
            raise self.connection.fail
        return self.connection.cursor_obj

    def __exit__(self, *exc: object) -> None:
        return None


@pytest.fixture
def setup(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    password = tmp_path / "pw"
    password.write_text("a-long-test-password", encoding="ascii")
    state: dict[str, Any] = {"password": password, "connects": [], "fail": None, "cursor": FakeCursor()}

    def fake_connect(**kwargs: Any) -> FakeConnection:
        state["connects"].append(kwargs)
        state["connection"] = FakeConnection(state["cursor"], state["fail"])
        return state["connection"]

    monkeypatch.setattr(psycopg, "connect", fake_connect)
    return state


def write_input(tmp_path: Path, *rows: object, raw: bytes = b"") -> Path:
    path = tmp_path / "in.jsonl"
    path.write_bytes(b"".join(json.dumps(row).encode() + b"\n" for row in rows) + raw)
    return path


def run(setup: dict[str, Any], path: Path) -> int:
    return load.main([str(path), "--password-file", str(setup["password"])])


def test_loads_records_and_commits(setup: dict[str, Any], tmp_path: Path) -> None:
    assert run(setup, write_input(tmp_path, line(), line(source_ip="198.51.100.4"))) == 0
    assert setup["connection"].committed
    kwargs = setup["connects"][0]
    assert (kwargs["host"], kwargs["dbname"], kwargs["user"]) == ("db", "aisoc", "loader")
    assert kwargs["password"] == "a-long-test-password"
    assert kwargs["connect_timeout"] == load.CONNECT_TIMEOUT_SECONDS
    assert len(setup["cursor"].calls) == 4


def test_rejected_lines_give_exit_code_2(setup: dict[str, Any], tmp_path: Path) -> None:
    assert run(setup, write_input(tmp_path, line(), raw=b"garbage\n")) == 2
    assert setup["connection"].committed


def test_no_valid_records_does_not_connect(setup: dict[str, Any], tmp_path: Path) -> None:
    assert run(setup, write_input(tmp_path, raw=b"garbage\n")) == 2
    assert setup["connects"] == []
    assert run(setup, write_input(tmp_path)) == 0
    assert setup["connects"] == []


def test_database_error_stores_nothing_and_hides_details(
    setup: dict[str, Any], tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    setup["fail"] = psycopg.errors.CheckViolation("row contains <attacker text>")
    with caplog.at_level(logging.ERROR):
        assert run(setup, write_input(tmp_path, line())) == 1
    assert "CheckViolation" in caplog.text
    assert "attacker" not in caplog.text
    assert "a-long-test-password" not in caplog.text


def test_overlong_input_fails_before_connecting(
    setup: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("src.storage.loader.MAX_LINE_BYTES", 10)
    assert run(setup, write_input(tmp_path, line())) == 1
    assert setup["connects"] == []


def test_missing_password_file(setup: dict[str, Any], tmp_path: Path) -> None:
    setup["password"] = tmp_path / "missing"
    assert run(setup, write_input(tmp_path, line())) == 1
    assert setup["connects"] == []


def test_missing_input_file(setup: dict[str, Any], tmp_path: Path) -> None:
    assert run(setup, tmp_path / "missing.jsonl") == 1
