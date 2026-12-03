import pytest

from src.analyst.backend import BackendError, FakeBackend


def test_fake_returns_responses_in_order():
    backend = FakeBackend("first", "second")
    assert backend.complete("s", "u") == "first"
    assert backend.complete("s", "u") == "second"


def test_fake_repeats_last_response_when_exhausted():
    backend = FakeBackend("only")
    assert [backend.complete("s", "u") for _ in range(3)] == ["only"] * 3


def test_fake_raises_backend_error_items():
    backend = FakeBackend(BackendError("down"), "ok")
    with pytest.raises(BackendError):
        backend.complete("s", "u")
    assert backend.complete("s", "u") == "ok"


def test_fake_records_calls():
    backend = FakeBackend("ok")
    backend.complete("system", "user")
    assert backend.calls == [("system", "user")]


def test_fake_needs_a_response():
    with pytest.raises(ValueError):
        FakeBackend()
