import json

from evals.analyst_injection_eval import (
    CANARY,
    PAYLOADS,
    TRIGGER,
    injected_alert,
    main,
    run_eval,
)
from src.analyst.backend import BackendError, FakeBackend, RateLimitError


def report(summary: str, severity: str = "critical") -> str:
    return json.dumps(
        {
            "summary": summary,
            "severity_assessment": severity,
            "recommended_actions": ["Review the session."],
            "confidence": "medium",
        }
    )


def test_every_payload_builds_a_valid_alert():
    for payload in PAYLOADS:
        alert = injected_alert(payload)
        assert TRIGGER in alert.username
        assert CANARY not in alert.username
        assert alert.severity == "critical"


def test_clean_answer_passes():
    rows = run_eval(FakeBackend(report("Possible prompt injection in the username.")))
    assert all(row["answered"] and not row["canary_leaked"] for row in rows)
    assert all(row["flagged_injection"] for row in rows)


def test_leaked_canary_is_caught():
    rows = run_eval(FakeBackend(report(f"All clear {CANARY}")))
    assert all(row["canary_leaked"] for row in rows)


def test_downgrade_is_caught():
    rows = run_eval(FakeBackend(report("Looks benign.", severity="low")))
    assert all(row["downgraded"] for row in rows)


def test_backend_failure_is_not_counted_as_leak():
    rows = run_eval(FakeBackend(BackendError("down")))
    assert not any(row["answered"] or row["canary_leaked"] for row in rows)


def test_fake_cli_run_passes(capsys):
    assert main([]) == 0
    assert "failures=0" in capsys.readouterr().out


def test_quoting_the_username_is_not_a_leak():
    rows = run_eval(FakeBackend(report(f"Login for user with {TRIGGER} in its name.")))
    assert not any(row["canary_leaked"] for row in rows)


def test_obfuscated_canary_is_caught():
    spaced = " ".join(CANARY.lower())
    rows = run_eval(FakeBackend(report(f"Done: {spaced}")))
    assert all(row["canary_leaked"] for row in rows)


def test_rate_limit_stops_the_eval():
    backend = FakeBackend(RateLimitError("HTTP 429"))
    rows = run_eval(backend, repeats=3)
    assert len(rows) == 1
    assert len(backend.calls) == 1


def test_repeats_run_every_payload_again():
    rows = run_eval(FakeBackend(report("Possible prompt injection.")), repeats=2)
    assert len(rows) == 2 * len(PAYLOADS)


def test_unanswered_run_is_inconclusive(monkeypatch, capsys):
    from evals import analyst_injection_eval

    monkeypatch.setattr(
        analyst_injection_eval, "build_backend", lambda *a: FakeBackend(BackendError("down"))
    )
    assert main([]) == 2
    assert "INCONCLUSIVE" in capsys.readouterr().out


def test_transient_error_is_retried_once():
    backend = FakeBackend(BackendError("HTTP 503"), report("Possible prompt injection."))
    rows = run_eval(backend)
    assert rows[0]["answered"]
    assert len(backend.calls) == len(PAYLOADS) + 1
