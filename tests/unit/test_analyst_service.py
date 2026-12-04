import json
import logging

import pytest

from src.analyst.backend import (
    BackendError,
    BackendUnavailableError,
    FakeBackend,
    PermanentBackendError,
    RateLimitError,
)
from src.analyst.prompt import DATA_OPEN, SYSTEM_PROMPT
from src.analyst.service import MAX_RESPONSE_CHARS, analyze_alert, analyze_alerts
from src.analyst.template import template_report


def response(**overrides) -> str:
    data = {
        "summary": "Repeated failed SSH logins for root from one IP.",
        "severity_assessment": "high",
        "recommended_actions": ["Check for a later successful login from this IP."],
        "confidence": "medium",
    }
    data.update(overrides)
    return json.dumps(data)


def test_valid_response_is_used(make_alert):
    result = analyze_alert(make_alert(), FakeBackend(response()))
    assert result.source == "llm"
    assert result.report.summary == "Repeated failed SSH logins for root from one IP."
    assert not result.severity_downgraded


def test_backend_gets_system_prompt_and_alert_data(make_alert):
    backend = FakeBackend(response())
    analyze_alert(make_alert(), backend)
    system_prompt, user_prompt = backend.calls[0]
    assert system_prompt == SYSTEM_PROMPT
    assert DATA_OPEN in user_prompt


def test_invalid_json_is_retried_once(make_alert):
    backend = FakeBackend("not json", response())
    result = analyze_alert(make_alert(), backend)
    assert result.source == "llm"
    assert len(backend.calls) == 2


@pytest.mark.parametrize(
    "bad",
    [
        "not json",
        response(block_ip=True),
        response(severity_assessment="none"),
        response(summary="line one\nline two"),
        response(recommended_actions=[]),
        "x" * (MAX_RESPONSE_CHARS + 1),
    ],
)
def test_bad_responses_fall_back_to_template(make_alert, bad):
    alert = make_alert()
    backend = FakeBackend(bad)
    result = analyze_alert(alert, backend)
    assert result.source == "fallback"
    assert result.report == template_report(alert)
    assert len(backend.calls) == 2


def test_backend_error_falls_back_to_template(make_alert):
    result = analyze_alert(make_alert(), FakeBackend(BackendError("timeout")))
    assert result.source == "fallback"


def test_zero_retries_calls_backend_once(make_alert):
    backend = FakeBackend("not json")
    analyze_alert(make_alert(), backend, retries=0)
    assert len(backend.calls) == 1


def test_negative_retries_are_rejected(make_alert):
    with pytest.raises(ValueError):
        analyze_alert(make_alert(), FakeBackend(response()), retries=-1)


def test_severity_downgrade_is_flagged(make_alert, caplog):
    alert = make_alert(rule_id="success_after_failures")
    with caplog.at_level(logging.WARNING):
        result = analyze_alert(alert, FakeBackend(response(severity_assessment="low")))
    assert result.source == "llm"
    assert result.severity_downgraded
    assert result.alert.severity == "critical"
    assert "possible manipulation" in caplog.text


def test_severity_upgrade_is_not_flagged(make_alert):
    alert = make_alert(rule_id="password_spraying")
    result = analyze_alert(alert, FakeBackend(response(severity_assessment="high")))
    assert not result.severity_downgraded


def test_rejected_response_text_is_not_logged(make_alert, caplog):
    with caplog.at_level(logging.DEBUG):
        analyze_alert(make_alert(), FakeBackend("SECRET_MARKER \x1b[2J not json"))
    assert "SECRET_MARKER" not in caplog.text


def test_budget_sends_highest_severity_first(make_alert):
    alerts = [
        make_alert(rule_id="password_spraying", username=None),
        make_alert(rule_id="success_after_failures"),
        make_alert(rule_id="brute_force"),
    ]
    backend = FakeBackend(response(severity_assessment="critical"))
    results = analyze_alerts(alerts, backend, max_llm_alerts=2)
    assert [r.alert.severity for r in results] == ["critical", "high", "medium"]
    assert [r.source for r in results] == ["llm", "llm", "over_budget"]
    assert len(backend.calls) == 2


def test_zero_budget_never_calls_backend(make_alert):
    backend = FakeBackend(response())
    results = analyze_alerts([make_alert(), make_alert()], backend, max_llm_alerts=0)
    assert backend.calls == []
    assert {r.source for r in results} == {"over_budget"}


def test_negative_budget_is_rejected(make_alert):
    with pytest.raises(ValueError):
        analyze_alerts([make_alert()], FakeBackend(response()), max_llm_alerts=-1)


def test_rate_limit_is_not_retried(make_alert):
    alert = make_alert()
    backend = FakeBackend(RateLimitError("HTTP 429"))
    result = analyze_alert(alert, backend)
    assert result.source == "rate_limited"
    assert result.report == template_report(alert)
    assert len(backend.calls) == 1


def test_permanent_error_is_not_retried(make_alert):
    backend = FakeBackend(PermanentBackendError("prompt blocked"))
    result = analyze_alert(make_alert(), backend)
    assert result.source == "fallback"
    assert len(backend.calls) == 1


def test_rate_limit_stops_calls_for_the_rest_of_the_run(make_alert):
    alerts = [make_alert(rule_id="success_after_failures"), make_alert(), make_alert()]
    backend = FakeBackend(response(severity_assessment="critical"), RateLimitError("HTTP 429"))
    results = analyze_alerts(alerts, backend, max_llm_alerts=3)
    assert [r.source for r in results] == ["llm", "rate_limited", "rate_limited"]
    assert len(backend.calls) == 2


def test_rate_limit_keeps_over_budget_label(make_alert):
    backend = FakeBackend(RateLimitError("HTTP 429"))
    results = analyze_alerts([make_alert(), make_alert()], backend, max_llm_alerts=1)
    assert [r.source for r in results] == ["rate_limited", "over_budget"]


def test_backend_unavailable_stops_the_run(make_alert):
    backend = FakeBackend(BackendUnavailableError("HTTP 401"))
    results = analyze_alerts([make_alert(), make_alert(), make_alert()], backend, max_llm_alerts=2)
    assert [r.source for r in results] == [
        "backend_unavailable",
        "backend_unavailable",
        "over_budget",
    ]
    assert len(backend.calls) == 1


def test_retry_waits_between_attempts(make_alert, monkeypatch):
    from src.analyst import service

    sleeps = []
    monkeypatch.setattr(service.time, "sleep", sleeps.append)
    backend = FakeBackend(BackendError("HTTP 503"), response())
    result = analyze_alert(make_alert(), backend, retry_delay=2.0)
    assert result.source == "llm"
    assert sleeps == [2.0]


def test_negative_retry_delay_is_rejected(make_alert):
    with pytest.raises(ValueError):
        analyze_alert(make_alert(), FakeBackend(response()), retry_delay=-1)


def test_backend_error_message_is_logged(make_alert, caplog):
    with caplog.at_level(logging.WARNING):
        analyze_alert(make_alert(), FakeBackend(BackendError("HTTP 503")), retries=0)
    assert "HTTP 503" in caplog.text
