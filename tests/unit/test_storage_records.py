import json
from ipaddress import IPv4Address, IPv6Address

import pytest
from pydantic import ValidationError

from src.storage.records import AlertRecord


def analysis(**overrides: object) -> dict[str, object]:
    base: dict[str, object] = {
        "source": "llm",
        "backend": "gemini",
        "ai_generated": True,
        "severity_downgraded": False,
        "summary": "Repeated failed logins from one address.",
        "severity_assessment": "high",
        "recommended_actions": ["Review the evidence"],
        "confidence": "medium",
    }
    return base | overrides


def line(**overrides: object) -> dict[str, object]:
    base: dict[str, object] = {
        "rule_id": "brute_force",
        "severity": "high",
        "mitre_technique": "T1110.001",
        "source_ip": "203.0.113.10",
        "username": "root",
        "first_seen": "2026-10-01T03:00:00Z",
        "last_seen": "2026-10-01T03:00:40Z",
        "event_count": 6,
        "distinct_users": 1,
        "analysis": analysis(),
    }
    return base | overrides


def parse(data: dict[str, object]) -> AlertRecord:
    return AlertRecord.model_validate_json(json.dumps(data))


def test_valid_line_with_analysis() -> None:
    record = parse(line())
    assert record.source_ip == IPv4Address("203.0.113.10")
    assert record.analysis is not None
    assert record.analysis.recommended_actions == ("Review the evidence",)


def test_detector_line_without_analysis() -> None:
    data = line()
    del data["analysis"]
    assert parse(data).analysis is None


def test_spraying_line_without_username() -> None:
    record = parse(line(rule_id="password_spraying", username=None, distinct_users=6, source_ip="2001:db8::7",
                        severity="medium", mitre_technique="T1110.003",
                        analysis=analysis(severity_assessment="medium")))
    assert record.username is None
    assert record.source_ip == IPv6Address("2001:db8::7")


@pytest.mark.parametrize(
    "overrides",
    [
        {"severity": "urgent"},
        {"rule_id": "Brute-Force"},
        {"rule_id": "brute_force'; DROP TABLE alerts; --"},
        {"mitre_technique": "T1110.1"},
        {"source_ip": "203.0.113.0/24"},
        {"source_ip": "fe80::1%eth0"},
        {"source_ip": "not-an-ip"},
        {"username": ""},
        {"username": "a" * 65},
        {"username": "two words"},
        {"username": "root\n"},
        {"username": "ro\x00ot"},
        {"severity": "low"},
        {"mitre_technique": "T1000"},
        {"rule_id": "unknown_rule"},
        {"username": None},
        {"rule_id": "password_spraying", "severity": "medium", "mitre_technique": "T1110.003"},
        {"last_seen": "2099-01-01T00:00:00Z"},
        {"first_seen": "2026-10-01T03:00:00"},
        {"first_seen": "2026-10-01T04:00:00Z"},
        {"event_count": 0},
        {"event_count": "6"},
        {"event_count": 6.0},
        {"event_count": 2**31},
        {"distinct_users": 7},
        {"distinct_users": 0},
        {"extra_field": "x"},
    ],
)
def test_invalid_alert_fields_are_rejected(overrides: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        parse(line(**overrides))


@pytest.mark.parametrize(
    "overrides",
    [
        {"source": "llm", "backend": "template", "ai_generated": False},
        {"source": "fallback", "backend": "gemini", "ai_generated": False},
        {"source": "llm", "backend": "fake", "ai_generated": True},
        {"source": "llm", "backend": "gemini", "ai_generated": False},
        {"source": "invented"},
        {"severity_downgraded": True},
        {"summary": ""},
        {"summary": "x" * 501},
        {"summary": "hidden \u202e text"},
        {"recommended_actions": []},
        {"recommended_actions": ["a", "b", "c", "d", "e", "f"]},
        {"recommended_actions": ["Block", "block"]},
        {"recommended_actions": "Review the evidence"},
        {"confidence": "certain"},
        {"ai_generated": "true"},
        {"note": "extra"},
    ],
)
def test_invalid_analysis_is_rejected(overrides: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        parse(line(analysis=analysis(**overrides)))


def test_downgrade_flag_must_match_severities() -> None:
    record = parse(line(severity="critical", rule_id="success_after_failures", mitre_technique="T1078",
                        analysis=analysis(severity_assessment="high", severity_downgraded=True)))
    assert record.analysis is not None and record.analysis.severity_downgraded
    with pytest.raises(ValidationError):
        parse(line(severity="critical", analysis=analysis(severity_assessment="high")))


@pytest.mark.parametrize(
    ("source", "backend", "ai_generated"),
    [
        ("llm", "gemini", True),
        ("llm", "fake", False),
        ("fallback", "template", False),
        ("over_budget", "template", False),
        ("rate_limited", "template", False),
        ("backend_unavailable", "template", False),
    ],
)
def test_valid_label_combinations(source: str, backend: str, ai_generated: bool) -> None:
    record = parse(line(analysis=analysis(source=source, backend=backend, ai_generated=ai_generated)))
    assert record.analysis is not None
    assert record.analysis.ai_generated is ai_generated
