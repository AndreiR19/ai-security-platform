from datetime import UTC, datetime, timedelta

import pytest

from src.detection.models import MAX_EVIDENCE_EVENTS, Alert
from src.ingestion.models import AuthEvent

_RULES = {
    "brute_force": ("high", "T1110.001"),
    "password_spraying": ("medium", "T1110.003"),
    "success_after_failures": ("critical", "T1078"),
}


def build_alert(
    rule_id: str = "brute_force",
    event_count: int = 3,
    username: str | None = "root",
    source_ip: str = "203.0.113.5",
    raw: str = "test line",
    start: datetime = datetime(2026, 10, 1, 3, 0, 0, tzinfo=UTC),
    severity: str | None = None,
    distinct_users: int | None = None,
) -> Alert:
    default_severity, technique = _RULES.get(rule_id, ("low", "T0000"))
    shown = min(event_count, MAX_EVIDENCE_EVENTS)
    evidence = tuple(
        AuthEvent(
            timestamp=start + timedelta(seconds=index),
            source_ip=source_ip,
            username=username or f"user{index}",
            outcome=(
                "success"
                if rule_id == "success_after_failures" and index == shown - 1
                else "failure"
            ),
            raw=raw,
        )
        for index in range(shown)
    )
    return Alert(
        rule_id=rule_id,
        severity=severity or default_severity,
        mitre_technique=technique,
        source_ip=source_ip,
        username=username,
        first_seen=evidence[0].timestamp,
        last_seen=evidence[-1].timestamp,
        evidence=evidence,
        event_count=event_count,
        distinct_users=distinct_users,
    )


@pytest.fixture
def make_alert():
    return build_alert
