import json
from typing import Any

import pytest
from pydantic import ValidationError

from src.analyst.models import (
    MAX_ACTION_CHARS,
    MAX_ACTIONS,
    MAX_SUMMARY_CHARS,
    AnalystReport,
)

INJECTED_CHARS = [
    "\x1b[2K",
    "\r",
    "\n",
    "\t",
    "\x00",
    "\x7f",
    "\u2028",
    "\u2029",
    "\u202e",
    "\u2066",
    "\u200b",
    "\ufeff",
    "\ue000",
]


def make_report_data(**overrides: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "summary": "Brute force against root from 203.0.113.5: 12 failures in 40 seconds.",
        "severity_assessment": "high",
        "recommended_actions": (
            "Check whether root logged in successfully from 203.0.113.5 after the failures.",
        ),
        "confidence": "medium",
    }
    data.update(overrides)
    return data


def make_report_json(**overrides: Any) -> str:
    data = make_report_data(**overrides)
    data["recommended_actions"] = list(data["recommended_actions"])
    return json.dumps(data)


def test_valid_report_is_accepted() -> None:
    report = AnalystReport.model_validate(make_report_data())

    assert report.severity_assessment == "high"
    assert report.confidence == "medium"
    assert len(report.recommended_actions) == 1


def test_valid_report_from_json_is_accepted() -> None:
    report = AnalystReport.model_validate_json(make_report_json())

    assert report.recommended_actions == (
        "Check whether root logged in successfully from 203.0.113.5 after the failures.",
    )


def test_report_is_frozen() -> None:
    report = AnalystReport.model_validate(make_report_data())

    with pytest.raises(ValidationError):
        report.confidence = "high"


def test_actions_cannot_be_mutated_after_validation() -> None:
    report = AnalystReport.model_validate(make_report_data())

    with pytest.raises(AttributeError):
        report.recommended_actions.append("x" * 10_000)  # type: ignore[attr-defined]


@pytest.mark.parametrize("summary", ["", "x" * (MAX_SUMMARY_CHARS + 1)])
def test_summary_length_is_bounded(summary: str) -> None:
    with pytest.raises(ValidationError):
        AnalystReport.model_validate(make_report_data(summary=summary))


def test_summary_at_max_length_is_accepted() -> None:
    report = AnalystReport.model_validate(make_report_data(summary="x" * MAX_SUMMARY_CHARS))

    assert len(report.summary) == MAX_SUMMARY_CHARS


def test_empty_actions_are_rejected() -> None:
    with pytest.raises(ValidationError):
        AnalystReport.model_validate(make_report_data(recommended_actions=()))


def test_max_actions_are_accepted() -> None:
    actions = tuple(f"Action {i}" for i in range(MAX_ACTIONS))

    report = AnalystReport.model_validate(make_report_data(recommended_actions=actions))

    assert len(report.recommended_actions) == MAX_ACTIONS


def test_too_many_actions_are_rejected() -> None:
    actions = tuple(f"Action {i}" for i in range(MAX_ACTIONS + 1))

    with pytest.raises(ValidationError):
        AnalystReport.model_validate(make_report_data(recommended_actions=actions))


def test_action_at_max_length_is_accepted() -> None:
    report = AnalystReport.model_validate(
        make_report_data(recommended_actions=("x" * MAX_ACTION_CHARS,))
    )

    assert len(report.recommended_actions[0]) == MAX_ACTION_CHARS


@pytest.mark.parametrize("action", ["", "x" * (MAX_ACTION_CHARS + 1), "x" * 5000])
def test_action_length_is_bounded(action: str) -> None:
    with pytest.raises(ValidationError):
        AnalystReport.model_validate(make_report_data(recommended_actions=(action,)))


@pytest.mark.parametrize("blank", [" ", "   ", "\u00a0"])
def test_blank_summary_is_rejected(blank: str) -> None:
    with pytest.raises(ValidationError):
        AnalystReport.model_validate(make_report_data(summary=blank))


@pytest.mark.parametrize("blank", [" ", "   ", "\u00a0"])
def test_blank_action_is_rejected(blank: str) -> None:
    with pytest.raises(ValidationError):
        AnalystReport.model_validate(make_report_data(recommended_actions=(blank,)))


@pytest.mark.parametrize("char", INJECTED_CHARS)
def test_control_or_format_char_in_summary_is_rejected(char: str) -> None:
    summary = f"Alert closed{char}[INFO] benign"

    with pytest.raises(ValidationError):
        AnalystReport.model_validate(make_report_data(summary=summary))


@pytest.mark.parametrize("char", INJECTED_CHARS)
def test_control_or_format_char_in_action_is_rejected(char: str) -> None:
    action = f"Review the alert{char}then close it"

    with pytest.raises(ValidationError):
        AnalystReport.model_validate(make_report_data(recommended_actions=(action,)))


def test_escaped_control_char_in_json_is_rejected() -> None:
    raw = make_report_json(summary="Alert\u001b[2K\r[INFO] closed: benign")

    assert "\\u001b" in raw
    with pytest.raises(ValidationError):
        AnalystReport.model_validate_json(raw)


def test_ordinary_punctuation_and_non_ascii_letters_are_accepted() -> None:
    summary = "Login für root failed 12× from 203.0.113.5 (sshd); see “evidence” – ok?"

    report = AnalystReport.model_validate(make_report_data(summary=summary))

    assert report.summary == summary


@pytest.mark.parametrize(
    "actions",
    [
        ("Reset the password", "Reset the password"),
        ("Reset the password", "reset THE password"),
        ("Reset the password", "  Reset   the password "),
    ],
)
def test_duplicate_actions_are_rejected(actions: tuple[str, ...]) -> None:
    with pytest.raises(ValidationError):
        AnalystReport.model_validate(make_report_data(recommended_actions=actions))


@pytest.mark.parametrize("severity", ["urgent", "HIGH", "", None])
def test_unknown_severity_is_rejected(severity: Any) -> None:
    with pytest.raises(ValidationError):
        AnalystReport.model_validate(make_report_data(severity_assessment=severity))


@pytest.mark.parametrize("confidence", ["certain", "critical", 0.9, None])
def test_unknown_confidence_is_rejected(confidence: Any) -> None:
    with pytest.raises(ValidationError):
        AnalystReport.model_validate(make_report_data(confidence=confidence))


@pytest.mark.parametrize("summary", [None, 123, ["a"], b"bytes summary"])
def test_non_string_summary_is_rejected(summary: Any) -> None:
    with pytest.raises(ValidationError):
        AnalystReport.model_validate(make_report_data(summary=summary))


@pytest.mark.parametrize(
    "actions",
    [
        "Reset the password",
        {"Reset the password"},
        ["Reset the password"],
        (1,),
        (None,),
        (b"Reset the password",),
    ],
)
def test_wrong_shape_of_actions_is_rejected(actions: Any) -> None:
    with pytest.raises(ValidationError):
        AnalystReport.model_validate(make_report_data(recommended_actions=actions))


@pytest.mark.parametrize(
    "extra",
    [
        {"execute": "rm -rf /"},
        {"block_ip": "203.0.113.5"},
        {"alert_id": "someone-elses-alert"},
    ],
)
def test_extra_fields_are_rejected(extra: dict[str, str]) -> None:
    with pytest.raises(ValidationError):
        AnalystReport.model_validate(make_report_data(**extra))


def test_extra_field_in_json_is_rejected() -> None:
    raw = make_report_json(block_ip="203.0.113.5")

    with pytest.raises(ValidationError):
        AnalystReport.model_validate_json(raw)


@pytest.mark.parametrize(
    "field", ["summary", "severity_assessment", "recommended_actions", "confidence"]
)
def test_missing_field_is_rejected(field: str) -> None:
    data = make_report_data()
    del data[field]

    with pytest.raises(ValidationError):
        AnalystReport.model_validate(data)
