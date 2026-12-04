import pytest

from src.analyst.models import MAX_SUMMARY_CHARS
from src.analyst.template import display, template_report


@pytest.mark.parametrize(
    "rule_id", ["brute_force", "password_spraying", "success_after_failures"]
)
def test_template_report_for_each_rule(make_alert, rule_id):
    username = None if rule_id == "password_spraying" else "root"
    alert = make_alert(rule_id=rule_id, event_count=43, username=username)
    report = template_report(alert)
    assert report.severity_assessment == alert.severity
    assert "203.0.113.5" in report.summary
    assert "43" in report.summary
    assert 1 <= len(report.recommended_actions) <= 5


def test_template_never_claims_action_was_taken(make_alert):
    report = template_report(make_alert())
    assert all("blocked" not in action.lower() for action in report.recommended_actions)


@pytest.mark.parametrize(
    "username", ["\x1b[2Jroot", "root\u202etxt.exe", "admin\r\nFake log line", "\u200b"]
)
def test_hostile_username_is_escaped_in_summary(make_alert, username):
    report = template_report(make_alert(username=username))
    assert report.summary.isascii()
    assert "\x1b" not in report.summary


def test_long_hostile_username_keeps_summary_in_limit(make_alert):
    report = template_report(make_alert(username="\u202e" * 64))
    assert len(report.summary) <= MAX_SUMMARY_CHARS
    assert "..." in report.summary


def test_unknown_rule_gets_generic_report(make_alert):
    report = template_report(make_alert(rule_id="new_rule"))
    assert "new_rule" in report.summary
    assert report.recommended_actions == ("Review the evidence events of this alert.",)


def test_display_handles_missing_and_plain_values():
    assert display(None) == "unknown"
    assert display("root") == "'root'"


def test_spraying_summary_uses_distinct_users(make_alert):
    alert = make_alert(rule_id="password_spraying", username=None, event_count=40, distinct_users=25)
    assert "25 accounts" in template_report(alert).summary


def test_template_shows_ipv6_and_stays_valid(make_alert):
    alert = make_alert(source_ip="2001:db8::1")
    assert "2001:db8::1" in template_report(alert).summary
