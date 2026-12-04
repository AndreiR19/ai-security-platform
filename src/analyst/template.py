from src.analyst.models import AnalystReport
from src.detection.models import Alert

MAX_DISPLAY_CHARS = 80

_ACTIONS: dict[str, tuple[str, ...]] = {
    "brute_force": (
        "Check whether any login from this IP succeeded during or after the attack.",
        "Confirm the targeted account uses key-based authentication or a strong password.",
        "Decide after review whether to block the source IP at the firewall.",
    ),
    "password_spraying": (
        "List every account targeted from this IP and check each one for successful logins.",
        "Check that account lockout or MFA policies cover the targeted accounts.",
        "Decide after review whether to block the source IP at the firewall.",
    ),
    "success_after_failures": (
        "Treat the account as possibly compromised and contact its owner.",
        "Review the session and the commands run after the successful login.",
        "Consider resetting the account credentials and ending its active sessions.",
    ),
}
_DEFAULT_ACTIONS = ("Review the evidence events of this alert.",)


def display(value: str | None) -> str:
    if value is None:
        return "unknown"
    text = ascii(value)
    if len(text) > MAX_DISPLAY_CHARS:
        return text[: MAX_DISPLAY_CHARS - 3] + "..."
    return text


def _summary(alert: Alert) -> str:
    ip = display(str(alert.source_ip))
    user = display(alert.username)
    period = f"between {alert.first_seen.isoformat()} and {alert.last_seen.isoformat()}"
    count = alert.event_count
    if alert.rule_id == "brute_force":
        return f"Brute force: {count} failed logins for user {user} from {ip} {period}."
    if alert.rule_id == "password_spraying":
        targets = f"{alert.distinct_users} accounts" if alert.distinct_users else "several accounts"
        return f"Password spraying: {count} failed logins against {targets} from {ip} {period}."
    if alert.rule_id == "success_after_failures":
        return (
            f"Successful login for user {user} from {ip} after repeated failures "
            f"({count} events {period})."
        )
    return f"Alert {display(alert.rule_id)}: {count} events from {ip} {period}."


def template_report(alert: Alert) -> AnalystReport:
    return AnalystReport(
        summary=_summary(alert),
        severity_assessment=alert.severity,
        recommended_actions=_ACTIONS.get(alert.rule_id, _DEFAULT_ACTIONS),
        confidence="medium",
    )
