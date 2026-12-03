import logging
from collections.abc import Iterable
from typing import Literal

from pydantic import BaseModel, ConfigDict, ValidationError

from src.analyst.backend import BackendError, LLMBackend
from src.analyst.models import AnalystReport
from src.analyst.prompt import SYSTEM_PROMPT, build_user_prompt
from src.analyst.template import template_report
from src.detection.models import Alert

MAX_RESPONSE_CHARS = 8000

_SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}

logger = logging.getLogger(__name__)

Source = Literal["llm", "fallback", "over_budget"]


class AnalysisResult(BaseModel):
    model_config = ConfigDict(frozen=True)

    alert: Alert
    report: AnalystReport
    source: Source
    severity_downgraded: bool


def analyze_alert(alert: Alert, backend: LLMBackend, retries: int = 1) -> AnalysisResult:
    if retries < 0:
        raise ValueError("retries must be >= 0")
    user_prompt = build_user_prompt(alert)
    for attempt in range(1, retries + 2):
        report = _ask_backend(backend, user_prompt, attempt)
        if report is not None:
            return _result(alert, report, "llm")
    logger.warning("template fallback for %s alert from %s", alert.rule_id, alert.source_ip)
    return _result(alert, template_report(alert), "fallback")


def analyze_alerts(
    alerts: Iterable[Alert], backend: LLMBackend, max_llm_alerts: int, retries: int = 1
) -> list[AnalysisResult]:
    if max_llm_alerts < 0:
        raise ValueError("max_llm_alerts must be >= 0")
    ordered = sorted(alerts, key=lambda a: (-_SEVERITY_RANK[a.severity], a.first_seen))
    results = [analyze_alert(alert, backend, retries) for alert in ordered[:max_llm_alerts]]
    deferred = ordered[max_llm_alerts:]
    results += [_result(alert, template_report(alert), "over_budget") for alert in deferred]
    if deferred:
        logger.info("%d alerts over the LLM budget got the template report", len(deferred))
    return results


def _ask_backend(backend: LLMBackend, user_prompt: str, attempt: int) -> AnalystReport | None:
    try:
        raw = backend.complete(SYSTEM_PROMPT, user_prompt)
    except BackendError as error:
        logger.warning("attempt %d: backend failed (%s)", attempt, type(error).__name__)
        return None
    if len(raw) > MAX_RESPONSE_CHARS:
        logger.warning("attempt %d: response too long (%d chars)", attempt, len(raw))
        return None
    try:
        return AnalystReport.model_validate_json(raw)
    except ValidationError as error:
        logger.warning("attempt %d: response rejected (%d errors)", attempt, error.error_count())
        return None


def _result(alert: Alert, report: AnalystReport, source: Source) -> AnalysisResult:
    downgraded = _SEVERITY_RANK[report.severity_assessment] < _SEVERITY_RANK[alert.severity]
    if downgraded:
        logger.warning(
            "analyst lowered %s alert from %s to %s: possible manipulation",
            alert.severity,
            alert.source_ip,
            report.severity_assessment,
        )
    return AnalysisResult(alert=alert, report=report, source=source, severity_downgraded=downgraded)
