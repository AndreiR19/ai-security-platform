import logging
import time
from collections.abc import Iterable
from typing import Literal

from pydantic import BaseModel, ConfigDict, ValidationError

from src.analyst.backend import (
    BackendError,
    BackendUnavailableError,
    LLMBackend,
    PermanentBackendError,
    RateLimitError,
)
from src.analyst.models import AnalystReport
from src.analyst.prompt import SYSTEM_PROMPT, build_user_prompt
from src.analyst.template import template_report
from src.detection.models import Alert

MAX_RESPONSE_CHARS = 8000

_SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}

logger = logging.getLogger(__name__)

Source = Literal["llm", "fallback", "over_budget", "rate_limited", "backend_unavailable"]
_STOP_SOURCES = frozenset({"rate_limited", "backend_unavailable"})


class AnalysisResult(BaseModel):
    model_config = ConfigDict(frozen=True)

    alert: Alert
    report: AnalystReport
    source: Source
    severity_downgraded: bool


def analyze_alert(
    alert: Alert, backend: LLMBackend, retries: int = 1, retry_delay: float = 0.0
) -> AnalysisResult:
    if retries < 0:
        raise ValueError("retries must be >= 0")
    if retry_delay < 0:
        raise ValueError("retry_delay must be >= 0")
    user_prompt = build_user_prompt(alert)
    for attempt in range(1, retries + 2):
        if attempt > 1 and retry_delay:
            time.sleep(retry_delay)
        try:
            report = _ask_backend(backend, user_prompt, attempt)
        except RateLimitError:
            logger.warning("rate limited: no more LLM calls in this run")
            return _result(alert, template_report(alert), "rate_limited")
        except BackendUnavailableError as error:
            logger.error("backend unavailable (%s): no more LLM calls in this run", error)
            return _result(alert, template_report(alert), "backend_unavailable")
        except PermanentBackendError as error:
            logger.warning("attempt %d: permanent backend error (%s)", attempt, error)
            break
        if report is not None:
            return _result(alert, report, "llm")
    logger.warning("template fallback for %s alert", alert.rule_id)
    return _result(alert, template_report(alert), "fallback")


def analyze_alerts(
    alerts: Iterable[Alert],
    backend: LLMBackend,
    max_llm_alerts: int,
    retries: int = 1,
    retry_delay: float = 0.0,
) -> list[AnalysisResult]:
    if max_llm_alerts < 0:
        raise ValueError("max_llm_alerts must be >= 0")
    ordered = sorted(alerts, key=lambda a: (-_SEVERITY_RANK[a.severity], a.first_seen))
    results: list[AnalysisResult] = []
    stopped: Source | None = None
    for alert in ordered[:max_llm_alerts]:
        if stopped:
            results.append(_result(alert, template_report(alert), stopped))
            continue
        result = analyze_alert(alert, backend, retries, retry_delay)
        stopped = result.source if result.source in _STOP_SOURCES else None
        results.append(result)
    deferred = ordered[max_llm_alerts:]
    results += [_result(alert, template_report(alert), "over_budget") for alert in deferred]
    if deferred:
        logger.info("%d alerts over the LLM budget got the template report", len(deferred))
    return results


def _ask_backend(backend: LLMBackend, user_prompt: str, attempt: int) -> AnalystReport | None:
    try:
        raw = backend.complete(SYSTEM_PROMPT, user_prompt)
    except (RateLimitError, BackendUnavailableError, PermanentBackendError):
        raise
    except BackendError as error:
        logger.warning("attempt %d: backend failed (%s)", attempt, ascii(str(error))[:80])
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
            str(alert.source_ip).encode("unicode_escape").decode("ascii"),
            report.severity_assessment,
        )
    return AnalysisResult(alert=alert, report=report, source=source, severity_downgraded=downgraded)
