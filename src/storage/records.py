from datetime import UTC, datetime, timedelta
from ipaddress import IPv4Address, IPv6Address
from typing import Annotated, Literal, Self

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    IPvAnyAddress,
    StringConstraints,
    field_validator,
    model_validator,
)

from src.analyst.models import AnalystReport
from src.analyst.service import Source
from src.detection.rules import BRUTE_FORCE, PASSWORD_SPRAYING, SUCCESS_AFTER_FAILURES
from src.ingestion.models import reject_scoped

Severity = Literal["low", "medium", "high", "critical"]
SEVERITY_RANK: dict[str, int] = {"low": 0, "medium": 1, "high": 2, "critical": 3}
MAX_INT4 = 2**31 - 1
MAX_CLOCK_SKEW = timedelta(days=1)
RULE_SPECS = {spec.rule_id: spec for spec in (BRUTE_FORCE, PASSWORD_SPRAYING, SUCCESS_AFTER_FAILURES)}
PER_USER_RULES = frozenset({BRUTE_FORCE.rule_id, SUCCESS_AFTER_FAILURES.rule_id})

RuleId = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_]{0,63}$")]
Technique = Annotated[str, StringConstraints(pattern=r"^T[0-9]{4}(\.[0-9]{3})?$")]
Username = Annotated[str, StringConstraints(min_length=1, max_length=64, pattern=r"^[^\s\x00]+$")]


class AnalysisRecord(AnalystReport):
    source: Source
    backend: Literal["gemini", "fake", "template"]
    ai_generated: bool
    severity_downgraded: bool

    @model_validator(mode="after")
    def _check_labels(self) -> Self:
        if (self.source == "llm") != (self.backend != "template"):
            raise ValueError("source and backend disagree")
        if self.ai_generated != (self.source == "llm" and self.backend == "gemini"):
            raise ValueError("ai_generated does not match source and backend")
        return self


class AlertRecord(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    rule_id: RuleId
    severity: Severity
    mitre_technique: Technique
    source_ip: IPvAnyAddress
    username: Username | None = None
    first_seen: AwareDatetime
    last_seen: AwareDatetime
    event_count: int = Field(ge=1, le=MAX_INT4, strict=True)
    distinct_users: int | None = Field(default=None, ge=1, le=MAX_INT4, strict=True)
    analysis: AnalysisRecord | None = None

    @field_validator("source_ip")
    @classmethod
    def _plain_ip(cls, ip: IPv4Address | IPv6Address) -> IPv4Address | IPv6Address:
        return reject_scoped(ip)

    @model_validator(mode="after")
    def _check_consistency(self) -> Self:
        spec = RULE_SPECS.get(self.rule_id)
        if spec is None or (self.severity, self.mitre_technique) != (spec.severity, spec.mitre_technique):
            raise ValueError("rule, severity and technique disagree")
        if (self.username is not None) != (self.rule_id in PER_USER_RULES):
            raise ValueError("username presence does not match the rule")
        if self.last_seen > datetime.now(UTC) + MAX_CLOCK_SKEW:
            raise ValueError("last_seen is in the future")
        if self.first_seen > self.last_seen:
            raise ValueError("first_seen must not be after last_seen")
        if self.distinct_users is not None and self.distinct_users > self.event_count:
            raise ValueError("distinct_users must not exceed event_count")
        if self.analysis is not None:
            downgraded = (
                SEVERITY_RANK[self.analysis.severity_assessment] < SEVERITY_RANK[self.severity]
            )
            if self.analysis.severity_downgraded != downgraded:
                raise ValueError("severity_downgraded does not match the severities")
        return self
