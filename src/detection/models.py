from ipaddress import IPv4Address, IPv6Address
from typing import Literal, Self

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    IPvAnyAddress,
    field_validator,
    model_validator,
)

from src.ingestion.models import AuthEvent, reject_scoped

MAX_EVIDENCE_EVENTS = 10


class Alert(BaseModel):
    model_config = ConfigDict(frozen=True)

    rule_id: str
    severity: Literal["low", "medium", "high", "critical"]
    mitre_technique: str
    source_ip: IPvAnyAddress
    username: str | None = None
    first_seen: AwareDatetime
    last_seen: AwareDatetime
    evidence: tuple[AuthEvent, ...] = Field(min_length=1, max_length=MAX_EVIDENCE_EVENTS)
    event_count: int = Field(ge=1)
    distinct_users: int | None = Field(default=None, ge=1)

    @field_validator("source_ip")
    @classmethod
    def _plain_ip(cls, ip: IPv4Address | IPv6Address) -> IPv4Address | IPv6Address:
        return reject_scoped(ip)

    @model_validator(mode="after")
    def _check_consistency(self) -> Self:
        if len(self.evidence) != min(self.event_count, MAX_EVIDENCE_EVENTS):
            raise ValueError("evidence length must equal min(event_count, MAX_EVIDENCE_EVENTS)")
        if self.first_seen > self.last_seen:
            raise ValueError("first_seen must not be after last_seen")
        if self.distinct_users is not None:
            shown = len({event.username for event in self.evidence})
            if not shown <= self.distinct_users <= self.event_count:
                raise ValueError("distinct_users must be between evidence users and event_count")
        return self
