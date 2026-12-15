from ipaddress import IPv4Address, IPv6Address
from typing import Literal

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    IPvAnyAddress,
    field_validator,
)


def reject_scoped(ip: IPv4Address | IPv6Address) -> IPv4Address | IPv6Address:
    if getattr(ip, "scope_id", None) is not None:
        raise ValueError("scoped IPv6 addresses are not accepted")
    return ip


class AuthEvent(BaseModel):
    model_config = ConfigDict(frozen=True)

    timestamp: AwareDatetime
    source_ip: IPvAnyAddress
    username: str = Field(min_length=1, max_length=64, pattern=r"^[^\x00]+$")
    outcome: Literal["success", "failure"]
    raw: str = Field(max_length=2048)

    @field_validator("source_ip")
    @classmethod
    def _plain_ip(cls, ip: IPv4Address | IPv6Address) -> IPv4Address | IPv6Address:
        return reject_scoped(ip)
