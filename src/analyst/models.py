import unicodedata
from typing import Annotated, Literal

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, StringConstraints

MAX_SUMMARY_CHARS = 500
MAX_ACTION_CHARS = 200
MAX_ACTIONS = 5

_BANNED_CATEGORIES = frozenset({"Cc", "Cf", "Zl", "Zp", "Cs", "Co"})


def _plain_text(value: str) -> str:
    if any(unicodedata.category(char) in _BANNED_CATEGORIES for char in value):
        raise ValueError("control or format character in model output")
    if not value.strip():
        raise ValueError("text must not be blank")
    return value


def _unique_actions(actions: tuple[str, ...]) -> tuple[str, ...]:
    keys = [" ".join(action.casefold().split()) for action in actions]
    if len(set(keys)) != len(keys):
        raise ValueError("duplicate recommended action")
    return actions


Summary = Annotated[
    str,
    StringConstraints(min_length=1, max_length=MAX_SUMMARY_CHARS),
    AfterValidator(_plain_text),
]
Action = Annotated[
    str,
    StringConstraints(min_length=1, max_length=MAX_ACTION_CHARS),
    AfterValidator(_plain_text),
]
Actions = Annotated[
    tuple[Action, ...],
    Field(min_length=1, max_length=MAX_ACTIONS),
    AfterValidator(_unique_actions),
]


class AnalystReport(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", strict=True)

    summary: Summary
    severity_assessment: Literal["low", "medium", "high", "critical"]
    recommended_actions: Actions
    confidence: Literal["low", "medium", "high"]
