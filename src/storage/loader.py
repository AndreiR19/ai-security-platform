import logging
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO, Protocol

from pydantic import ValidationError

from src.storage.records import AlertRecord, AnalysisRecord

MAX_LINE_BYTES = 16 * 1024
MAX_LINES = 10_000
MAX_PASSWORD_BYTES = 1024

logger = logging.getLogger(__name__)

UPSERT_ALERT = """
INSERT INTO aisoc.alerts AS a
    (rule_id, severity, mitre_technique, source_ip, username,
     first_seen, last_seen, event_count, distinct_users)
VALUES
    (%(rule_id)s, %(severity)s, %(mitre_technique)s, %(source_ip)s, %(username)s,
     %(first_seen)s, %(last_seen)s, %(event_count)s, %(distinct_users)s)
ON CONFLICT ON CONSTRAINT alerts_identity DO UPDATE SET
    last_seen = GREATEST(a.last_seen, EXCLUDED.last_seen),
    event_count = GREATEST(a.event_count, EXCLUDED.event_count),
    distinct_users = GREATEST(a.distinct_users, EXCLUDED.distinct_users)
WHERE a.severity = EXCLUDED.severity
  AND a.mitre_technique = EXCLUDED.mitre_technique
RETURNING id
"""

INSERT_ANALYSIS = """
INSERT INTO aisoc.analyses
    (alert_id, source, backend, ai_generated, severity_downgraded,
     summary, severity_assessment, recommended_actions, confidence)
VALUES
    (%(alert_id)s, %(source)s, %(backend)s, %(ai_generated)s, %(severity_downgraded)s,
     %(summary)s, %(severity_assessment)s, %(recommended_actions)s, %(confidence)s)
"""


class LoadError(Exception):
    pass


class Cursor(Protocol):
    def execute(self, query: Any, params: Any = ...) -> Any: ...

    def fetchone(self) -> Any: ...


@dataclass(frozen=True)
class ReadResult:
    records: tuple[AlertRecord, ...]
    rejected: int


@dataclass(frozen=True)
class StoreResult:
    alerts: int
    analyses: int


def read_records(stream: BinaryIO) -> ReadResult:
    records: list[AlertRecord] = []
    rejected = 0
    number = 0
    while raw := stream.readline(MAX_LINE_BYTES + 1):
        number += 1
        if number > MAX_LINES:
            raise LoadError(f"input has more than {MAX_LINES} lines")
        if len(raw) > MAX_LINE_BYTES:
            raise LoadError(f"line {number} is longer than {MAX_LINE_BYTES} bytes")
        if not raw.strip():
            continue
        try:
            records.append(AlertRecord.model_validate_json(raw))
        except ValidationError as error:
            rejected += 1
            kinds = sorted({detail["type"] for detail in error.errors()})
            logger.warning("line %d rejected: %s", number, ", ".join(kinds))
    return ReadResult(records=tuple(records), rejected=rejected)


def alert_params(record: AlertRecord) -> dict[str, object]:
    return {
        "rule_id": record.rule_id,
        "severity": record.severity,
        "mitre_technique": record.mitre_technique,
        "source_ip": record.source_ip,
        "username": record.username,
        "first_seen": record.first_seen,
        "last_seen": record.last_seen,
        "event_count": record.event_count,
        "distinct_users": record.distinct_users,
    }


def analysis_params(alert_id: int, analysis: AnalysisRecord) -> dict[str, object]:
    return {
        "alert_id": alert_id,
        "source": analysis.source,
        "backend": analysis.backend,
        "ai_generated": analysis.ai_generated,
        "severity_downgraded": analysis.severity_downgraded,
        "summary": analysis.summary,
        "severity_assessment": analysis.severity_assessment,
        "recommended_actions": list(analysis.recommended_actions),
        "confidence": analysis.confidence,
    }


def store(cursor: Cursor, records: Iterable[AlertRecord]) -> StoreResult:
    alerts = 0
    analyses = 0
    for record in records:
        cursor.execute(UPSERT_ALERT, alert_params(record))
        row = cursor.fetchone()
        if row is None:
            raise LoadError("alert upsert returned no id")
        alerts += 1
        if record.analysis is not None:
            cursor.execute(INSERT_ANALYSIS, analysis_params(row[0], record.analysis))
            analyses += 1
    return StoreResult(alerts=alerts, analyses=analyses)


def read_password(path: Path) -> str:
    with path.open("rb") as handle:
        raw = handle.read(MAX_PASSWORD_BYTES + 1)
    if len(raw) > MAX_PASSWORD_BYTES:
        raise LoadError("password file is too large")
    try:
        password = raw.decode("utf-8").rstrip("\r\n")
    except UnicodeDecodeError as error:
        raise LoadError("password file is not UTF-8") from error
    if not password or any(char in password for char in "\r\n\x00"):
        raise LoadError("password file must hold exactly one non-empty line")
    return password
