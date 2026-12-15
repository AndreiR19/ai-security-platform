import argparse
import logging
import sys
from collections.abc import Sequence
from pathlib import Path

import psycopg

from src.storage.loader import (
    LoadError,
    ReadResult,
    StoreResult,
    read_password,
    read_records,
    store,
)
from src.storage.records import AlertRecord

DEFAULT_PASSWORD_FILE = Path("/run/secrets/pg_loader_password")
CONNECT_TIMEOUT_SECONDS = 10

logger = logging.getLogger(__name__)


def read_input(source: str) -> ReadResult:
    if source == "-":
        return read_records(sys.stdin.buffer)
    with Path(source).open("rb") as stream:
        return read_records(stream)


def load(args: argparse.Namespace, password: str, records: Sequence[AlertRecord]) -> StoreResult:
    with (
        psycopg.connect(
            host=args.host,
            port=args.port,
            dbname=args.dbname,
            user=args.user,
            password=password,
            connect_timeout=CONNECT_TIMEOUT_SECONDS,
            application_name="aisoc-loader",
            autocommit=True,
        ) as connection,
        connection.transaction(),
        connection.cursor() as cursor,
    ):
        return store(cursor, records)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Load analyst JSONL output into PostgreSQL.")
    parser.add_argument("input", nargs="?", default="-")
    parser.add_argument("--host", default="db")
    parser.add_argument("--port", type=int, default=5432)
    parser.add_argument("--dbname", default="aisoc")
    parser.add_argument("--user", default="loader")
    parser.add_argument("--password-file", type=Path, default=DEFAULT_PASSWORD_FILE)
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(levelname)s %(name)s: %(message)s",
        stream=sys.stderr,
    )

    try:
        result = read_input(args.input)
        password = read_password(args.password_file) if result.records else ""
    except LoadError as error:
        logger.error("%s", error)
        return 1
    except OSError as error:
        logger.error("cannot read input or password file: %s", error.strerror)
        return 1

    if result.records:
        try:
            stored = load(args, password, result.records)
        except (psycopg.Error, LoadError) as error:
            sqlstate = getattr(error, "sqlstate", None) or "none"
            logger.error("load failed, nothing stored: %s (SQLSTATE %s)", type(error).__name__, sqlstate)
            return 1
        logger.info(
            "stored %d alerts and %d analyses, rejected %d lines",
            stored.alerts,
            stored.analyses,
            result.rejected,
        )
    else:
        logger.info("no valid records, rejected %d lines", result.rejected)
    return 2 if result.rejected else 0


if __name__ == "__main__":
    raise SystemExit(main())
