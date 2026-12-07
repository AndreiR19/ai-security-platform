import argparse
import json
import logging
import os
import sys
from collections.abc import Sequence
from pathlib import Path

from scripts.detect import alert_summary
from src.analyst.backend import FakeBackend, LLMBackend
from src.analyst.gemini import API_KEY_ENV, PROXY_ENV, GeminiBackend
from src.analyst.service import AnalysisResult, analyze_alerts
from src.detection.engine import run_rules
from src.ingestion.parser import parse_file

MODEL_ENV = "GEMINI_MODEL"
DEFAULT_MODEL = "gemini-3.5-flash-lite"
SAMPLES_DIR = Path(__file__).resolve().parents[1] / "data" / "samples"
MAX_ENV_FILE_BYTES = 4096
RETRY_DELAY_SECONDS = 2.0

FAKE_RESPONSE = json.dumps(
    {
        "summary": "Fake analyst report for local testing. No model was called.",
        "severity_assessment": "critical",
        "recommended_actions": ["Review the alert evidence."],
        "confidence": "low",
    }
)

logger = logging.getLogger(__name__)


def read_env_value(path: Path, name: str) -> str | None:
    if not path.is_file():
        return None
    with path.open("rb") as handle:
        raw = handle.read(MAX_ENV_FILE_BYTES + 1)
    if len(raw) > MAX_ENV_FILE_BYTES:
        return None
    for line in raw.decode("utf-8-sig").splitlines():
        key, sep, value = line.strip().removeprefix("export ").partition("=")
        if sep and key.strip() == name:
            return value.strip().strip("\"'")
    return None


def is_sample(log: Path, samples_dir: Path = SAMPLES_DIR) -> bool:
    return log.resolve().is_relative_to(samples_dir.resolve())


def resolve_model(model: str | None, env_file: Path) -> str:
    return (
        model
        or os.environ.get(MODEL_ENV)
        or read_env_value(env_file, MODEL_ENV)
        or DEFAULT_MODEL
    )


def build_backend(name: str, model: str | None, env_file: Path) -> LLMBackend:
    if name == "fake":
        return FakeBackend(FAKE_RESPONSE)
    key = os.environ.get(API_KEY_ENV) or read_env_value(env_file, API_KEY_ENV) or ""
    proxy = os.environ.get(PROXY_ENV) or read_env_value(env_file, PROXY_ENV) or ""
    return GeminiBackend(key, resolve_model(model, env_file), proxy=proxy)


def result_line(result: AnalysisResult, backend: str) -> dict[str, object]:
    ai_generated = result.source == "llm"
    return {
        **alert_summary(result.alert),
        "analysis": {
            "source": result.source,
            "backend": backend if ai_generated else "template",
            "ai_generated": ai_generated and backend != "fake",
            "severity_downgraded": result.severity_downgraded,
            **result.report.model_dump(mode="json"),
        },
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Detect alerts and add analyst reports.")
    parser.add_argument("log", type=Path)
    parser.add_argument("--year", type=int, required=True)
    parser.add_argument("--backend", choices=("fake", "gemini"), default="fake")
    parser.add_argument("--model")
    parser.add_argument("--max-llm-alerts", type=int, default=5)
    parser.add_argument("--env-file", type=Path, default=Path(".env"))
    parser.add_argument("--allow-non-sample", action="store_true")
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(levelname)s %(name)s: %(message)s",
        stream=sys.stderr,
    )

    if not args.log.is_file():
        parser.error(f"not a file: {args.log}")
    if args.max_llm_alerts < 0:
        parser.error("--max-llm-alerts must be >= 0")
    if args.backend == "gemini" and not (args.allow_non_sample or is_sample(args.log)):
        parser.error(f"--backend gemini only reads synthetic logs under {SAMPLES_DIR}")

    try:
        backend = build_backend(args.backend, args.model, args.env_file)
    except ValueError as error:
        parser.error(str(error))
    try:
        events = parse_file(args.log, args.year)
    except OSError as error:
        parser.error(f"cannot read {args.log}: {error.strerror}")

    delay = RETRY_DELAY_SECONDS if args.backend == "gemini" else 0.0
    results = analyze_alerts(
        run_rules(events), backend, args.max_llm_alerts, retry_delay=delay
    )
    for result in results:
        sys.stdout.write(json.dumps(result_line(result, args.backend)) + "\n")
    logger.info("%d alerts analyzed with backend %s", len(results), args.backend)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
