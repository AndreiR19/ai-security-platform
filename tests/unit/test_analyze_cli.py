import json
from pathlib import Path

import pytest

from scripts import analyze
from scripts.analyze import build_backend, is_sample, main, read_env_value
from src.analyst.backend import FakeBackend
from src.analyst.gemini import API_KEY_ENV, PROXY_ENV, GeminiBackend

SAMPLE_LOG = Path("data/samples/auth.log")
KEY = "file-key-CCCCCCCCCCCCCCCCCCCC"


def write_env(tmp_path: Path, text: str) -> Path:
    path = tmp_path / ".env"
    path.write_bytes(text.encode("utf-8"))
    return path


@pytest.mark.parametrize(
    "text",
    [
        f"{API_KEY_ENV}={KEY}\n",
        f"{API_KEY_ENV}={KEY}\r\n",
        f'# comment\nOTHER=1\n{API_KEY_ENV} = "{KEY}"\n',
        f"{API_KEY_ENV}='{KEY}'",
        f"\ufeff{API_KEY_ENV}={KEY}\n",
        f"export {API_KEY_ENV}={KEY}\n",
    ],
)
def test_read_env_value_handles_common_formats(tmp_path: Path, text: str):
    assert read_env_value(write_env(tmp_path, text), API_KEY_ENV) == KEY


def test_read_env_value_missing_file_or_key(tmp_path: Path):
    assert read_env_value(tmp_path / "missing", API_KEY_ENV) is None
    assert read_env_value(write_env(tmp_path, "OTHER=1\n"), API_KEY_ENV) is None


def test_read_env_value_ignores_oversized_file(tmp_path: Path):
    text = f"{API_KEY_ENV}={KEY}\n" + "#" * analyze.MAX_ENV_FILE_BYTES
    assert read_env_value(write_env(tmp_path, text), API_KEY_ENV) is None


def test_is_sample(tmp_path: Path):
    assert is_sample(SAMPLE_LOG)
    assert not is_sample(tmp_path / "auth.log")
    assert not is_sample(Path("data/samples/../../README.md"))


def test_environment_key_wins_over_env_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv(API_KEY_ENV, "env-key-DDDDDDDDDDDDDDDDDDDD")
    backend = build_backend("gemini", "gemini-test-1.0", write_env(tmp_path, f"{API_KEY_ENV}={KEY}"))
    assert isinstance(backend, GeminiBackend)
    assert backend._api_key == "env-key-DDDDDDDDDDDDDDDDDDDD"


def test_key_is_read_from_env_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv(API_KEY_ENV, raising=False)
    backend = build_backend("gemini", "gemini-test-1.0", write_env(tmp_path, f"{API_KEY_ENV}={KEY}"))
    assert backend._api_key == KEY


def test_fake_backend_needs_no_key(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv(API_KEY_ENV, raising=False)
    assert isinstance(build_backend("fake", "unused", tmp_path / "missing"), FakeBackend)


def test_gemini_refuses_non_sample_log(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    log = tmp_path / "auth.log"
    log.write_text("")
    with pytest.raises(SystemExit) as caught:
        main([str(log), "--year", "2026", "--backend", "gemini"])
    assert caught.value.code == 2
    assert "synthetic" in capsys.readouterr().err


def test_missing_key_is_a_clean_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
):
    monkeypatch.delenv(API_KEY_ENV, raising=False)
    argv = [str(SAMPLE_LOG), "--year", "2026", "--backend", "gemini"]
    with pytest.raises(SystemExit) as caught:
        main([*argv, "--env-file", str(tmp_path / "missing")])
    assert caught.value.code == 2
    assert API_KEY_ENV in capsys.readouterr().err


def test_malformed_key_is_not_printed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
):
    monkeypatch.setenv(API_KEY_ENV, "bad key with spaces SECRET_MARKER")
    with pytest.raises(SystemExit):
        main([str(SAMPLE_LOG), "--year", "2026", "--backend", "gemini"])
    captured = capsys.readouterr()
    assert "SECRET_MARKER" not in captured.err + captured.out


def test_fake_run_prints_one_labeled_line_per_alert(capsys: pytest.CaptureFixture[str]):
    assert main([str(SAMPLE_LOG), "--year", "2026", "--max-llm-alerts", "2"]) == 0
    lines = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert len(lines) == 4
    sources = [line["analysis"]["source"] for line in lines]
    assert sources == ["llm", "llm", "over_budget", "over_budget"]
    backends = [line["analysis"]["backend"] for line in lines]
    assert backends == ["fake", "fake", "template", "template"]
    assert not any(line["analysis"]["ai_generated"] for line in lines)
    assert all("evidence" not in line for line in lines)


def test_result_line_marks_gemini_output_as_ai(make_alert):
    from src.analyst.service import analyze_alert

    result = analyze_alert(make_alert(), FakeBackend(analyze.FAKE_RESPONSE))
    line = analyze.result_line(result, "gemini")
    assert line["analysis"]["ai_generated"] is True
    assert line["analysis"]["backend"] == "gemini"


def test_samples_dir_is_anchored_to_repo():
    assert analyze.SAMPLES_DIR.is_absolute()
    assert (analyze.SAMPLES_DIR / "auth.log").is_file()


def test_env_example_placeholder_is_empty(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv(API_KEY_ENV, raising=False)
    with pytest.raises(ValueError, match="not set"):
        build_backend("gemini", "gemini-test-1.0", Path(".env.example"))


def test_model_resolution_order(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    env_file = write_env(tmp_path, f"{analyze.MODEL_ENV}=model-from-file\n")
    monkeypatch.delenv(analyze.MODEL_ENV, raising=False)
    assert analyze.resolve_model("model-from-flag", env_file) == "model-from-flag"
    assert analyze.resolve_model(None, env_file) == "model-from-file"
    assert analyze.resolve_model(None, tmp_path / "missing") == analyze.DEFAULT_MODEL
    monkeypatch.setenv(analyze.MODEL_ENV, "model-from-env")
    assert analyze.resolve_model(None, env_file) == "model-from-env"


def test_proxy_resolution_order(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv(API_KEY_ENV, KEY)
    env_file = write_env(tmp_path, f"{PROXY_ENV}=proxy-from-file:3128\n")
    monkeypatch.delenv(PROXY_ENV, raising=False)
    assert build_backend("gemini", "gemini-test-1.0", tmp_path / "missing")._proxy is None
    assert build_backend("gemini", "gemini-test-1.0", env_file)._proxy == ("proxy-from-file", 3128)
    monkeypatch.setenv(PROXY_ENV, "proxy-from-env:8888")
    assert build_backend("gemini", "gemini-test-1.0", env_file)._proxy == ("proxy-from-env", 8888)


def test_malformed_proxy_is_a_clean_error(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
):
    monkeypatch.setenv(API_KEY_ENV, KEY)
    monkeypatch.setenv(PROXY_ENV, "user:hunter2@egress-proxy:8888")
    with pytest.raises(SystemExit):
        main([str(SAMPLE_LOG), "--year", "2026", "--backend", "gemini"])
    err = capsys.readouterr().err
    assert PROXY_ENV in err
    assert "hunter2" not in err
