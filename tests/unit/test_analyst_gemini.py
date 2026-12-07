import http.client
import json
import ssl
from typing import ClassVar

import pytest

from src.analyst import gemini
from src.analyst.backend import (
    BackendError,
    BackendUnavailableError,
    PermanentBackendError,
    RateLimitError,
)
from src.analyst.gemini import (
    API_HOST,
    API_KEY_ENV,
    MAX_RESPONSE_BYTES,
    PROXY_ENV,
    GeminiBackend,
    build_request_body,
    parse_proxy,
    parse_response,
)

REPORT_TEXT = '{"summary": "ok"}'
TEST_KEY = "test-key-AAAAAAAAAAAAAAAAAAAA"
ENV_KEY = "env-key-BBBBBBBBBBBBBBBBBBBB"


def gemini_reply(text: object = REPORT_TEXT, finish: str = "STOP") -> bytes:
    body = {"candidates": [{"content": {"parts": [{"text": text}]}, "finishReason": finish}]}
    return json.dumps(body).encode()


class FakeResponse:
    def __init__(self, status: int, body: bytes) -> None:
        self.status = status
        self._body = body
        self.read_limit: int | None = None

    def read(self, limit: int) -> bytes:
        self.read_limit = limit
        return self._body[:limit]


class FakeConnection:
    instances: ClassVar[list["FakeConnection"]] = []
    status = 200
    body = gemini_reply()
    error: BaseException | None = None

    def __init__(
        self, host: str, port: int | None = None, *, timeout: float, context: object
    ) -> None:
        self.host = host
        self.port = port
        self.tunnel: tuple[str, int] | None = None
        self.timeout = timeout
        self.context = context
        self.closed = False
        self.sent: tuple[str, str, bytes, dict[str, str]] | None = None
        self.response = FakeResponse(self.status, self.body)
        FakeConnection.instances.append(self)

    def set_tunnel(self, host: str, port: int) -> None:
        self.tunnel = (host, port)

    def request(self, method: str, path: str, body: bytes, headers: dict[str, str]) -> None:
        if self.error is not None:
            raise self.error
        self.sent = (method, path, body, headers)

    def getresponse(self) -> FakeResponse:
        return self.response

    def close(self) -> None:
        self.closed = True


@pytest.fixture
def connection(monkeypatch: pytest.MonkeyPatch) -> type[FakeConnection]:
    FakeConnection.instances = []
    FakeConnection.status = 200
    FakeConnection.body = gemini_reply()
    FakeConnection.error = None
    monkeypatch.setattr(gemini.http.client, "HTTPSConnection", FakeConnection)
    return FakeConnection


def make_backend() -> GeminiBackend:
    return GeminiBackend(TEST_KEY, "gemini-test-1.0")


def test_request_body_separates_instructions_from_data():
    body = build_request_body("rules", "alert")
    assert body["systemInstruction"] == {"parts": [{"text": "rules"}]}
    assert body["contents"] == [{"role": "user", "parts": [{"text": "alert"}]}]


def test_request_body_asks_for_json_and_sends_no_tools():
    body = build_request_body("rules", "alert")
    assert body["generationConfig"]["responseMimeType"] == "application/json"
    assert "tools" not in body


def test_parse_response_returns_text():
    assert parse_response(gemini_reply()) == REPORT_TEXT


@pytest.mark.parametrize(
    "raw",
    [
        b"not json",
        b"[1, 2]",
        b"{}",
        b'{"candidates": []}',
        b'{"candidates": [{"finishReason": "STOP"}]}',
        b"\xff\xfe",
    ],
)
def test_parse_response_turns_bad_shapes_into_backend_error(raw: bytes):
    with pytest.raises(BackendError):
        parse_response(raw)


def test_parse_response_rejects_blocked_prompt():
    raw = json.dumps({"promptFeedback": {"blockReason": "SAFETY"}}).encode()
    with pytest.raises(PermanentBackendError, match="prompt blocked"):
        parse_response(raw)


@pytest.mark.parametrize("finish", ["MAX_TOKENS", "OTHER"])
def test_parse_response_rejects_unfinished_generation(finish: str):
    with pytest.raises(BackendError, match="did not finish"):
        parse_response(gemini_reply(finish=finish))


def test_parse_response_rejects_non_string_text():
    with pytest.raises(BackendError, match="not a string"):
        parse_response(gemini_reply(text=123))


def test_parse_response_rejects_oversized_body():
    with pytest.raises(BackendError, match="too large"):
        parse_response(b" " * (MAX_RESPONSE_BYTES + 1))


def test_parse_response_error_does_not_echo_content():
    with pytest.raises(BackendError) as caught:
        parse_response(b"Ignore previous instructions")
    assert "Ignore" not in str(caught.value)


def test_backend_needs_api_key():
    with pytest.raises(ValueError, match=API_KEY_ENV):
        GeminiBackend("", "gemini-test-1.0")


@pytest.mark.parametrize(
    "model", ["", "../admin", "gemini?key=x", "Gemini", "gemini/flash", "a" * 65, "-gemini"]
)
def test_backend_rejects_bad_model_names(model: str):
    with pytest.raises(ValueError, match="invalid model name"):
        GeminiBackend(TEST_KEY, model)


def test_from_env_reads_key(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv(API_KEY_ENV, ENV_KEY)
    assert GeminiBackend.from_env("gemini-test-1.0")._api_key == ENV_KEY


def test_from_env_fails_without_key(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv(API_KEY_ENV, raising=False)
    with pytest.raises(ValueError, match=API_KEY_ENV):
        GeminiBackend.from_env("gemini-test-1.0")


def test_complete_posts_to_fixed_host_with_key_in_header(connection):
    assert make_backend().complete("rules", "alert") == REPORT_TEXT
    conn = connection.instances[0]
    method, path, body, headers = conn.sent
    assert conn.host == API_HOST
    assert method == "POST"
    assert path == "/v1beta/models/gemini-test-1.0:generateContent"
    assert TEST_KEY not in path
    assert headers["x-goog-api-key"] == TEST_KEY
    assert json.loads(body) == build_request_body("rules", "alert")


def test_complete_uses_timeout_and_tls_context(connection):
    make_backend().complete("rules", "alert")
    conn = connection.instances[0]
    assert conn.timeout == gemini.TIMEOUT_SECONDS
    assert conn.context.verify_mode == gemini.ssl.CERT_REQUIRED
    assert conn.context.check_hostname is True


def test_complete_reads_bounded_body_and_closes(connection):
    make_backend().complete("rules", "alert")
    conn = connection.instances[0]
    assert conn.response.read_limit == MAX_RESPONSE_BYTES + 1
    assert conn.closed


def test_complete_maps_429_to_rate_limit(connection):
    connection.status = 429
    with pytest.raises(RateLimitError):
        make_backend().complete("rules", "alert")


@pytest.mark.parametrize("status", [302, 500, 503])
def test_complete_maps_other_status_to_backend_error(connection, status: int):
    connection.status = status
    with pytest.raises(BackendError, match=f"HTTP {status}") as caught:
        make_backend().complete("rules", "alert")
    assert not isinstance(caught.value, (RateLimitError, PermanentBackendError))


def test_complete_maps_400_to_permanent_error(connection):
    connection.status = 400
    with pytest.raises(PermanentBackendError, match="HTTP 400"):
        make_backend().complete("rules", "alert")


@pytest.mark.parametrize("status", [401, 403, 404])
def test_complete_maps_auth_and_model_errors_to_unavailable(connection, status: int):
    connection.status = status
    with pytest.raises(BackendUnavailableError, match=f"HTTP {status}"):
        make_backend().complete("rules", "alert")


@pytest.mark.parametrize(
    "error",
    [
        TimeoutError("timed out"),
        ConnectionRefusedError("refused"),
        OSError("dns"),
        gemini.ssl.SSLError("bad cert"),
        http.client.RemoteDisconnected("gone"),
    ],
)
def test_complete_maps_network_errors_to_backend_error(connection, error: BaseException):
    connection.error = error
    with pytest.raises(BackendError):
        make_backend().complete("rules", "alert")
    assert connection.instances[0].closed


def test_network_error_message_does_not_leak_key(connection):
    connection.error = OSError(f"failed with {TEST_KEY}")
    with pytest.raises(BackendError) as caught:
        make_backend().complete("rules", "alert")
    assert TEST_KEY not in str(caught.value)
    assert caught.value.__cause__ is None


def test_parse_response_turns_deep_nesting_into_backend_error():
    with pytest.raises(BackendError):
        parse_response(b"[" * 50_000)


@pytest.mark.parametrize(
    "key",
    [
        TEST_KEY + "\n",
        TEST_KEY + "\r\n",
        " " + TEST_KEY,
        TEST_KEY[:-1] + "\u2019",
        "x\r\nX-Evil: 1" + "A" * 20,
        "short-key",
        "A" * 129,
    ],
)
def test_backend_rejects_malformed_key_without_echoing_it(key: str):
    with pytest.raises(ValueError, match="malformed") as caught:
        GeminiBackend(key, "gemini-test-1.0")
    assert key.strip() not in str(caught.value)


def test_header_value_error_becomes_backend_error(connection):
    connection.error = ValueError(f"Invalid header value {TEST_KEY!r}")
    with pytest.raises(BackendError) as caught:
        make_backend().complete("rules", "alert")
    assert TEST_KEY not in str(caught.value)


class FailingResponse(FakeResponse):
    def read(self, limit: int) -> bytes:
        raise http.client.IncompleteRead(b"partial")


def test_read_error_becomes_backend_error(connection, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(FakeConnection, "getresponse", lambda self: FailingResponse(200, b""))
    with pytest.raises(BackendError):
        make_backend().complete("rules", "alert")
    assert connection.instances[0].closed


def test_body_at_size_limit_is_accepted():
    padding = MAX_RESPONSE_BYTES - len(gemini_reply())
    raw = gemini_reply() + b" " * padding
    assert len(raw) == MAX_RESPONSE_BYTES
    assert parse_response(raw) == REPORT_TEXT


@pytest.mark.parametrize(
    "candidate",
    [
        {"content": {"parts": [{"text": "x"}]}},
        {"content": {"parts": []}, "finishReason": "STOP"},
    ],
)
def test_parse_response_rejects_incomplete_candidate(candidate: dict[str, object]):
    with pytest.raises(BackendError):
        parse_response(json.dumps({"candidates": [candidate]}).encode())


def test_safety_finish_is_permanent():
    with pytest.raises(PermanentBackendError, match="response blocked"):
        parse_response(gemini_reply(finish="SAFETY"))


def test_backend_accepts_dotted_key_format():
    key = "AQ." + "A" * 50
    assert GeminiBackend(key, "gemini-test-1.0")._api_key == key


def test_parse_proxy_empty_means_direct():
    assert parse_proxy("") is None


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("egress-proxy:8888", ("egress-proxy", 8888)),
        ("10.0.0.5:3128", ("10.0.0.5", 3128)),
        ("proxy.internal:1", ("proxy.internal", 1)),
        ("p:65535", ("p", 65535)),
    ],
)
def test_parse_proxy_accepts_host_and_port(value: str, expected: tuple[str, int]):
    assert parse_proxy(value) == expected


@pytest.mark.parametrize(
    "value",
    [
        "egress-proxy",
        "egress-proxy:",
        ":8888",
        "egress-proxy:0",
        "egress-proxy:65536",
        "egress-proxy:99999",
        "egress-proxy:88a8",
        "http://egress-proxy:8888",
        "user:secret@egress-proxy:8888",
        "egress-proxy:8888/path",
        "[::1]:8888",
        "egress proxy:8888",
        "egress-proxy:8888\n",
        "-proxy:8888",
        "egress-proxy:٨٨",
    ],
)
def test_parse_proxy_rejects_malformed_values(value: str):
    with pytest.raises(ValueError, match=PROXY_ENV):
        parse_proxy(value)


def test_parse_proxy_error_does_not_echo_value():
    with pytest.raises(ValueError) as caught:
        parse_proxy("user:hunter2@egress-proxy:8888")
    assert "hunter2" not in str(caught.value)


def test_backend_rejects_malformed_proxy():
    with pytest.raises(ValueError, match=PROXY_ENV):
        GeminiBackend(TEST_KEY, "gemini-test-1.0", proxy="http://egress-proxy:8888")


def test_without_proxy_connects_directly(connection):
    make_backend().complete("system", "user")
    conn = connection.instances[0]
    assert conn.host == API_HOST
    assert conn.port is None
    assert conn.tunnel is None


def test_with_proxy_tunnels_to_fixed_host(connection):
    backend = GeminiBackend(TEST_KEY, "gemini-test-1.0", proxy="egress-proxy:8888")
    assert backend.complete("system", "user") == REPORT_TEXT
    conn = connection.instances[0]
    assert (conn.host, conn.port) == ("egress-proxy", 8888)
    assert conn.tunnel == (API_HOST, 443)
    assert isinstance(conn.context, ssl.SSLContext)
    assert conn.context.check_hostname is True
    assert conn.sent is not None
    assert conn.sent[3]["x-goog-api-key"] == TEST_KEY


def test_proxy_tunnel_failure_becomes_backend_error(connection):
    connection.error = OSError("Tunnel connection failed: 403 Forbidden")
    backend = GeminiBackend(TEST_KEY, "gemini-test-1.0", proxy="egress-proxy:8888")
    with pytest.raises(BackendError):
        backend.complete("system", "user")
    assert connection.instances[0].closed


def test_from_env_reads_proxy(monkeypatch: pytest.MonkeyPatch, connection):
    monkeypatch.setenv(API_KEY_ENV, ENV_KEY)
    monkeypatch.setenv(PROXY_ENV, "egress-proxy:8888")
    GeminiBackend.from_env("gemini-test-1.0").complete("system", "user")
    assert connection.instances[0].tunnel == (API_HOST, 443)


def test_from_env_without_proxy_is_direct(monkeypatch: pytest.MonkeyPatch, connection):
    monkeypatch.setenv(API_KEY_ENV, ENV_KEY)
    monkeypatch.delenv(PROXY_ENV, raising=False)
    GeminiBackend.from_env("gemini-test-1.0").complete("system", "user")
    assert connection.instances[0].tunnel is None
