import http.client
import json
import os
import re
import ssl

from src.analyst.backend import (
    BackendError,
    BackendUnavailableError,
    PermanentBackendError,
    RateLimitError,
)

API_HOST = "generativelanguage.googleapis.com"
API_PORT = 443
API_PATH = "/v1beta/models/{model}:generateContent"
API_KEY_ENV = "GEMINI_API_KEY"
PROXY_ENV = "GEMINI_PROXY"
TIMEOUT_SECONDS = 30.0
MAX_RESPONSE_BYTES = 64_000
MAX_OUTPUT_TOKENS = 2048
_MODEL_NAME = re.compile(r"[a-z0-9][a-z0-9.\-]{0,63}")
_API_KEY = re.compile(r"[A-Za-z0-9._\-]{20,128}")
_PROXY = re.compile(r"(?P<host>[A-Za-z0-9][A-Za-z0-9.\-]{0,252}):(?P<port>[0-9]{1,5})")
_UNAVAILABLE_STATUSES = frozenset({401, 403, 404})


def parse_proxy(value: str) -> tuple[str, int] | None:
    if not value:
        return None
    match = _PROXY.fullmatch(value)
    if match is None or not 1 <= int(match["port"]) <= 65535:
        raise ValueError(f"{PROXY_ENV} must be host:port")
    return match["host"], int(match["port"])


def build_request_body(system_prompt: str, user_prompt: str) -> dict[str, object]:
    return {
        "systemInstruction": {"parts": [{"text": system_prompt}]},
        "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
        "generationConfig": {
            "responseMimeType": "application/json",
            "temperature": 0.2,
            "maxOutputTokens": MAX_OUTPUT_TOKENS,
        },
    }


def parse_response(raw: bytes) -> str:
    if len(raw) > MAX_RESPONSE_BYTES:
        raise BackendError("response too large")
    try:
        data = json.loads(raw)
        if data.get("promptFeedback", {}).get("blockReason"):
            raise PermanentBackendError("prompt blocked")
        candidate = data["candidates"][0]
        if candidate.get("finishReason") == "SAFETY":
            raise PermanentBackendError("response blocked")
        if candidate.get("finishReason") != "STOP":
            raise BackendError("generation did not finish")
        text = candidate["content"]["parts"][0]["text"]
    except (
        ValueError,
        KeyError,
        IndexError,
        TypeError,
        AttributeError,
        RecursionError,
    ) as error:
        raise BackendError(type(error).__name__) from None
    if not isinstance(text, str):
        raise BackendError("response text is not a string")
    return text


class GeminiBackend:
    def __init__(
        self,
        api_key: str,
        model: str,
        timeout: float = TIMEOUT_SECONDS,
        proxy: str = "",
    ) -> None:
        if not api_key:
            raise ValueError(f"{API_KEY_ENV} is not set")
        if not _API_KEY.fullmatch(api_key):
            raise ValueError(f"{API_KEY_ENV} is malformed")
        if not _MODEL_NAME.fullmatch(model):
            raise ValueError("invalid model name")
        self._api_key = api_key
        self._path = API_PATH.format(model=model)
        self._timeout = timeout
        self._proxy = parse_proxy(proxy)

    @classmethod
    def from_env(cls, model: str) -> "GeminiBackend":
        return cls(
            os.environ.get(API_KEY_ENV, ""), model, proxy=os.environ.get(PROXY_ENV, "")
        )

    def complete(self, system_prompt: str, user_prompt: str) -> str:
        status, raw = self._post(build_request_body(system_prompt, user_prompt))
        if status == 429:
            raise RateLimitError("HTTP 429")
        if status in _UNAVAILABLE_STATUSES:
            raise BackendUnavailableError(f"HTTP {status}")
        if status == 400:
            raise PermanentBackendError("HTTP 400")
        if status != 200:
            raise BackendError(f"HTTP {status}")
        return parse_response(raw)

    def _post(self, payload: dict[str, object]) -> tuple[int, bytes]:
        body = json.dumps(payload).encode("utf-8")
        headers = {"Content-Type": "application/json", "x-goog-api-key": self._api_key}
        connection = self._connect()
        try:
            connection.request("POST", self._path, body=body, headers=headers)
            response = connection.getresponse()
            return response.status, response.read(MAX_RESPONSE_BYTES + 1)
        except (OSError, http.client.HTTPException, ValueError) as error:
            raise BackendError(type(error).__name__) from None
        finally:
            connection.close()

    def _connect(self) -> http.client.HTTPSConnection:
        context = ssl.create_default_context()
        if self._proxy is None:
            return http.client.HTTPSConnection(API_HOST, timeout=self._timeout, context=context)
        proxy_host, proxy_port = self._proxy
        connection = http.client.HTTPSConnection(
            proxy_host, proxy_port, timeout=self._timeout, context=context
        )
        connection.set_tunnel(API_HOST, API_PORT)
        return connection
