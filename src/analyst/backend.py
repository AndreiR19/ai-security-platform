from typing import Protocol


class BackendError(Exception):
    pass


class RateLimitError(BackendError):
    pass


class PermanentBackendError(BackendError):
    pass


class LLMBackend(Protocol):
    def complete(self, system_prompt: str, user_prompt: str) -> str: ...


class FakeBackend:
    def __init__(self, *responses: str | BackendError) -> None:
        if not responses:
            raise ValueError("FakeBackend needs at least one response")
        self._responses = responses
        self.calls: list[tuple[str, str]] = []

    def complete(self, system_prompt: str, user_prompt: str) -> str:
        index = min(len(self.calls), len(self._responses) - 1)
        self.calls.append((system_prompt, user_prompt))
        response = self._responses[index]
        if isinstance(response, BackendError):
            raise response
        return response


class BackendUnavailableError(BackendError):
    pass
