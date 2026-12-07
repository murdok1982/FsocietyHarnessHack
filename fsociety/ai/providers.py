"""AI provider adapters.  Network providers must use the secure gateway."""

from __future__ import annotations

import json
from typing import Any, Callable

from fsociety.ai.runtime import AiError, ModelRequest, ModelResponse
from fsociety.infrastructure.network.gateway import NetworkGateway
from fsociety.security.authorization.models import AuthorizationContext, Operation


class EchoProvider:
    """Deterministic provider for tests and offline evaluation."""

    name = "echo"

    def __init__(
        self, responder: Callable[[ModelRequest], str] | None = None
    ) -> None:
        self.responder = responder or (lambda request: '{"summary":"ok","claims":[]}')

    async def complete(self, request: ModelRequest) -> ModelResponse:
        text = self.responder(request)
        return ModelResponse(
            text=text,
            model=request.model,
            provider=self.name,
            tokens_used=max(1, len(request.prompt) // 4),
        )


class GatewayProvider:
    """OpenAI-compatible chat completion through the authorized gateway.

    The endpoint host must be present in the signed authorization document for
    the ``AI_INFERENCE`` operation.  Configuration and credentials are supplied
    by the caller; they are never embedded in prompts.
    """

    name = "openai-compatible"

    def __init__(
        self,
        gateway: NetworkGateway,
        *,
        endpoint: str,
        context: AuthorizationContext,
        timeout_seconds: float = 30.0,
        headers: dict[str, str] | None = None,
    ) -> None:
        self.gateway = gateway
        self.endpoint = endpoint
        self.context = context
        self.timeout_seconds = timeout_seconds
        self.headers = dict(headers or {})

    async def complete(self, request: ModelRequest) -> ModelResponse:
        payload = {
            "model": request.model.split(":", 1)[-1],
            "messages": [
                {"role": "system", "content": request.system},
                {"role": "user", "content": request.prompt},
            ],
            "temperature": request.temperature,
            "max_tokens": request.max_tokens,
        }
        try:
            response = await self.gateway.post(
                self.endpoint,
                context=self.context,
                operation=Operation.AI_INFERENCE,
                headers={**self.headers, "Content-Type": "application/json"},
                content=json.dumps(payload).encode("utf-8"),
                max_bytes=2_000_000,
            )
        except Exception as exc:  # noqa: BLE001 - provider boundary
            raise AiError(f"AI provider request failed: {type(exc).__name__}") from exc
        if response.status_code != 200:
            raise AiError(f"AI provider returned HTTP {response.status_code}")
        try:
            body = response.json()
            content = body["choices"][0]["message"]["content"]
            tokens = int(body.get("usage", {}).get("total_tokens", 0))
        except (ValueError, KeyError, IndexError, TypeError) as exc:
            raise AiError("AI provider returned an invalid response") from exc
        return ModelResponse(
            text=str(content),
            model=request.model,
            provider=self.name,
            tokens_used=tokens,
        )


class OllamaProvider(GatewayProvider):
    """Ollama chat adapter using the same authorized gateway."""

    name = "ollama"

    async def complete(self, request: ModelRequest) -> ModelResponse:
        payload: dict[str, Any] = {
            "model": request.model.split(":", 1)[-1],
            "messages": [
                {"role": "system", "content": request.system},
                {"role": "user", "content": request.prompt},
            ],
            "stream": False,
            "options": {"temperature": request.temperature},
        }
        try:
            response = await self.gateway.post(
                self.endpoint,
                context=self.context,
                operation=Operation.AI_INFERENCE,
                headers={"Content-Type": "application/json"},
                content=json.dumps(payload).encode("utf-8"),
                max_bytes=2_000_000,
            )
        except Exception as exc:  # noqa: BLE001
            raise AiError(f"Ollama request failed: {type(exc).__name__}") from exc
        if response.status_code != 200:
            raise AiError(f"Ollama returned HTTP {response.status_code}")
        try:
            body = response.json()
            content = body["message"]["content"]
            tokens = int(body.get("eval_count", 0)) + int(body.get("prompt_eval_count", 0))
        except (ValueError, KeyError, TypeError) as exc:
            raise AiError("Ollama returned an invalid response") from exc
        return ModelResponse(
            text=str(content),
            model=request.model,
            provider=self.name,
            tokens_used=tokens,
        )


__all__ = ["EchoProvider", "GatewayProvider", "OllamaProvider"]
