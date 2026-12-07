"""Optional AI runtime."""

from __future__ import annotations

from fsociety.ai.providers import EchoProvider, GatewayProvider, OllamaProvider
from fsociety.ai.runtime import (
    AiBudgetExceeded,
    AiClaim,
    AiConclusion,
    AiError,
    AiOutputError,
    AiRuntime,
    AiTaskContract,
    InjectionAssessment,
    ModelProvider,
    ModelRequest,
    ModelResponse,
    PromptInjectionGuard,
    TokenBudget,
)

__all__ = [
    "AiBudgetExceeded",
    "AiClaim",
    "AiConclusion",
    "AiError",
    "AiOutputError",
    "AiRuntime",
    "AiTaskContract",
    "EchoProvider",
    "GatewayProvider",
    "InjectionAssessment",
    "ModelProvider",
    "ModelRequest",
    "ModelResponse",
    "OllamaProvider",
    "PromptInjectionGuard",
    "TokenBudget",
]
