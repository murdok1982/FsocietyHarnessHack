"""Optional AI runtime."""

from __future__ import annotations

from fsociety.ai.agents import (
    SPECIALISTS,
    AiAnalystAgent,
    build_manifest,
    register_ai_agents,
)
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
    "SPECIALISTS",
    "AiAnalystAgent",
    "AiBudgetExceeded",
    "AiClaim",
    "AiConclusion",
    "AiError",
    "AiOutputError",
    "AiRuntime",
    "AiTaskContract",
    "build_manifest",
    "EchoProvider",
    "GatewayProvider",
    "InjectionAssessment",
    "ModelProvider",
    "ModelRequest",
    "ModelResponse",
    "OllamaProvider",
    "PromptInjectionGuard",
    "register_ai_agents",
    "TokenBudget",
]
