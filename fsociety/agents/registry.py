"""Explicit agent registry.

Plugins are registered by trusted application code together with a typed
manifest.  The registry never imports code from an untrusted directory.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterable

from fsociety.agents.contracts import AgentManifest
from fsociety.shared.errors import ConflictError, NotFoundError, ValidationFailure

AgentFactory = Callable[[AgentManifest], Any]


@dataclass(frozen=True, slots=True)
class RegisteredAgent:
    manifest: AgentManifest
    factory: AgentFactory


def _version_key(version: str) -> tuple[int, int, int]:
    major, minor, patch = (int(part) for part in version.split("."))
    return major, minor, patch


class AgentRegistry:
    def __init__(self) -> None:
        self._agents: dict[tuple[str, str], RegisteredAgent] = {}

    def register(self, manifest: AgentManifest, factory: AgentFactory) -> None:
        if not callable(factory):
            raise ValueError("agent factory must be callable")
        key = (manifest.agent_id, manifest.version)
        if key in self._agents:
            raise ConflictError(
                f"agent {manifest.agent_id!r} version {manifest.version!r} is already registered"
            )
        self._agents[key] = RegisteredAgent(manifest=manifest, factory=factory)

    def resolve(
        self, agent_id: str, capability: str, *, version: str | None = None
    ) -> RegisteredAgent:
        candidates = [
            registered
            for (registered_id, _), registered in self._agents.items()
            if registered_id == agent_id
            and any(item.name == capability for item in registered.manifest.capabilities)
            and (version is None or registered.manifest.version == version)
        ]
        if not candidates:
            raise NotFoundError(
                f"no agent {agent_id!r} providing capability {capability!r}"
                + (f" at version {version}" if version else "")
            )
        candidates.sort(key=lambda item: _version_key(item.manifest.version), reverse=True)
        return candidates[0]

    def get(self, agent_id: str, version: str | None = None) -> RegisteredAgent:
        candidates = [
            registered
            for (registered_id, _), registered in self._agents.items()
            if registered_id == agent_id and (version is None or registered.manifest.version == version)
        ]
        if not candidates:
            raise NotFoundError(f"agent not found: {agent_id}")
        candidates.sort(key=lambda item: _version_key(item.manifest.version), reverse=True)
        return candidates[0]

    def list_manifests(self) -> list[dict[str, Any]]:
        manifests = sorted(
            self._agents.values(),
            key=lambda item: (item.manifest.agent_id, _version_key(item.manifest.version)),
        )
        return [registered.manifest.model_dump(mode="json") for registered in manifests]

    def unregister(self, agent_id: str, version: str) -> None:
        key = (agent_id, version)
        if key not in self._agents:
            raise NotFoundError(f"agent not found: {agent_id}@{version}")
        del self._agents[key]

    def __len__(self) -> int:
        return len(self._agents)


class ManifestLoader:
    """Load manifests from JSON/YAML files without importing plugin code."""

    def load_file(self, path: str | Path) -> AgentManifest:
        source = Path(path)
        text = source.read_text(encoding="utf-8")
        if source.suffix.lower() in {".yaml", ".yml"}:
            import yaml

            data = yaml.safe_load(text)
        else:
            data = json.loads(text)
        try:
            return AgentManifest.model_validate(data)
        except Exception as exc:  # pydantic ValidationError is not a ValueError subclass in v2
            raise ValidationFailure(f"invalid agent manifest {source}: {exc}") from exc

    def load_directory(self, directory: str | Path) -> Iterable[AgentManifest]:
        root = Path(directory)
        if not root.is_dir():
            raise NotFoundError(f"manifest directory not found: {root}")
        for path in sorted(root.glob("*.json")) + sorted(root.glob("*.yaml")):
            yield self.load_file(path)
