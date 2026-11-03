"""Memoria a largo plazo de hallazgos y resultados de misiones.

Implementación mínima sin dependencias pesadas: persiste registros en un
JSON local y ofrece una búsqueda por palabras clave sobre los campos de
texto. Si más adelante se quiere una base vectorial real (ChromaDB, etc.),
basta con implementar `VectorBackend` y pasarlo a `MemoryManager`.
"""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Protocol
from uuid import uuid4


@dataclass(slots=True)
class MemoryRecord:
    record_id: str
    kind: str  # "finding" | "mission_result" | "tactic"
    text: str
    metadata: dict[str, Any]
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class VectorBackend(Protocol):
    def add(self, record: MemoryRecord) -> None: ...
    def query(self, text: str, top_k: int) -> list[MemoryRecord]: ...


class _KeywordBackend:
    """Backend por defecto: coincidencia de palabras clave, sin dependencias externas."""

    def __init__(self) -> None:
        self._records: list[MemoryRecord] = []

    def add(self, record: MemoryRecord) -> None:
        self._records.append(record)

    def query(self, text: str, top_k: int) -> list[MemoryRecord]:
        tokens = set(re.findall(r"\w+", text.lower()))
        scored: list[tuple[int, MemoryRecord]] = []
        for record in self._records:
            record_tokens = set(re.findall(r"\w+", record.text.lower()))
            score = len(tokens & record_tokens)
            if score > 0:
                scored.append((score, record))
        scored.sort(key=lambda pair: pair[0], reverse=True)
        return [record for _, record in scored[:top_k]]

    def all(self) -> list[MemoryRecord]:
        return list(self._records)


class MemoryManager:
    """Persiste y consulta hallazgos/tácticas a través de misiones.

    Por defecto usa un backend de palabras clave y persiste a JSON en
    `storage_path`. Pasa un `VectorBackend` propio (ej. envolviendo
    ChromaDB) para búsqueda semántica real.
    """

    def __init__(
        self,
        storage_path: str | Path = "redteam/vector_db/memory.json",
        backend: VectorBackend | None = None,
    ) -> None:
        self.storage_path = Path(storage_path)
        self._backend = backend or _KeywordBackend()
        self._load()

    def _load(self) -> None:
        if not self.storage_path.exists():
            return
        if not isinstance(self._backend, _KeywordBackend):
            return  # backends externos gestionan su propia persistencia
        raw = json.loads(self.storage_path.read_text(encoding="utf-8"))
        for item in raw:
            self._backend.add(MemoryRecord(**item))

    def persist(self) -> None:
        if not isinstance(self._backend, _KeywordBackend):
            return
        self.storage_path.parent.mkdir(parents=True, exist_ok=True)
        payload = [asdict(r) for r in self._backend.all()]
        self.storage_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False))

    def remember(self, kind: str, text: str, metadata: dict[str, Any] | None = None) -> MemoryRecord:
        record = MemoryRecord(
            record_id=str(uuid4()), kind=kind, text=text, metadata=metadata or {}
        )
        self._backend.add(record)
        self.persist()
        return record

    def recall(self, query: str, top_k: int = 5) -> list[MemoryRecord]:
        return self._backend.query(query, top_k)
