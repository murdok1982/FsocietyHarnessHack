"""Memoria a largo plazo de hallazgos y resultados de misiones.

Backends disponibles:

- ``HashingEmbeddingBackend`` (por defecto): embeddings dispersos deterministas
  calculados con hashing de palabras y n-gramas, similitud coseno y persistencia
  JSON. No requiere red ni modelos externos.
- ``_KeywordBackend``: backend léxico legado, conservado por compatibilidad.
- ``ChromaVectorBackend``: backend opcional sobre ChromaDB. Requiere
  ``pip install 'redteam[chroma]'`` y, si no se pasa ``embedding_function``,
  usa el embedding por defecto de Chroma (puede descargar un modelo).

Ninguno de estos backends ejecuta acciones ofensivas: solo indexan y recuperan
texto.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import tempfile
import threading
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Protocol
from uuid import uuid4

_PERSIST_LOCK = threading.RLock()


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
    def all(self) -> list[MemoryRecord]: ...


_WORD_RE = re.compile(r"\w+", re.UNICODE)


class HashingEmbeddingBackend:
    """Embeddings dispersos por hashing, con similitud coseno.

    Convierte el texto en tokens (palabras y n-gramas de palabras), proyecta
    cada token a un vector de ``dimensions`` componentes mediante BLAKE2b y
    normaliza el resultado. Es determinista, offline y suficiente para buscar
    hallazgos por similitud léxica/semántica básica.
    """

    def __init__(self, *, dimensions: int = 1024, max_ngram: int = 2) -> None:
        if dimensions < 8:
            raise ValueError("dimensions debe ser >= 8")
        if max_ngram < 1:
            raise ValueError("max_ngram debe ser >= 1")
        self.dimensions = dimensions
        self.max_ngram = max_ngram
        self._records: list[MemoryRecord] = []
        self._vectors: list[dict[int, float]] = []

    def _tokens(self, text: str) -> list[str]:
        words = _WORD_RE.findall(text.lower())
        tokens = list(words)
        for n in range(2, self.max_ngram + 1):
            tokens.extend(" ".join(words[i : i + n]) for i in range(len(words) - n + 1))
        return tokens

    def _embed(self, text: str) -> dict[int, float]:
        vector: dict[int, float] = {}
        for token in self._tokens(text):
            digest = hashlib.blake2b(token.encode("utf-8"), digest_size=8).digest()
            index = int.from_bytes(digest[:4], "big") % self.dimensions
            sign = 1.0 if digest[4] & 1 else -1.0
            vector[index] = vector.get(index, 0.0) + sign
        norm = math.sqrt(sum(value * value for value in vector.values()))
        if norm == 0.0:
            return {}
        return {index: value / norm for index, value in vector.items()}

    @staticmethod
    def _cosine(left: dict[int, float], right: dict[int, float]) -> float:
        if len(left) > len(right):
            left, right = right, left
        return sum(value * right.get(index, 0.0) for index, value in left.items())

    def add(self, record: MemoryRecord) -> None:
        self._records.append(record)
        self._vectors.append(self._embed(record.text))

    def query(self, text: str, top_k: int) -> list[MemoryRecord]:
        if top_k <= 0 or not self._records:
            return []
        query_vector = self._embed(text)
        if not query_vector:
            return []
        scored = [
            (self._cosine(query_vector, vector), index)
            for index, vector in enumerate(self._vectors)
        ]
        scored = [(score, index) for score, index in scored if score > 0.0]
        scored.sort(key=lambda pair: pair[0], reverse=True)
        return [self._records[index] for _, index in scored[:top_k]]

    def all(self) -> list[MemoryRecord]:
        return list(self._records)


class _KeywordBackend:
    """Backend léxico legado: coincidencia de palabras clave, sin dependencias."""

    def __init__(self) -> None:
        self._records: list[MemoryRecord] = []

    def add(self, record: MemoryRecord) -> None:
        self._records.append(record)

    def query(self, text: str, top_k: int) -> list[MemoryRecord]:
        tokens = set(_WORD_RE.findall(text.lower()))
        scored: list[tuple[int, MemoryRecord]] = []
        for record in self._records:
            record_tokens = set(_WORD_RE.findall(record.text.lower()))
            score = len(tokens & record_tokens)
            if score > 0:
                scored.append((score, record))
        scored.sort(key=lambda pair: pair[0], reverse=True)
        return [record for _, record in scored[:top_k]]

    def all(self) -> list[MemoryRecord]:
        return list(self._records)


_LOCAL_BACKENDS = (HashingEmbeddingBackend, _KeywordBackend)


class MemoryManager:
    """Persiste y consulta hallazgos/tácticas a través de misiones.

    Por defecto usa ``HashingEmbeddingBackend`` y persiste a JSON en
    ``storage_path``. Pasa un ``VectorBackend`` propio (por ejemplo
    ``ChromaVectorBackend``) para búsqueda vectorial gestionada externamente.
    """

    def __init__(
        self,
        storage_path: str | Path = "redteam/vector_db/memory.json",
        backend: VectorBackend | None = None,
    ) -> None:
        self.storage_path = Path(storage_path)
        self._backend = backend or HashingEmbeddingBackend()
        self._load()

    def _load(self) -> None:
        if not isinstance(self._backend, _LOCAL_BACKENDS):
            return  # backends externos gestionan su propia persistencia
        with _PERSIST_LOCK:
            if not self.storage_path.exists():
                return
            raw = json.loads(self.storage_path.read_text(encoding="utf-8"))
        for item in raw:
            self._backend.add(MemoryRecord(**item))

    def persist(self) -> None:
        if not isinstance(self._backend, _LOCAL_BACKENDS):
            return
        payload = [asdict(record) for record in self._backend.all()]
        with _PERSIST_LOCK:
            self.storage_path.parent.mkdir(parents=True, exist_ok=True)
            handle = tempfile.NamedTemporaryFile(
                "w",
                encoding="utf-8",
                dir=self.storage_path.parent,
                prefix=self.storage_path.name + ".",
                suffix=".tmp",
                delete=False,
            )
            temporary = Path(handle.name)
            try:
                with handle:
                    json.dump(payload, handle, indent=2, ensure_ascii=False)
                    handle.flush()
                    os.fsync(handle.fileno())
                os.replace(temporary, self.storage_path)
            finally:
                if temporary.exists():
                    temporary.unlink(missing_ok=True)

    def remember(
        self, kind: str, text: str, metadata: dict[str, Any] | None = None
    ) -> MemoryRecord:
        record = MemoryRecord(
            record_id=str(uuid4()), kind=kind, text=text, metadata=metadata or {}
        )
        self._backend.add(record)
        self.persist()
        return record

    def recall(self, query: str, top_k: int = 5) -> list[MemoryRecord]:
        return self._backend.query(query, top_k)

    def all(self) -> list[MemoryRecord]:
        return self._backend.all()


class ChromaVectorBackend:
    """Backend opcional sobre ChromaDB.

    ``embedding_function`` puede ser cualquier callable compatible con Chroma
    que reciba ``list[str]`` y devuelva ``list[list[float]]``. Si se omite, se
    usa el embedding por defecto de Chroma, que puede descargar un modelo.
    """

    def __init__(
        self,
        *,
        path: str | Path = "redteam/vector_db/chroma",
        collection_name: str = "redteam_memory",
        embedding_function: Any | None = None,
    ) -> None:
        try:
            import chromadb
        except ImportError as exc:  # pragma: no cover - dependencia opcional
            raise RuntimeError(
                "ChromaDB no está instalado. Usa: pip install 'redteam[chroma]'"
            ) from exc

        self._client = chromadb.PersistentClient(path=str(path))
        kwargs: dict[str, Any] = {}
        if embedding_function is not None:
            kwargs["embedding_function"] = embedding_function
        self._collection = self._client.get_or_create_collection(
            name=collection_name, **kwargs
        )

    def add(self, record: MemoryRecord) -> None:
        self._collection.add(
            ids=[record.record_id],
            documents=[record.text],
            metadatas=[
                {
                    "kind": record.kind,
                    "created_at": record.created_at,
                    "metadata_json": json.dumps(record.metadata, ensure_ascii=False),
                }
            ],
        )

    def query(self, text: str, top_k: int) -> list[MemoryRecord]:
        if top_k <= 0:
            return []
        result = self._collection.query(query_texts=[text], n_results=top_k)
        records: list[MemoryRecord] = []
        for record_id, document, metadata in zip(
            result.get("ids", [[]])[0],
            result.get("documents", [[]])[0],
            result.get("metadatas", [[]])[0],
        ):
            records.append(
                MemoryRecord(
                    record_id=record_id,
                    kind=str(metadata.get("kind", "finding")),
                    text=document,
                    metadata=json.loads(metadata.get("metadata_json", "{}")),
                    created_at=str(metadata.get("created_at", "")),
                )
            )
        return records

    def all(self) -> list[MemoryRecord]:
        result = self._collection.get()
        records: list[MemoryRecord] = []
        for record_id, document, metadata in zip(
            result.get("ids", []),
            result.get("documents", []),
            result.get("metadatas", []),
        ):
            records.append(
                MemoryRecord(
                    record_id=record_id,
                    kind=str(metadata.get("kind", "finding")),
                    text=document,
                    metadata=json.loads(metadata.get("metadata_json", "{}")),
                    created_at=str(metadata.get("created_at", "")),
                )
            )
        return records


# Alias de compatibilidad con el nombre usado en documentación antigua.
VectorMemoryManager = MemoryManager
