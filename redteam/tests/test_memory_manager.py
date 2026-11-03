from __future__ import annotations

from pathlib import Path

from redteam.core.memory_manager import HashingEmbeddingBackend, MemoryManager


def test_hashing_backend_retrieves_related_record(tmp_path: Path) -> None:
    manager = MemoryManager(tmp_path / "memory.json")
    manager.remember("finding", "Open SSH service on port 22", {"target": "lab"})
    manager.remember("finding", "Missing HSTS header on HTTPS", {"target": "lab"})
    manager.remember("tactic", "Phishing simulation requires written approval", {})

    results = manager.recall("SSH service exposed", top_k=1)

    assert len(results) == 1
    assert "SSH" in results[0].text


def test_memory_persists_and_reloads(tmp_path: Path) -> None:
    path = tmp_path / "memory.json"
    first = MemoryManager(path)
    record = first.remember("mission_result", "nmap found port 443 open", {"port": 443})
    first.persist()

    second = MemoryManager(path)
    results = second.recall("port 443", top_k=1)

    assert results
    assert results[0].record_id == record.record_id
    assert results[0].metadata["port"] == 443


def test_hashing_backend_is_deterministic() -> None:
    backend = HashingEmbeddingBackend(dimensions=256)
    left = backend._embed("alpha beta gamma")
    right = backend._embed("alpha beta gamma")
    assert left == right
