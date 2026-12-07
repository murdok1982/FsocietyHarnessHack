from __future__ import annotations

from fsociety.memory.hybrid import HybridMemoryStore, MemoryNamespace


def test_lexical_and_hybrid_retrieval(tmp_path) -> None:
    store = HybridMemoryStore(tmp_path / "memory.db")
    store.add(
        tenant_id="t1",
        engagement_id="e1",
        namespace=MemoryNamespace.INTELLIGENCE,
        kind="finding",
        text="OpenSSH service exposed on port 22 with weak configuration",
    )
    store.add(
        tenant_id="t1",
        engagement_id="e1",
        namespace=MemoryNamespace.INTELLIGENCE,
        kind="finding",
        text="Missing HSTS header on the public web endpoint",
    )
    hits = store.search(
        "SSH port", tenant_id="t1", engagement_id="e1", top_k=2
    )
    assert hits
    assert "SSH" in hits[0].record.text
    assert hits[0].lexical_score > 0


def test_tenant_and_namespace_isolation(tmp_path) -> None:
    store = HybridMemoryStore(tmp_path / "memory.db")
    store.add(
        tenant_id="t1", engagement_id="e1", namespace="mission", kind="x", text="alpha secret"
    )
    store.add(
        tenant_id="t2", engagement_id="e2", namespace="mission", kind="x", text="alpha other"
    )
    store.add(
        tenant_id="t1", engagement_id="e1", namespace="knowledge", kind="x", text="alpha knowledge"
    )
    hits = store.search(
        "alpha",
        tenant_id="t1",
        engagement_id="e1",
        namespaces=[MemoryNamespace.MISSION],
    )
    assert len(hits) == 1
    assert hits[0].record.engagement_id == "e1"
    assert hits[0].record.namespace is MemoryNamespace.MISSION


def test_delete_removes_from_fts(tmp_path) -> None:
    store = HybridMemoryStore(tmp_path / "memory.db")
    record = store.add(
        tenant_id="t", engagement_id="e", namespace="mission", kind="x", text="unique-token"
    )
    assert store.search("unique-token", tenant_id="t", engagement_id="e")
    assert store.delete(record.memory_id, tenant_id="t", engagement_id="e")
    assert store.search("unique-token", tenant_id="t", engagement_id="e") == []
    assert store.delete(record.memory_id, tenant_id="t", engagement_id="e") is False


def test_invalid_query_does_not_crash(tmp_path) -> None:
    store = HybridMemoryStore(tmp_path / "memory.db")
    store.add(
        tenant_id="t", engagement_id="e", namespace="mission", kind="x", text="hello"
    )
    assert store.search('" OR (', tenant_id="t", engagement_id="e") == []


def test_empty_store_returns_empty(tmp_path) -> None:
    store = HybridMemoryStore(tmp_path / "memory.db")
    assert store.search("anything", tenant_id="t", engagement_id="e") == []
