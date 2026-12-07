from __future__ import annotations

import pytest

from fsociety.domain.findings import FindingState
from fsociety.infrastructure.persistence.evidence_store import (
    Ed25519Signer,
    EvidenceStore,
)
from fsociety.shared.errors import EvidenceIntegrityError


def add(store: EvidenceStore, content: bytes = b"HTTP/1.1 200 OK\nserver: nginx"):
    return store.add_evidence(
        engagement_id="engagement-1",
        mission_id="mission-1",
        kind="http_response",
        source="https://example.com",
        collection_method="gateway.get",
        content=content,
        media_type="text/plain",
        confidence=0.9,
        metadata={"target": "example.com"},
    )


def test_evidence_integrity_and_access_log(tmp_path) -> None:
    store = EvidenceStore(tmp_path / "evidence.db")
    record = add(store)
    assert store.verify(record.evidence_id)
    content = store.content(record.evidence_id, actor="analyst", purpose="review")
    assert content == b"HTTP/1.1 200 OK\nserver: nginx"
    history = store.access_history(record.evidence_id)
    assert history[-1]["action"] == "read"
    assert history[-1]["actor"] == "analyst"


def test_evidence_content_tampering_is_detected(tmp_path) -> None:
    store = EvidenceStore(tmp_path / "evidence.db")
    record = add(store)
    store.db.execute(
        "UPDATE evidence SET content = ? WHERE evidence_id = ?",
        (b"tampered", record.evidence_id),
    )
    with pytest.raises(EvidenceIntegrityError):
        store.verify(record.evidence_id)


def test_annotations_are_append_only_and_hash_chained(tmp_path) -> None:
    store = EvidenceStore(tmp_path / "evidence.db")
    record = add(store)
    first = store.annotate(record.evidence_id, author="analyst", text="confirmed header")
    second = store.annotate(record.evidence_id, author="reviewer", text="second review")
    assert second.prev_hash == first.entry_hash
    assert store.verify_annotations(record.evidence_id)
    store.db.execute(
        "UPDATE evidence_annotations SET text = 'tampered' WHERE id = ?", (first.annotation_id,)
    )
    assert not store.verify_annotations(record.evidence_id)


def test_checkpoint_sign_and_verify(tmp_path) -> None:
    store = EvidenceStore(tmp_path / "evidence.db")
    record = add(store)
    signer = Ed25519Signer.generate()
    checkpoint = store.sign_checkpoint(signer, evidence_ids=[record.evidence_id])
    assert checkpoint.algorithm == "ed25519"
    assert store.verify_checkpoint(checkpoint.checkpoint_id, signer=signer)


def test_checkpoint_detects_content_change(tmp_path) -> None:
    store = EvidenceStore(tmp_path / "evidence.db")
    record = add(store)
    signer = Ed25519Signer.generate()
    checkpoint = store.sign_checkpoint(signer, evidence_ids=[record.evidence_id])
    store.db.execute(
        "UPDATE evidence SET content = ? WHERE evidence_id = ?",
        (b"altered", record.evidence_id),
    )
    assert not store.verify_checkpoint(checkpoint.checkpoint_id, signer=signer)


def test_purge_is_tombstoned(tmp_path) -> None:
    store = EvidenceStore(tmp_path / "evidence.db")
    record = add(store)
    store.purge(record.evidence_id, actor="operator", reason="retention expired")
    purged = store.metadata(record.evidence_id)
    assert purged.tombstoned
    assert purged.content is None
    assert not store.verify(record.evidence_id)
    assert store.access_history(record.evidence_id)[-1]["action"] == "purge"


def test_manifest_is_deterministic_and_complete(tmp_path) -> None:
    store = EvidenceStore(tmp_path / "evidence.db")
    record = add(store, b"a")
    other = add(store, b"b")
    manifest = store.manifest(evidence_ids=[record.evidence_id, other.evidence_id])
    assert manifest["evidence_count"] == 2
    assert manifest["manifest_sha256"]
    assert [item["evidence"]["evidence_id"] for item in manifest["entries"]] == sorted(
        [record.evidence_id, other.evidence_id]
    )
    assert all(item["evidence"]["sha256"] for item in manifest["entries"])
