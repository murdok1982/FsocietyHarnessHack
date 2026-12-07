"""Operator CLI for the local-first platform."""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import timedelta
from pathlib import Path
from typing import Any

import yaml

from fsociety.config import PlatformSettings
from fsociety.infrastructure.persistence.event_store import EventStore
from fsociety.infrastructure.persistence.evidence_store import EvidenceStore
from fsociety.infrastructure.persistence.sqlite import SqliteDatabase
from fsociety.security.authorization.audit import SqliteAuditLog
from fsociety.security.authorization.engine import AuthorizationPolicyEngine
from fsociety.security.authorization.models import Operation
from fsociety.security.authorization.signing import SigningKey, load_signed_document


def _settings(args: argparse.Namespace) -> PlatformSettings:
    settings = PlatformSettings.from_env()
    settings.ensure_directories()
    return settings


def _signing_key(settings: PlatformSettings) -> SigningKey:
    secret = settings.authorization_secret or os.environ.get("FSOCIETY_AUTHORIZATION_SECRET", "")
    if not secret:
        raise SystemExit(
            "FSOCIETY_AUTHORIZATION_SECRET is required (>=32 bytes). "
            "Generate one with: python -c 'import secrets; print(secrets.token_urlsafe(48))'"
        )
    return SigningKey.from_text(secret, key_id=settings.authorization_key_id)


def cmd_init_db(args: argparse.Namespace) -> int:
    settings = _settings(args)
    EventStore(settings.event_db_path)
    EvidenceStore(settings.evidence_db_path)
    SqliteAuditLog(SqliteDatabase(settings.audit_db_path))
    print(json.dumps({"status": "ok", "settings": settings.redacted()}, indent=2))
    return 0


def cmd_issue_scope(args: argparse.Namespace) -> int:
    settings = _settings(args)
    key = _signing_key(settings)
    audit = SqliteAuditLog(SqliteDatabase(settings.audit_db_path))
    engine = AuthorizationPolicyEngine(signing_key=key, audit_log=audit)
    operations = [Operation(value) for value in args.operation]
    targets = list(args.target)
    if args.targets_file:
        raw = yaml.safe_load(Path(args.targets_file).read_text(encoding="utf-8"))
        targets.extend(str(item) for item in raw)
    if not targets:
        raise SystemExit("at least one --target or --targets-file is required")
    document = engine.issue_document(
        tenant_id=args.tenant,
        engagement_id=args.engagement,
        issuer=args.issuer,
        operations=operations,
        targets=targets,
        duration=timedelta(hours=args.hours),
        allowed_agents=args.agent,
        allowed_ports=[int(port) for port in args.port],
        include_subdomains=not args.no_subdomains,
    )
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(
        yaml.safe_dump(document.to_public_dict(), sort_keys=False, allow_unicode=True),
        encoding="utf-8",
    )
    os.chmod(output, 0o600)
    print(
        json.dumps(
            {
                "status": "signed",
                "path": str(output),
                "document_id": document.doc_id,
                "document_digest": document.digest(),
                "expires_at": document.expires_at.isoformat(),
            },
            indent=2,
        )
    )
    return 0


def cmd_verify_scope(args: argparse.Namespace) -> int:
    settings = _settings(args)
    key = _signing_key(settings)
    data = yaml.safe_load(Path(args.path).read_text(encoding="utf-8"))
    document = load_signed_document(data, key)
    print(
        json.dumps(
            {
                "status": "valid",
                "document_id": document.doc_id,
                "engagement_id": document.engagement_id,
                "tenant_id": document.tenant_id,
                "expires_at": document.expires_at.isoformat(),
                "digest": document.digest(),
            },
            indent=2,
        )
    )
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    settings = _settings(args)
    event_store = EventStore(settings.event_db_path)
    evidence_store = EvidenceStore(settings.evidence_db_path)
    audit = SqliteAuditLog(SqliteDatabase(settings.audit_db_path))
    payload: dict[str, Any] = {
        "environment": settings.environment.value,
        "events": event_store.count(),
        "event_chain_valid": event_store.verify_chain(),
        "evidence": len(evidence_store.list_evidence(limit=5000)),
        "audit_chain_valid": audit.verify_chain(),
        "dead_letters": len(event_store.list_dead_letters(limit=1000)),
    }
    print(json.dumps(payload, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Fsociety platform operator CLI")
    subparsers = parser.add_subparsers(dest="command", required=True)

    init = subparsers.add_parser("init-db", help="create durable stores")
    init.set_defaults(func=cmd_init_db)

    issue = subparsers.add_parser("issue-scope", help="issue a signed authorization document")
    issue.add_argument("--tenant", required=True)
    issue.add_argument("--engagement", required=True)
    issue.add_argument("--issuer", default="operator")
    issue.add_argument("--target", action="append", default=[])
    issue.add_argument("--targets-file")
    issue.add_argument(
        "--operation",
        action="append",
        default=[],
        choices=[operation.value for operation in Operation],
    )
    issue.add_argument("--agent", action="append", default=[])
    issue.add_argument("--port", action="append", default=["443", "80"])
    issue.add_argument("--hours", type=int, default=24)
    issue.add_argument("--no-subdomains", action="store_true")
    issue.add_argument("--output", default="data/authorization.yaml")
    issue.set_defaults(func=cmd_issue_scope)

    verify = subparsers.add_parser("verify-scope", help="verify a signed authorization document")
    verify.add_argument("path")
    verify.set_defaults(func=cmd_verify_scope)

    status = subparsers.add_parser("status", help="show store health and chain validity")
    status.set_defaults(func=cmd_status)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "issue-scope" and not args.operation:
        args.operation = [Operation.PASSIVE_OSINT.value, Operation.HTTP_REQUEST.value]
    try:
        return int(args.func(args))
    except SystemExit:
        raise
    except Exception as exc:  # noqa: BLE001 - CLI boundary
        print(f"error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
