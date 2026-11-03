"""CLI para firmar y verificar YAML de alcance autorizado.

Uso:
    export REDTEAM_SCOPE_SECRET="secreto-largo-y-aleatorio"
    python -m redteam.scope_cli sign redteam/authorized_scope.yaml
    python -m redteam.scope_cli verify redteam/authorized_scope.yaml

La firma es HMAC-SHA256 sobre engagement + authorized_until + targets. No
sustituye a un contrato firmado: es un control técnico para evitar que se
edite el alcance después de autorizarlo.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from redteam.core.guardrails import ScopePolicy, ScopeViolation, sign_scope_file


def _secret_from_env(name: str) -> str:
    secret = os.environ.get(name, "")
    if not secret:
        raise SystemExit(
            f"Falta la variable de entorno {name}. Define un secreto largo y aleatorio."
        )
    return secret


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Firma/verifica alcance autorizado")
    subparsers = parser.add_subparsers(dest="command", required=True)

    sign_parser = subparsers.add_parser("sign", help="Firma un YAML de alcance")
    sign_parser.add_argument("path", type=Path)
    sign_parser.add_argument("--output", type=Path, default=None)
    sign_parser.add_argument("--secret-env", default="REDTEAM_SCOPE_SECRET")

    verify_parser = subparsers.add_parser("verify", help="Verifica la firma de un YAML")
    verify_parser.add_argument("path", type=Path)
    verify_parser.add_argument("--secret-env", default="REDTEAM_SCOPE_SECRET")

    args = parser.parse_args(argv)
    secret = _secret_from_env(args.secret_env)

    try:
        if args.command == "sign":
            destination = sign_scope_file(args.path, secret, output_path=args.output)
            print(f"Alcance firmado: {destination}")
            return 0
        policy = ScopePolicy.from_yaml(
            args.path, secret=secret, require_signature=True
        )
    except (OSError, ValueError, ScopeViolation) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    print(
        f"Firma válida para '{policy.engagement}' "
        f"(targets={len(policy.targets)}, hasta {policy.authorized_until.isoformat()})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
