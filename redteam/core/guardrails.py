"""Políticas de seguridad y restricción de alcance.

Ningún skill de este paquete debe tocar red ni filesystem de terceros sin
pasar primero por `enforce_scope`. El alcance autorizado se declara en un
YAML (ver `authorized_scope.example.yaml`) con:

    engagement: "nombre del engagement/pentest autorizado"
    authorized_until: "2026-12-31"   # fecha ISO; expirado = bloqueado
    targets:
      - "example.com"
      - "192.0.2.0/24"

`check_target` valida que un host/dominio/IP esté dentro de `targets` y que
la fecha actual no supere `authorized_until`. `enforce_scope` es un decorador
para aplicar esa comprobación a cualquier función de skill que reciba un
parámetro `target`.
"""

from __future__ import annotations

import functools
import hashlib
import hmac
import ipaddress
import json
from dataclasses import dataclass
from datetime import date, datetime
from pathlib import Path
from typing import Any, Callable, TypeVar

import yaml

F = TypeVar("F", bound=Callable[..., Any])


class ScopeViolation(RuntimeError):
    """Se lanza cuando una operación pretende actuar fuera del alcance autorizado."""


@dataclass(slots=True)
class ScopePolicy:
    engagement: str
    authorized_until: date
    targets: tuple[str, ...]
    signature: str | None = None

    @classmethod
    def from_yaml(
        cls,
        path: str | Path,
        *,
        secret: str | None = None,
        require_signature: bool = False,
    ) -> "ScopePolicy":
        """Carga el alcance y, si procede, verifica su firma HMAC-SHA256.

        ``require_signature=False`` mantiene compatibilidad con alcances de
        laboratorio sin firmar. En modo live debe usarse ``True``.
        """
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
        policy = cls.from_dict(data, source=str(path))
        if require_signature and not policy.signature:
            raise ScopeViolation(f"{path}: el alcance no está firmado")
        if policy.signature:
            if not secret:
                raise ScopeViolation(
                    f"{path}: el alcance está firmado pero falta el secreto "
                    "(REDTEAM_SCOPE_SECRET)"
                )
            policy.verify_or_raise(secret, source=str(path))
        return policy

    @classmethod
    def from_dict(cls, data: Any, *, source: str = "<dict>") -> "ScopePolicy":
        if not isinstance(data, dict):
            raise ValueError(f"YAML de alcance inválido: {source}")
        try:
            engagement = str(data["engagement"])
            authorized_until = _parse_date(data["authorized_until"])
            targets = tuple(str(target).strip() for target in data["targets"])
        except KeyError as exc:
            raise ValueError(f"falta la clave obligatoria {exc} en {source}") from exc
        if not targets:
            raise ValueError(f"{source}: 'targets' no puede estar vacío")
        signature = str(data.get("signature", "")).strip() or None
        return cls(
            engagement=engagement,
            authorized_until=authorized_until,
            targets=targets,
            signature=signature,
        )

    @property
    def signed(self) -> bool:
        return bool(self.signature)

    def canonical_payload(self) -> str:
        """Representación estable que se firma (sin el propio campo signature)."""
        return json.dumps(
            {
                "engagement": self.engagement,
                "authorized_until": self.authorized_until.isoformat(),
                "targets": list(self.targets),
            },
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        )

    def sign(self, secret: str) -> str:
        if not secret:
            raise ValueError("el secreto de firma no puede estar vacío")
        return hmac.new(
            secret.encode("utf-8"),
            self.canonical_payload().encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()

    def verify_signature(self, secret: str) -> bool:
        if not self.signature or not secret:
            return False
        return hmac.compare_digest(self.signature, self.sign(secret))

    def verify_or_raise(self, secret: str, *, source: str = "<scope>") -> None:
        if not self.verify_signature(secret):
            raise ScopeViolation(f"{source}: firma de alcance inválida")

    def is_expired(self, *, today: date | None = None) -> bool:
        return (today or date.today()) > self.authorized_until

    def covers(self, target: str) -> bool:
        target = target.strip().lower()
        for entry in self.targets:
            entry_norm = entry.strip().lower()
            if _is_cidr(entry_norm):
                if _ip_in_cidr(target, entry_norm):
                    return True
                continue
            if target == entry_norm:
                return True
            # subdominios: "api.example.com" cubierto por "example.com"
            if target.endswith("." + entry_norm):
                return True
        return False


def sign_scope_file(
    path: str | Path,
    secret: str,
    *,
    output_path: str | Path | None = None,
) -> Path:
    """Firma un YAML de alcance y lo escribe (in-place por defecto)."""
    source = Path(path)
    data = yaml.safe_load(source.read_text(encoding="utf-8"))
    policy = ScopePolicy.from_dict(data, source=str(source))
    if not isinstance(data, dict):
        raise ValueError(f"YAML de alcance inválido: {source}")
    data["signature"] = policy.sign(secret)
    destination = Path(output_path) if output_path else source
    destination.write_text(
        yaml.safe_dump(data, sort_keys=False, allow_unicode=True),
        encoding="utf-8",
    )
    return destination


def _parse_date(value: Any) -> date:
    if isinstance(value, date):
        return value
    return datetime.strptime(str(value), "%Y-%m-%d").date()


def _is_cidr(value: str) -> bool:
    """Return True for a valid IPv4/IPv6 network in CIDR notation."""
    if "/" not in value:
        return False
    try:
        ipaddress.ip_network(value, strict=False)
    except ValueError:
        return False
    return True


def _ip_in_cidr(ip_str: str, cidr: str) -> bool:
    try:
        network = ipaddress.ip_network(cidr, strict=False)
        return ipaddress.ip_address(ip_str) in network
    except ValueError:
        return False


def check_target(policy: ScopePolicy, target: str) -> None:
    """Lanza `ScopeViolation` si `target` no está autorizado o el engagement caducó."""
    if policy.is_expired():
        raise ScopeViolation(
            f"engagement '{policy.engagement}' caducado el {policy.authorized_until.isoformat()}"
        )
    if not policy.covers(target):
        raise ScopeViolation(
            f"target '{target}' fuera de alcance autorizado para '{policy.engagement}'"
        )


class HarnessGuardrails:
    """Envoltorio de alcance para demos locales y misiones API.

    Puede construirse desde una allowlist explícita o desde un
    :class:`ScopePolicy` cargado de YAML. No habilita ninguna acción ofensiva:
    solo decide si un target está autorizado.
    """

    def __init__(
        self,
        allowed_scopes: list[str] | tuple[str, ...] | None = None,
        *,
        policy: ScopePolicy | None = None,
        engagement: str = "lab-simulation",
        authorized_until: date | None = None,
    ) -> None:
        if policy is not None:
            self.policy = policy
        else:
            if not allowed_scopes:
                raise ValueError("allowed_scopes no puede estar vacío")
            self.policy = ScopePolicy(
                engagement=engagement,
                authorized_until=authorized_until or date(2099, 12, 31),
                targets=tuple(str(scope).strip() for scope in allowed_scopes),
            )
        self.engagement = self.policy.engagement
        self.allowed_scopes = self.policy.targets

    @classmethod
    def from_yaml(
        cls,
        path: str | Path,
        *,
        secret: str | None = None,
        require_signature: bool = False,
    ) -> "HarnessGuardrails":
        return cls(
            policy=ScopePolicy.from_yaml(
                path, secret=secret, require_signature=require_signature
            )
        )

    @property
    def signed(self) -> bool:
        return self.policy.signed

    def validate_target(self, target: str) -> bool:
        """Devuelve ``True`` solo si ``target`` cae dentro del alcance."""
        try:
            check_target(self.policy, target)
        except ScopeViolation:
            return False
        return True

    def require_target(self, target: str) -> None:
        """Lanza :class:`ScopeViolation` si ``target`` no está autorizado."""
        check_target(self.policy, target)


def enforce_scope(policy: ScopePolicy, *, target_kwarg: str = "target") -> Callable[[F], F]:
    """Decorador: valida `target_kwarg` contra `policy` antes de ejecutar la función.

    Funciona tanto con funciones síncronas como corrutinas `async def`.
    """

    def decorator(func: F) -> F:
        import asyncio

        if asyncio.iscoroutinefunction(func):

            @functools.wraps(func)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                target = kwargs.get(target_kwarg)
                if target is None:
                    raise ScopeViolation(
                        f"{func.__name__}: falta el argumento '{target_kwarg}' para validar alcance"
                    )
                check_target(policy, target)
                return await func(*args, **kwargs)

            return async_wrapper  # type: ignore[return-value]

        @functools.wraps(func)
        def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
            target = kwargs.get(target_kwarg)
            if target is None:
                raise ScopeViolation(
                    f"{func.__name__}: falta el argumento '{target_kwarg}' para validar alcance"
                )
            check_target(policy, target)
            return func(*args, **kwargs)

        return sync_wrapper  # type: ignore[return-value]

    return decorator
