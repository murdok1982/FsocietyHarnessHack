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
import ipaddress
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

    @classmethod
    def from_yaml(cls, path: str | Path) -> "ScopePolicy":
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError(f"YAML de alcance inválido: {path}")
        try:
            engagement = str(data["engagement"])
            authorized_until = _parse_date(data["authorized_until"])
            targets = tuple(str(t).strip() for t in data["targets"])
        except KeyError as exc:
            raise ValueError(f"falta la clave obligatoria {exc} en {path}") from exc
        if not targets:
            raise ValueError(f"{path}: 'targets' no puede estar vacío")
        return cls(engagement=engagement, authorized_until=authorized_until, targets=targets)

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


def _parse_date(value: Any) -> date:
    if isinstance(value, date):
        return value
    return datetime.strptime(str(value), "%Y-%m-%d").date()


def _is_cidr(value: str) -> bool:
    return "/" in value and all(part.replace(".", "").isdigit() for part in value.split("/")[:1])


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
    """Allowlist de laboratorio para la kill chain simulada.

    Es un envoltorio mínimo sobre :class:`ScopePolicy` pensado para demos
    locales: no sustituye a un alcance firmado en un engagement real. Solo
    autoriza los hosts/CIDR de ``allowed_scopes`` y nunca habilita acciones
    ofensivas reales por sí mismo.
    """

    def __init__(
        self,
        allowed_scopes: list[str] | tuple[str, ...],
        *,
        engagement: str = "lab-simulation",
        authorized_until: date | None = None,
    ) -> None:
        if not allowed_scopes:
            raise ValueError("allowed_scopes no puede estar vacío")
        self.engagement = engagement
        self.allowed_scopes = tuple(str(scope).strip() for scope in allowed_scopes)
        self.policy = ScopePolicy(
            engagement=engagement,
            authorized_until=authorized_until or date(2099, 12, 31),
            targets=self.allowed_scopes,
        )

    def validate_target(self, target: str) -> bool:
        """Devuelve ``True`` solo si ``target`` cae dentro de la allowlist."""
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
