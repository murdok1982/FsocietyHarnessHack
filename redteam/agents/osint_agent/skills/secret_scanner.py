"""Escáner de secretos para repositorios git locales (propios del usuario).

Equivalente conceptual a gitleaks/truffleHog: recorre los ficheros versionados
(no el historial completo, por simplicidad) de un repo local y busca patrones
de credenciales comunes. Pensado para que el propio usuario audite sus
repositorios antes de hacerlos públicos o antes de un engagement, nunca para
atacar repos de terceros.
"""

from __future__ import annotations

import re
import subprocess
from dataclasses import asdict, dataclass
from pathlib import Path

PATTERNS: dict[str, re.Pattern[str]] = {
    "aws_access_key": re.compile(r"AKIA[0-9A-Z]{16}"),
    "aws_secret_key": re.compile(r"(?i)aws_secret_access_key\s*=\s*['\"][A-Za-z0-9/+=]{40}['\"]"),
    "generic_api_key": re.compile(r"(?i)(api[_-]?key|secret|token)\s*[:=]\s*['\"][A-Za-z0-9_\-]{16,}['\"]"),
    "private_key_header": re.compile(r"-----BEGIN (RSA|EC|OPENSSH|PGP) PRIVATE KEY-----"),
    "slack_token": re.compile(r"xox[baprs]-[0-9A-Za-z-]{10,}"),
    "github_token": re.compile(r"gh[pousr]_[A-Za-z0-9]{36,}"),
}


@dataclass(slots=True)
class SecretFinding:
    file: str
    line: int
    pattern_name: str
    snippet_redacted: str


def _redact(line: str, match: re.Match[str]) -> str:
    start, end = match.span()
    return line[:start] + "«REDACTADO»" + line[end:]


def _tracked_files(repo_path: Path) -> list[Path]:
    result = subprocess.run(
        ["git", "-C", str(repo_path), "ls-files"],
        capture_output=True,
        text=True,
        check=True,
    )
    return [repo_path / line for line in result.stdout.splitlines() if line.strip()]


def secret_scanner(*, repo_path: str) -> dict[str, object]:
    path = Path(repo_path)
    if not path.exists():
        raise FileNotFoundError(f"ruta no encontrada: {repo_path}")
    if not (path / ".git").exists():
        raise ValueError(f"no es un repositorio git: {repo_path}")

    findings: list[SecretFinding] = []
    for file_path in _tracked_files(path):
        if not file_path.is_file():
            continue
        try:
            text = file_path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for lineno, line in enumerate(text.splitlines(), start=1):
            for pattern_name, pattern in PATTERNS.items():
                match = pattern.search(line)
                if match:
                    findings.append(
                        SecretFinding(
                            file=str(file_path.relative_to(path)),
                            line=lineno,
                            pattern_name=pattern_name,
                            snippet_redacted=_redact(line.strip(), match),
                        )
                    )

    return {
        "repo_path": str(path),
        "findings": [asdict(finding) for finding in findings],
    }
