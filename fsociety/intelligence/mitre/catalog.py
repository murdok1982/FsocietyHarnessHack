"""Versioned MITRE ATT&CK catalogue and defensive coverage analytics.

The repository does not bundle a full ATT&CK dataset. Operators import an
official, versioned export. Unknown technique ids are reported, never guessed.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping

from fsociety.shared.canonical import canonical_json, sha256_bytes


@dataclass(frozen=True, slots=True)
class Tactic:
    tactic_id: str
    name: str
    shortname: str


@dataclass(frozen=True, slots=True)
class Technique:
    technique_id: str
    name: str
    tactics: tuple[str, ...]
    description: str = ""
    platforms: tuple[str, ...] = ()
    detection: str = ""

    def __post_init__(self) -> None:
        if not self.technique_id.startswith("T"):
            raise ValueError(f"invalid ATT&CK technique id: {self.technique_id}")
        if not self.name.strip():
            raise ValueError("technique name is required")


@dataclass(frozen=True, slots=True)
class CoverageReport:
    catalog_version: str
    covered: tuple[str, ...]
    missing: tuple[str, ...]
    unknown: tuple[str, ...]
    tactic_coverage: Mapping[str, float]
    coverage_ratio: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "catalog_version": self.catalog_version,
            "covered": list(self.covered),
            "missing": list(self.missing),
            "unknown": list(self.unknown),
            "tactic_coverage": dict(self.tactic_coverage),
            "coverage_ratio": self.coverage_ratio,
        }


class MitreCatalog:
    def __init__(
        self,
        *,
        version: str,
        tactics: Iterable[Tactic],
        techniques: Iterable[Technique],
    ) -> None:
        self.version = version
        self.tactics = {tactic.shortname: tactic for tactic in tactics}
        self.techniques = {technique.technique_id: technique for technique in techniques}
        if not self.techniques:
            raise ValueError("catalogue must contain at least one technique")
        for technique in self.techniques.values():
            for tactic in technique.tactics:
                if tactic not in self.tactics:
                    raise ValueError(
                        f"technique {technique.technique_id} references unknown tactic {tactic}"
                    )

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "MitreCatalog":
        version = str(data.get("version", "unknown"))
        tactics = [
            Tactic(
                tactic_id=str(item["id"]),
                name=str(item["name"]),
                shortname=str(item["shortname"]),
            )
            for item in data.get("tactics", [])
        ]
        techniques = [
            Technique(
                technique_id=str(item["id"]),
                name=str(item["name"]),
                tactics=tuple(str(value) for value in item.get("tactics", [])),
                description=str(item.get("description", "")),
                platforms=tuple(str(value) for value in item.get("platforms", [])),
                detection=str(item.get("detection", "")),
            )
            for item in data.get("techniques", [])
        ]
        return cls(version=version, tactics=tactics, techniques=techniques)

    @classmethod
    def from_file(cls, path: str | Path) -> "MitreCatalog":
        return cls.from_dict(json.loads(Path(path).read_text(encoding="utf-8")))

    def fingerprint(self) -> str:
        return sha256_bytes(
            canonical_json(
                {
                    "version": self.version,
                    "tactics": [
                        {"id": item.tactic_id, "name": item.name, "shortname": item.shortname}
                        for item in sorted(self.tactics.values(), key=lambda item: item.tactic_id)
                    ],
                    "techniques": [
                        {
                            "id": item.technique_id,
                            "name": item.name,
                            "tactics": list(item.tactics),
                            "platforms": list(item.platforms),
                        }
                        for item in sorted(self.techniques.values(), key=lambda item: item.technique_id)
                    ],
                }
            )
        )

    def technique(self, technique_id: str) -> Technique:
        try:
            return self.techniques[technique_id]
        except KeyError as exc:
            raise KeyError(f"unknown ATT&CK technique: {technique_id}") from exc

    def by_tactic(self, tactic: str) -> list[Technique]:
        return sorted(
            [
                technique
                for technique in self.techniques.values()
                if tactic in technique.tactics
            ],
            key=lambda item: item.technique_id,
        )


class CoverageAnalyzer:
    def __init__(self, catalog: MitreCatalog) -> None:
        self.catalog = catalog

    def analyze(self, technique_ids: Iterable[str]) -> CoverageReport:
        requested = tuple(dict.fromkeys(str(item) for item in technique_ids))
        covered: list[str] = []
        unknown: list[str] = []
        for technique_id in requested:
            if technique_id in self.catalog.techniques:
                covered.append(technique_id)
            else:
                unknown.append(technique_id)
        missing = sorted(set(self.catalog.techniques) - set(covered))
        tactic_totals: dict[str, int] = {}
        tactic_covered: dict[str, int] = {}
        for technique in self.catalog.techniques.values():
            for tactic in technique.tactics:
                tactic_totals[tactic] = tactic_totals.get(tactic, 0) + 1
                if technique.technique_id in covered:
                    tactic_covered[tactic] = tactic_covered.get(tactic, 0) + 1
        tactic_coverage = {
            tactic: (tactic_covered.get(tactic, 0) / total)
            for tactic, total in sorted(tactic_totals.items())
        }
        ratio = len(covered) / len(self.catalog.techniques) if self.catalog.techniques else 0.0
        return CoverageReport(
            catalog_version=self.catalog.version,
            covered=tuple(sorted(covered)),
            missing=tuple(missing),
            unknown=tuple(sorted(unknown)),
            tactic_coverage=tactic_coverage,
            coverage_ratio=ratio,
        )


__all__ = [
    "CoverageAnalyzer",
    "CoverageReport",
    "MitreCatalog",
    "Tactic",
    "Technique",
]
