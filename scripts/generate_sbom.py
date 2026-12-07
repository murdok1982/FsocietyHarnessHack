#!/usr/bin/env python3
"""Generate a CycloneDX-style SBOM without external tooling.

This is intentionally a small, auditable script. It lists installed Python
distributions and flags the project component. Use a full SBOM tool (Syft,
cyclonedx-py) in a regulated release pipeline if you need file-level details.
"""

from __future__ import annotations

import argparse
import importlib.metadata
import json
import platform
from datetime import datetime, timezone
from pathlib import Path


def _license(dist: importlib.metadata.Distribution) -> str:
    metadata = dist.metadata
    value = metadata.get("License")
    if value and value.strip() and value.strip() != "UNKNOWN":
        return value.strip()
    classifiers = metadata.get_all("Classifier") or []
    for classifier in classifiers:
        if classifier.startswith("License ::"):
            return classifier.split(" :: ")[-1]
    return "UNKNOWN"


def collect_components() -> list[dict[str, str]]:
    components: dict[tuple[str, str], dict[str, str]] = {}
    for dist in importlib.metadata.distributions():
        name = dist.metadata.get("Name")
        version = dist.version
        if not name or not version:
            continue
        key = (name.lower(), version)
        components[key] = {
            "type": "library",
            "name": name,
            "version": version,
            "license": _license(dist),
        }
    return [components[key] for key in sorted(components)]


def build_sbom(components: list[dict[str, str]] | None = None) -> dict:
    components = components if components is not None else collect_components()
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tools": [{"name": "fsociety-sbom", "version": "0.4.0"}],
            "component": {
                "type": "application",
                "name": "fsociety-harness-hack",
                "version": "0.4.0",
            },
            "properties": [
                {"name": "python.version", "value": platform.python_version()},
                {"name": "platform.system", "value": platform.system()},
            ],
        },
        "components": components,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate a local SBOM")
    parser.add_argument("--output", default="sbom.json")
    args = parser.parse_args(argv)
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(
        json.dumps(build_sbom(), indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(f"SBOM written to {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
