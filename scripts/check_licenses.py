#!/usr/bin/env python3
"""Check third-party license files and release artifacts for restricted material.

Exits non-zero when a restricted component is found in a publishable artifact
or when a license file is unknown in strict mode. This is a guard, not legal
advice.
"""

from __future__ import annotations

import argparse
import json
import zipfile
from pathlib import Path

RESTRICTED_MARKERS = ("workbuddy", "not intended for use within the european union")
KNOWN_PREFIXES = (
    "apache",
    "mit",
    "bsd",
    "isc",
    "mpl",
    "lgpl",
    "gpl",
    "unlicense",
)


def inspect_license_files(root: Path) -> list[dict[str, str]]:
    results: list[dict[str, str]] = []
    for path in sorted(root.glob("*")):
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        lowered = text.lower()
        restricted = any(marker in lowered for marker in RESTRICTED_MARKERS)
        known = any(prefix in lowered[:500] for prefix in KNOWN_PREFIXES)
        results.append(
            {
                "file": str(path),
                "restricted": str(restricted).lower(),
                "known": str(known).lower(),
            }
        )
    return results


RESTRICTED_ARTIFACT_MARKERS = (
    "third_party/wb_runner/",
    "wb_runner/",
    "workbuddy-bench/",
    "workbuddy_bench/",
)


def inspect_wheel(path: Path) -> list[str]:
    with zipfile.ZipFile(path) as archive:
        return [
            name
            for name in archive.namelist()
            if any(marker in name.lower() for marker in RESTRICTED_ARTIFACT_MARKERS)
        ]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="License/artifact guard")
    parser.add_argument("--licenses", default="third_party/licenses")
    parser.add_argument("--dist", default="dist")
    parser.add_argument("--strict", action="store_true")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    licenses = inspect_license_files(Path(args.licenses))
    restricted = [item for item in licenses if item["restricted"] == "true"]
    unknown = [item for item in licenses if item["known"] == "false"]
    artifacts = []
    dist = Path(args.dist)
    if dist.exists():
        for wheel in dist.glob("*.whl"):
            matches = inspect_wheel(wheel)
            if matches:
                artifacts.append({"file": str(wheel), "matches": matches})
    payload = {
        "restricted_license_files": restricted,
        "unknown_license_files": unknown,
        "artifacts_with_restricted_material": artifacts,
        "status": "ok" if not artifacts else "blocked",
    }
    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print(
            f"restricted={len(restricted)} unknown={len(unknown)} "
            f"artifact_violations={len(artifacts)}"
        )
        for item in restricted:
            print(f"  restricted: {item['file']}")
        for item in artifacts:
            print(f"  artifact violation: {item['file']} -> {item['matches']}")
    if artifacts:
        return 1
    if args.strict and (restricted or unknown):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
