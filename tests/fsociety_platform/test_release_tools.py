from __future__ import annotations

import json
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def test_sbom_generation(tmp_path: Path) -> None:
    output = tmp_path / "sbom.json"
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "generate_sbom.py"), "--output", str(output)],
        capture_output=True,
        text=True,
        check=True,
    )
    assert "SBOM written" in result.stdout
    payload = json.loads(output.read_text())
    assert payload["bomFormat"] == "CycloneDX"
    assert payload["metadata"]["component"]["name"] == "fsociety-harness-hack"
    assert any(item["name"] == "httpx" for item in payload["components"])


def _run_check(tmp_path: Path, wheel_entries: list[str]) -> subprocess.CompletedProcess:
    licenses = tmp_path / "licenses"
    licenses.mkdir()
    (licenses / "mit.LICENSE").write_text("MIT License", encoding="utf-8")
    (licenses / "wb.LICENSE").write_text(
        "WorkBuddy IS NOT INTENDED FOR USE WITHIN THE EUROPEAN UNION.", encoding="utf-8"
    )
    dist = tmp_path / "dist"
    dist.mkdir()
    wheel = dist / "test-0.0.0-py3-none-any.whl"
    with zipfile.ZipFile(wheel, "w") as archive:
        for name in wheel_entries:
            archive.writestr(name, "x")
    return subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "check_licenses.py"),
            "--licenses",
            str(licenses),
            "--dist",
            str(dist),
            "--json",
        ],
        capture_output=True,
        text=True,
    )


def test_license_guard_blocks_restricted_runtime(tmp_path: Path) -> None:
    result = _run_check(tmp_path, ["third_party/wb_runner/runtime.py"])
    assert result.returncode == 1
    payload = json.loads(result.stdout)
    assert payload["status"] == "blocked"


def test_license_guard_allows_apache_adapter(tmp_path: Path) -> None:
    result = _run_check(tmp_path, ["harness2/benchmarks/workbuddy.py"])
    assert result.returncode == 0
    payload = json.loads(result.stdout)
    assert payload["status"] == "ok"
    assert payload["restricted_license_files"]
