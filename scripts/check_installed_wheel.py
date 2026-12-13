#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Source-bound installed-wheel import gate for governed-receipt-verifier.

Only inspect a wheel already built by the canonical release gate. No publishing,
signing, credential access, source import fallback or network calls by this script.
The isolated pip install resolves the project's pinned runtime requirements.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import venv

PACKAGE = "governed-receipt-verifier"
MODULES = (
    "verify", "verify_estate", "estate_boundary", "estate_kernel",
    "mral_attest", "ietf_receipts", "governed_action", "quant_binding",
)
NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
VERSION_RE = re.compile(r"[0-9][A-Za-z0-9._+!-]{0,127}\Z")


def select_wheel(folder: Path, package: str, version: str) -> Path:
    if not NAME_RE.fullmatch(package) or not VERSION_RE.fullmatch(version):
        raise ValueError("INVALID_PACKAGE_IDENTITY")
    if package != PACKAGE:
        raise ValueError("PACKAGE_NOT_ADMITTED")
    wheels = sorted(folder.glob("*.whl"))
    expected_prefix = package.replace("-", "_") + "-" + version + "-"
    if len(wheels) != 1 or not wheels[0].name.startswith(expected_prefix):
        raise ValueError("WHEEL_IDENTITY_OR_COUNT_INVALID")
    if not wheels[0].is_file() or wheels[0].stat().st_size <= 0:
        raise ValueError("WHEEL_UNAVAILABLE")
    return wheels[0]


def run_checked(argv: list[str], *, cwd: Path, env: dict[str, str], reason: str) -> None:
    result = subprocess.run(argv, cwd=cwd, env=env, capture_output=True, timeout=180)
    if result.returncode != 0:
        # Never persist raw pip output, possibly containing configured index URLs.
        raise RuntimeError(reason)


def check(wheel: Path, version: str) -> dict[str, object]:
    smoke = """
import importlib
import importlib.metadata
import importlib.resources
import json
import pathlib
import sysconfig
import sys
v = importlib.metadata.version("governed-receipt-verifier")
if v != sys.argv[1]:
    raise SystemExit(11)
site = pathlib.Path(sysconfig.get_paths()["purelib"]).resolve()
names = json.loads(sys.argv[2])
for name in names:
    m = importlib.import_module("governed_receipt_verifier." + name)
    p = pathlib.Path(m.__file__).resolve()
    if not p.is_relative_to(site):
        raise SystemExit(12)
resource = importlib.resources.files("governed_receipt_verifier").joinpath("schema/governed-receipt.schema.json")
if not resource.is_file():
    raise SystemExit(13)
json.loads(resource.read_text("utf-8"))
"""
    with tempfile.TemporaryDirectory(prefix="szl-installed-wheel-") as root:
        folder = Path(root).resolve()
        environment = folder / "env"
        # No source-root fallback: subprocesses run from a different working dir,
        # under -I, with a blank PYTHONPATH and a fresh virtual environment.
        venv.EnvBuilder(with_pip=True, clear=True).create(environment)
        python = environment / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
        executable = environment / ("Scripts/governed-receipt-verifier.exe" if os.name == "nt" else "bin/governed-receipt-verifier")
        env = os.environ.copy()
        env.pop("PYTHONPATH", None)
        env.pop("PYTHONHOME", None)
        env["PIP_DISABLE_PIP_VERSION_CHECK"] = "1"
        env["PIP_NO_INPUT"] = "1"
        run_checked([str(python), "-I", "-m", "pip", "install", "--no-input",
                     "--disable-pip-version-check", str(wheel.resolve())],
                    cwd=folder, env=env, reason="WHEEL_INSTALL_FAILED")
        run_checked([str(python), "-I", "-c", smoke, version, json.dumps(MODULES)],
                    cwd=folder, env=env, reason="INSTALLED_IMPORT_OR_SCHEMA_FAILED")
        run_checked([str(executable), "--help"], cwd=folder, env=env,
                    reason="INSTALLED_ENTRYPOINT_FAILED")
    return {
        "schema": "szl.installed-wheel-smoke/v1",
        "scope": "ISOLATED_WHEEL_IMPORT_AND_CLI_ONLY",
        "wheel_filename": wheel.name,
        "wheel_sha256": hashlib.sha256(wheel.read_bytes()).hexdigest(),
        "package": PACKAGE,
        "version": version,
        "imported_modules": list(MODULES),
        "installed_schema": True,
        "installed_entrypoint_help": True,
        "runtime_and_release_provenance_verified": False,
        "status": "PASS_INSTALLED_WHEEL",
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--wheel-dir", type=Path, required=True)
    ap.add_argument("--name", required=True)
    ap.add_argument("--version", required=True)
    ap.add_argument("--output", type=Path, required=True)
    args = ap.parse_args()
    stage = "WHEEL_SELECT"
    try:
        wheel = select_wheel(args.wheel_dir, args.name, args.version)
        stage = "INSTALLED_PROBE"
        report = check(wheel, args.version)
        stage = "RECEIPT_WRITE"
        with args.output.open("x", encoding="utf-8") as output:
            json.dump(report, output, sort_keys=True, indent=2)
            output.write("\n")
        print(json.dumps({"status": report["status"], "wheel_sha256": report["wheel_sha256"],
                          "modules": len(MODULES), "release_published": False}))
        return 0
    except (ValueError, RuntimeError, OSError, subprocess.TimeoutExpired) as exc:
        code = str(exc) if str(exc) in {
            "INVALID_PACKAGE_IDENTITY", "PACKAGE_NOT_ADMITTED", "WHEEL_IDENTITY_OR_COUNT_INVALID",
            "WHEEL_UNAVAILABLE", "WHEEL_INSTALL_FAILED", "INSTALLED_IMPORT_OR_SCHEMA_FAILED",
            "INSTALLED_ENTRYPOINT_FAILED",
        } else "UNAVAILABLE"
        print(json.dumps({"status": "BLOCKED", "stage": stage, "code": code}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

