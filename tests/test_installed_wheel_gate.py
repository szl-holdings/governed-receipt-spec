# SPDX-License-Identifier: Apache-2.0
"""The canonical PyPI receipt—not absent PR outputs—owns wheel identity."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("installed_wheel_gate", ROOT / "scripts/check_installed_wheel.py")
assert SPEC and SPEC.loader
G = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(G)


class InstalledWheelGateReceiptTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.name = "governed-receipt-verifier"
        self.version = "0.1.4"
        self.wheel = "governed_receipt_verifier-0.1.4-py3-none-any.whl"
        self.sdist = "governed_receipt_verifier-0.1.4.tar.gz"
        self.files = {self.wheel: b"test-wheel", self.sdist: b"test-sdist"}
        self.record = {
            "package": self.name, "version": self.version,
            "event": "pull_request", "repository": "szl-holdings/governed-receipt-spec",
            "source_sha": "a" * 40,
            "files": {n: hashlib.sha256(v).hexdigest() for n, v in self.files.items()},
        }
        # GitHub Actions injects an actual GITHUB_SHA on every PR and push.
        # Fixture input must be explicitly isolated so negative tests reach
        # the selected validator rather than failing the unrelated source gate.
        env = patch.dict(os.environ, {
            "GITHUB_SHA": "a" * 40,
            "GITHUB_EVENT_NAME": "pull_request",
            "GITHUB_REPOSITORY": "szl-holdings/governed-receipt-spec",
        })
        env.start()
        self.addCleanup(env.stop)
        self.receipt = self.root / "release-gate.json"
        self._write_receipt()
        self._write_dist()

    def _write_receipt(self):
        self.receipt.write_text(json.dumps([self.record]))

    def _write_dist(self):
        path = self.root / "dist"
        if self.record["event"] != "release":
            path /= self.name
        path.mkdir(parents=True, exist_ok=True)
        for name, body in self.files.items():
            (path / name).write_bytes(body)

    def assert_blocked(self, code):
        with self.assertRaisesRegex(ValueError, "^" + code + "$"):
            G.select_gate_wheel(self.root / "dist", self.receipt)

    def test_pr_layout_source_bound(self):
        with patch.dict(os.environ, {
            "GITHUB_SHA": "a"*40, "GITHUB_EVENT_NAME": "pull_request",
            "GITHUB_REPOSITORY": "szl-holdings/governed-receipt-spec"
        }):
            wheel, name, version = G.select_gate_wheel(self.root / "dist", self.receipt)
        self.assertEqual((wheel.name, name, version), (self.wheel, self.name, self.version))

    def test_release_layout_source_bound(self):
        self.record["event"] = "release"
        self._write_receipt()
        self._write_dist()
        with patch.dict(os.environ, {"GITHUB_EVENT_NAME": "release"}):
            wheel, _, _ = G.select_gate_wheel(self.root / "dist", self.receipt)
        self.assertTrue(wheel.is_file())

    def test_gate_digest_tampering_rejected(self):
        self.record["files"][self.wheel] = "0" * 64
        self._write_receipt()
        self.assert_blocked("WHEEL_DIGEST_OR_NAME_MISMATCH")

    def test_sdist_tampering_rejected(self):
        self.record["files"][self.sdist] = "0" * 64
        self._write_receipt()
        self.assert_blocked("SDIST_DIGEST_OR_NAME_MISMATCH")

    def test_missing_wheel_rejected(self):
        (self.root / "dist" / self.name / self.wheel).unlink()
        self.assert_blocked("WHEEL_IDENTITY_OR_COUNT_INVALID")

    def test_wrong_project_name_rejected(self):
        self.record["package"] = "another-package"
        self._write_receipt()
        self.assert_blocked("PACKAGE_NOT_ADMITTED")

    def test_source_sha_mismatch_rejected(self):
        with patch.dict(os.environ, {"GITHUB_SHA": "b" * 40}):
            self.assert_blocked("RELEASE_GATE_SOURCE_MISMATCH")

    def test_event_mismatch_rejected(self):
        with patch.dict(os.environ, {"GITHUB_EVENT_NAME": "release"}):
            self.assert_blocked("RELEASE_GATE_SOURCE_MISMATCH")

    def test_duplicate_json_field_rejected(self):
        self.receipt.write_text('[{"package":"governed-receipt-verifier","package":"other"}]')
        self.assert_blocked("RELEASE_GATE_RECEIPT_INVALID")

    def test_multiple_receipts_rejected(self):
        self.receipt.write_text(json.dumps([self.record, self.record]))
        self.assert_blocked("RELEASE_GATE_RECEIPT_INVALID")

    def test_extra_wheel_rejected(self):
        (self.root / "dist" / self.name / "other-0.1.4-py3-none-any.whl").write_bytes(b"fake")
        self.assert_blocked("WHEEL_IDENTITY_OR_COUNT_INVALID")

    def test_receipt_bounded(self):
        self.receipt.write_bytes(b"x" * 70000)
        self.assert_blocked("RELEASE_GATE_RECEIPT_INVALID")


if __name__ == "__main__":
    unittest.main()
