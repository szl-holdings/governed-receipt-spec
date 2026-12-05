"""Offline, standard-library unittest conformance for szl-governed-receipt-profile/v1.

Each of the ten pinned vectors is replayed through the public verify.py CLI.
Subtests retain per-vector diagnostics under the repository's existing
`python -m unittest discover` CI entrypoint, without a pytest dependency.
Integrity PASS never upgrades to an authenticated signature claim.
"""
import json
import os
import subprocess
import sys
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VECTOR_DIR = os.path.join(REPO_ROOT, "conformance", "szl-receipt-v1")
MANIFEST_PATH = os.path.join(VECTOR_DIR, "manifest.json")
SUPPORTED_PROFILES = {"szl-governed-receipt-profile/v1"}


def _manifest():
    with open(MANIFEST_PATH, encoding="utf-8") as fh:
        return json.load(fh)


def _vectors():
    return _manifest()["vectors"]


def _run_verifier(vector):
    cmd = [sys.executable, "verify.py",
           os.path.join("conformance", "szl-receipt-v1", vector["file"])]
    if vector["id"] == "signature-verified":
        cmd += ["--verify-key",
                os.path.join("conformance", "szl-receipt-v1", "keys", "test-p256.pub")]
    return subprocess.run(
        cmd, cwd=REPO_ROOT, capture_output=True, text=True, timeout=120,
        check=False,
    )


def _records(vector):
    with open(os.path.join(VECTOR_DIR, vector["file"]), encoding="utf-8") as fh:
        raw = fh.read()
    try:
        parsed = json.loads(raw)
    except ValueError:
        return None  # Malformed fixture: parse rejection is expected.
    return parsed if isinstance(parsed, list) else [parsed]


def _profile_of(record):
    payload = record.get("payload") if isinstance(record, dict) else None
    if isinstance(payload, dict):
        return payload.get("profile")
    return record.get("profile") if isinstance(record, dict) else None


class ProfileVectorsTest(unittest.TestCase):
    def test_manifest_shape(self):
        manifest = _manifest()
        self.assertIn(manifest["profile"], SUPPORTED_PROFILES)
        self.assertEqual(manifest["network_access"], "none")
        self.assertEqual(manifest["dependency_pins"]["in-toto-attestation"], "0.9.3")
        identifiers = [v["id"] for v in manifest["vectors"]]
        self.assertEqual(len(identifiers), 10)
        self.assertEqual(len(set(identifiers)), 10)

    def test_vector_replay_matches_pinned_verdict(self):
        for vector in _vectors():
            with self.subTest(vector=vector["id"]):
                proc = _run_verifier(vector)
                overall = "PASS" if "OVERALL: PASS" in proc.stdout else "FAIL"
                self.assertEqual(overall, vector["expected_overall"], proc.stdout)
                for anchor in vector["expected_anchors"]:
                    self.assertIn(anchor, proc.stdout)
                if overall == "PASS":
                    self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                else:
                    self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_vector_profile_gate(self):
        gated = [v for v in _vectors() if v.get("profile_gate") is not None]
        self.assertTrue(gated, "at least one profile-gated vector is required")
        for vector in gated:
            with self.subTest(vector=vector["id"]):
                records = _records(vector)
                self.assertIsNotNone(records)
                labels = {_profile_of(record) for record in records}
                rejected = any(
                    label not in SUPPORTED_PROFILES
                    for label in labels if label is not None
                )
                self.assertEqual(
                    vector["profile_gate"], "REJECT" if rejected else "ACCEPT"
                )

    def test_integrity_only_never_authenticated(self):
        for vector in _vectors():
            if vector.get("key_mode") == "none":
                with self.subTest(vector=vector["id"]):
                    proc = _run_verifier(vector)
                    self.assertNotIn("signatures verified", proc.stdout)

    def test_signature_vector_uses_test_only_key(self):
        path = os.path.join(VECTOR_DIR, "keys", "test-p256.pub")
        with open(path, encoding="ascii") as fh:
            public_key = fh.read()
        self.assertTrue(public_key.startswith("-----BEGIN PUBLIC KEY-----"))
        self.assertFalse(os.path.exists(os.path.join(VECTOR_DIR, "keys", "test-p256.key")))

    def test_readme_matrix_complete(self):
        with open(os.path.join(VECTOR_DIR, "README.md"), encoding="utf-8") as fh:
            readme = fh.read()
        for vector in _vectors():
            with self.subTest(vector=vector["id"]):
                self.assertIn(vector["id"], readme)

    def test_existing_suite_untouched_contract(self):
        self.assertTrue(os.path.exists(os.path.join(REPO_ROOT, "scripts", "replay_bench.py")))


if __name__ == "__main__":
    unittest.main()
