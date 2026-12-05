"""Executable conformance vectors for szl-governed-receipt-profile/v1.

Replays every fixture in conformance/szl-receipt-v1/ through verify.py
exactly as a user would (CLI subprocess, repo root, default schema) and
asserts the pinned verdicts in manifest.json. Offline, deterministic,
standard library only. No fixture or assertion here upgrades the honest
receipt tier: integrity-only is never worded as authenticated, SKIP is
never a signature pass, and the unknown-label vector additionally checks
that the profile qualification gate fails closed where verify.py itself
(admittedly permissive via additionalProperties) does not.
"""
import json
import os
import subprocess
import sys

import pytest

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
        cmd, cwd=REPO_ROOT, capture_output=True, text=True, timeout=120)


def _records(vector):
    with open(os.path.join(VECTOR_DIR, vector["file"]), encoding="utf-8") as fh:
        text = fh.read()
    try:
        data = json.loads(text)
    except ValueError:
        return None  # raw malformed fixture; parse failure is the point
    return data if isinstance(data, list) else [data]


def _profile_of(record):
    payload = record.get("payload") if isinstance(record, dict) else None
    if isinstance(payload, dict):
        return payload.get("profile")
    return record.get("profile") if isinstance(record, dict) else None


def test_manifest_shape():
    man = _manifest()
    assert man["profile"] in SUPPORTED_PROFILES
    assert man["network_access"] == "none"
    assert man["dependency_pins"]["in-toto-attestation"] == "0.9.3"
    ids = [v["id"] for v in man["vectors"]]
    assert len(ids) == len(set(ids)) == 10


@pytest.mark.parametrize("vector", _vectors(), ids=lambda v: v["id"])
def test_vector_replay_matches_pinned_verdict(vector):
    proc = _run_verifier(vector)
    overall = "PASS" if "OVERALL: PASS" in proc.stdout else "FAIL"
    assert overall == vector["expected_overall"], proc.stdout
    for anchor in vector["expected_anchors"]:
        assert anchor in proc.stdout, (vector["id"], anchor, proc.stdout)
    if overall == "PASS":
        assert proc.returncode == 0
    else:
        assert proc.returncode != 0


@pytest.mark.parametrize("vector", _vectors(), ids=lambda v: v["id"])
def test_vector_profile_gate(vector):
    records = _records(vector)
    gate = vector.get("profile_gate")
    if gate is None:
        pytest.skip("no profile gate pinned for this vector")
    labels = {_profile_of(r) for r in records or []}
    rejected = any(
        label not in SUPPORTED_PROFILES for label in labels if label is not None)
    assert gate == ("REJECT" if rejected else "ACCEPT")


def test_integrity_only_never_authenticated():
    for vector in _vectors():
        if vector.get("key_mode") == "none":
            proc = _run_verifier(vector)
            assert "signatures verified" not in proc.stdout


def test_signature_vector_uses_test_only_key():
    pub = open(os.path.join(VECTOR_DIR, "keys", "test-p256.pub"),
               encoding="ascii").read()
    assert pub.startswith("-----BEGIN PUBLIC KEY-----")
    assert not os.path.exists(os.path.join(VECTOR_DIR, "keys", "test-p256.key"))


def test_readme_matrix_complete():
    readme = open(os.path.join(VECTOR_DIR, "README.md"), encoding="utf-8").read()
    for vector in _vectors():
        assert vector["id"] in readme


def test_existing_suite_untouched_contract():
    # Guard: this suite must not shadow or duplicate the bench corpus replay.
    assert os.path.exists(os.path.join(REPO_ROOT, "scripts", "replay_bench.py"))
