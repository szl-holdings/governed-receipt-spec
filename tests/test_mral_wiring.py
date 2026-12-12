"""MRAL wiring into verify.py's receipt chain. Fail-closed: negatives fail.

Covers both layers:
  (a) mral_attest.check_commitment_consistency: the offline consistency check
      of an mral/v1 commitment record (no tuples), and
  (b) verify.check_mral_claim / verify_records: the per-record report line
      "    mral:   PASS/FAIL <msg>" for a decision-level mral_commitment claim.

Honesty note for part (b): the local environment may lack the pinned
cryptography/in-toto-attestation wheels. When they are missing, minimal inert
stubs are installed BEFORE importing verify so the wiring integration can be
exercised; CI runs the real pinned dependencies and no stub is installed there.
The stubs are never used to claim a pass that was not performed: signature and
in-toto paths report SKIP/n/a for these fixtures regardless.
"""

import base64
import hashlib
import json
import os
import sys
import types
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO_ROOT)

from mral_attest import (  # noqa: E402
    MraleError,
    build_mral_root,
    check_commitment_consistency,
)

H = lambda i: f"{i:064x}"  # noqa: E731  (test-only 64-hex sample hashes)


def logits(seed: float, width: int = 4):
    return [round(seed + k * 0.125, 6) for k in range(width)]


def tuples(n=4, width=4):
    return [(H(i), logits(float(i), width)) for i in range(n)]


def _stub(name, **attrs):
    mod = sys.modules.get(name) or types.ModuleType(name)
    for key, value in attrs.items():
        setattr(mod, key, value)
    sys.modules[name] = mod
    return mod


def _ensure_pinned_imports():
    """Install inert stubs only for pinned deps that are absent locally."""
    missing = []
    for name in ("cryptography", "in_toto_attestation"):
        try:
            __import__(name)
        except ImportError:
            missing.append(name)
    if "cryptography" in missing:
        _stub("cryptography")
        _stub("cryptography.exceptions",
              InvalidSignature=type("InvalidSignature", (Exception,), {}))
        _stub("cryptography.hazmat")
        _stub("cryptography.hazmat.primitives",
              hashes=types.SimpleNamespace(SHA256=object),
              serialization=types.SimpleNamespace(load_pem_public_key=lambda *a, **k: None))
        _stub("cryptography.hazmat.primitives.asymmetric",
              ec=types.SimpleNamespace(
                  EllipticCurvePublicKey=object, SECP256R1=object, ECDSA=object))
    if "in_toto_attestation" in missing:
        class _ResourceDescriptor:
            def __init__(self, **kwargs):
                self.pb = {}

            def validate(self):
                return None

        class _Statement:
            def __init__(self, **kwargs):
                pass

            def validate(self):
                return None

        _stub("in_toto_attestation")
        _stub("in_toto_attestation.v1")
        _stub("in_toto_attestation.v1.resource_descriptor",
              ResourceDescriptor=_ResourceDescriptor)
        _stub("in_toto_attestation.v1.statement",
              STATEMENT_TYPE_URI="https://in-toto.io/Statement/v1",
              Statement=_Statement)


_ensure_pinned_imports()
import verify  # noqa: E402

SCHEMA = verify.load_schema(
    os.path.join(REPO_ROOT, "schema", "governed-receipt.schema.json")
)


def _envelope(commitment):
    """Flat unsigned envelope whose decoded payload is an inference decision."""
    decision = {
        "action": "inference",
        "ns": "szl-forge",
        "seq": 0,
        "prev": "0" * 64,
        "digest": "ab" * 32,
        "payload_digest": "cd" * 32,
        "ts": "2026-12-11T18:13:34Z",
        "decision": "abstain",
    }
    if commitment is not None:
        decision["mral_commitment"] = commitment
    body = json.dumps(decision, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return {
        "payloadType": "application/vnd.szl.khipu+json",
        "payload": base64.b64encode(body).decode("ascii"),
        "payloadSha256": hashlib.sha256(body).hexdigest(),
        "signatures": [],
        "signed": False,
    }


class CheckCommitmentConsistency(unittest.TestCase):
    def test_valid_commitment_passes(self):
        for n, width in ((1, 4), (3, 4), (4, 8)):
            c = build_mral_root("ckpt_ok", width, tuples(n, width))
            self.assertTrue(check_commitment_consistency(c))

    def test_tampered_root_rejected(self):
        c = build_mral_root("ckpt_r", 4, tuples())
        c["merkle_root_hex"] = ("ff" * 32)
        with self.assertRaises(MraleError):
            check_commitment_consistency(c)

    def test_tampered_commitment_rejected(self):
        c = build_mral_root("ckpt_c", 4, tuples())
        c["commitment_sha256"] = ("ee" * 32)
        with self.assertRaises(MraleError):
            check_commitment_consistency(c)

    def test_tampered_checkpoint_id_rejected(self):
        c = build_mral_root("ckpt_i", 4, tuples())
        c["checkpoint_id"] = "ckpt_other"
        with self.assertRaises(MraleError):
            check_commitment_consistency(c)

    def test_tampered_leaf_count_rejected(self):
        c = build_mral_root("ckpt_l", 4, tuples())
        c["leaf_count"] = 5
        with self.assertRaises(MraleError):
            check_commitment_consistency(c)

    def test_tampered_vocab_width_rejected(self):
        c = build_mral_root("ckpt_w", 4, tuples())
        c["vocab_width"] = 5
        with self.assertRaises(MraleError):
            check_commitment_consistency(c)

    def test_wrong_kind_rejected(self):
        c = build_mral_root("ckpt_k", 4, tuples())
        c["kind"] = "other/v9"
        with self.assertRaises(MraleError):
            check_commitment_consistency(c)

    def test_uppercase_hex_rejected(self):
        c = build_mral_root("ckpt_u", 4, tuples())
        c["merkle_root_hex"] = c["merkle_root_hex"].upper()
        with self.assertRaises(MraleError):
            check_commitment_consistency(c)

    def test_nonpositive_leaf_count_rejected(self):
        for bad in (0, -1, 1.0, True, "4"):
            c = build_mral_root("ckpt_z", 4, tuples())
            c["leaf_count"] = bad
            with self.assertRaises(MraleError):
                check_commitment_consistency(c)

    def test_non_dict_rejected(self):
        for bad in (None, [], "mral/v1", 7):
            with self.assertRaises(MraleError):
                check_commitment_consistency(bad)

    def test_missing_field_rejected(self):
        c = build_mral_root("ckpt_m", 4, tuples())
        for field in ("kind", "checkpoint_id", "leaf_count", "vocab_width",
                      "merkle_root_hex", "commitment_sha256"):
            broken = {k: v for k, v in c.items() if k != field}
            with self.assertRaises(MraleError):
                check_commitment_consistency(broken)


class VerifyChainWiring(unittest.TestCase):
    def test_valid_claim_passes_in_verify_records(self):
        c = build_mral_root("ckpt_wire", 4, tuples())
        ok, lines = verify.verify_records([_envelope(c)], SCHEMA)
        self.assertTrue(ok, "\n".join(lines))
        mral = [line for line in lines if "mral:" in line]
        self.assertEqual(len(mral), 1, "\n".join(lines))
        self.assertIn("mral:   PASS", mral[0])
        self.assertIn("root not recomputed", mral[0])

    def test_tampered_claim_fails_in_verify_records(self):
        c = build_mral_root("ckpt_wire_bad", 4, tuples())
        c["commitment_sha256"] = ("dd" * 32)
        ok, lines = verify.verify_records([_envelope(c)], SCHEMA)
        self.assertFalse(ok, "\n".join(lines))
        mral = [line for line in lines if "mral:" in line]
        self.assertEqual(len(mral), 1, "\n".join(lines))
        self.assertIn("mral:   FAIL", mral[0])

    def test_absent_claim_is_not_a_qualification(self):
        ok, lines = verify.verify_records([_envelope(None)], SCHEMA)
        self.assertTrue(ok, "\n".join(lines))
        mral = [line for line in lines if "mral:" in line]
        self.assertEqual(len(mral), 1, "\n".join(lines))
        self.assertIn("mral:   PASS no MRAL commitment claim (n/a)", mral[0])

    def test_non_object_claim_fails(self):
        ok, lines = verify.verify_records([_envelope("mral/v1")], SCHEMA)
        self.assertFalse(ok, "\n".join(lines))
        self.assertTrue(any("mral:   FAIL" in line for line in lines), "\n".join(lines))

    def test_claim_check_is_isolated_from_other_checks(self):
        # a valid MRAL claim must not rescue a broken envelope, and vice versa
        c = build_mral_root("ckpt_iso", 4, tuples())
        broken = _envelope(c)
        broken["payloadSha256"] = "00" * 32
        ok, lines = verify.verify_records([broken], SCHEMA)
        self.assertFalse(ok, "\n".join(lines))
        mral = [line for line in lines if "mral:" in line]
        self.assertEqual(len(mral), 1, "\n".join(lines))
        self.assertIn("mral:   PASS", mral[0])  # the claim itself stays consistent


if __name__ == "__main__":
    unittest.main()
