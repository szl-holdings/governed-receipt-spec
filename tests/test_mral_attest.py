"""Integration tests for mral_attest.py. Fail-closed: negatives must raise.

Run from the repo root:
    python -m unittest discover -s tests -v
or:
    python tests/test_mral_attest.py
"""

import os
import sys
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO_ROOT)

from mral_attest import (  # noqa: E402
    MraleError,
    build_mral_root,
    verify_mral_root,
)

H = lambda i: f"{i:064x}"  # noqa: E731  (test-only 64-hex sample hashes)


def logits(seed: float, width: int = 4):
    return [round(seed + k * 0.125, 6) for k in range(width)]


class TestMral(unittest.TestCase):
    def tuples(self, n=4, width=4):
        return [(H(i), logits(float(i), width)) for i in range(n)]

    def test_build_verify_roundtrip(self):
        c = build_mral_root("ckpt_test", 4, self.tuples())
        self.assertEqual(c["kind"], "mral/v1")
        self.assertEqual(c["leaf_count"], 4)
        self.assertTrue(verify_mral_root(c, self.tuples()))

    def test_deterministic_bytes(self):
        a = build_mral_root("ckpt_a", 4, self.tuples())
        b = build_mral_root("ckpt_a", 4, self.tuples())
        self.assertEqual(a["commitment_sha256"], b["commitment_sha256"])

    def test_odd_leaf_count_promotion(self):
        c = build_mral_root("ckpt_odd", 4, self.tuples(n=3))
        self.assertEqual(c["leaf_count"], 3)
        self.assertTrue(verify_mral_root(c, self.tuples(n=3)))

    def test_tampered_logit_rejected(self):
        c = build_mral_root("ckpt_t", 4, self.tuples())
        bad = self.tuples()
        v = list(bad[0][1])
        v[0] += 1e-9
        bad[0] = (bad[0][0], v)
        with self.assertRaises(MraleError):
            verify_mral_root(c, bad)

    def test_missing_tuple_rejected(self):
        c = build_mral_root("ckpt_m", 4, self.tuples())
        with self.assertRaises(MraleError):
            verify_mral_root(c, self.tuples()[:3])

    def test_cross_checkpoint_rejected(self):
        # same tuples committed under one checkpoint id must not verify as another
        a = build_mral_root("ckpt_one", 4, self.tuples())
        fake = dict(a)
        fake["checkpoint_id"] = "ckpt_two"
        with self.assertRaises(MraleError):
            verify_mral_root(fake, self.tuples())

    def test_width_drift_rejected(self):
        with self.assertRaises(MraleError):
            build_mral_root("ckpt_w", 4, [(H(0), logits(0.0, width=5))])

    def test_non_finite_logits_rejected(self):
        with self.assertRaises(MraleError):
            build_mral_root("ckpt_f", 4, [(H(0), [0.0, float("nan"), 1.0, 2.0])])

    def test_empty_rejected(self):
        for empty in (None, []):
            with self.assertRaises(MraleError):
                build_mral_root("ckpt_e", 4, empty)

    def test_wrong_kind_rejected(self):
        c = build_mral_root("ckpt_k", 4, self.tuples())
        fake = dict(c, kind="other/v9")
        with self.assertRaises(MraleError):
            verify_mral_root(fake, self.tuples())


if __name__ == "__main__":
    unittest.main()
