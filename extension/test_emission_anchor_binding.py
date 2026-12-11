"""Synthetic P1 controls; not full P1-P8 or production qualification."""
import unittest

from emission_anchor import exec_commitment, h, knot, verify_emission_anchor


class AnswerBindingTests(unittest.TestCase):
    def setUp(self):
        self.answer = b"alpha beta"
        self.source = b"alpha"
        digest = "a" * 64
        prev = "b" * 64
        self.receipt = {
            "receipt_sha256": digest,
            "emission_anchor": {
                "claim_span": [0, 5],
                "claim_sha256": h(b"alpha"),
                "answer_sha256": h(self.answer),
                "execution_prefix": [],
                "execution_commitment": exec_commitment([]),
                "braid": {
                    "strand": "s",
                    "day": "2026-12-10",
                    "knot_index": 1,
                    "prev_knot_sha256": prev,
                    "knot_sha256": knot(prev, digest),
                },
            },
            "source": [{
                "source_id": "synthetic",
                "version": "v1",
                "access_state": "public",
                "span_start": 0,
                "span_end": 5,
                "sha256": h(self.source),
                "quote": "alpha",
            }],
        }

    def check(self, answer=None):
        return verify_emission_anchor(
            self.receipt, self.answer if answer is None else answer,
            sources={"synthetic": self.source}, rerun_prefix=[],
        )[0]

    def test_valid_answer(self):
        self.assertTrue(self.check())

    def test_changed_answer_outside_claim(self):
        self.assertFalse(self.check(b"alpha evil"))

    def test_wrong_answer_digest(self):
        self.receipt["emission_anchor"]["answer_sha256"] = "0" * 64
        self.assertFalse(self.check())

    def test_negative_offsets(self):
        self.receipt["emission_anchor"]["claim_span"] = [-10, -5]
        self.assertFalse(self.check())

    def test_clipped_end_offset(self):
        anchor = self.receipt["emission_anchor"]
        anchor["claim_span"] = [0, 99]
        anchor["claim_sha256"] = h(self.answer)
        self.assertFalse(self.check())

    def test_boolean_offset(self):
        self.receipt["emission_anchor"]["claim_span"] = [False, 5]
        self.assertFalse(self.check())
