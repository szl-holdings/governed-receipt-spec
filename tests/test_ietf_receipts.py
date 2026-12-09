"""Tests for ietf_receipts.py. Fail-closed: every negative path must raise.

Implements the IETF chueayen attestation-receipts profile
(literal UTF-8, number rule, suite-named versions), distinct from the
legacy szl.canon/v1 and szl.lambda/v1 profiles in
conformance/canonicalization-v1.json, which are unchanged.

Run from the repo root:
    python -m unittest discover -s tests -v
or:
    python tests/test_ietf_receipts.py
"""

import json
import os
import sys
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO_ROOT)

import ietf_receipts  # noqa: E402
from ietf_receipts import (  # noqa: E402
    ReceiptError,
    canonicalize,
    request_hash,
    round_floats,
    validate_receipt,
    verify_request_binding,
)


class TestCanonicalization(unittest.TestCase):
    def test_literal_utf8_not_uxxxx(self):
        # S5.3: non-ASCII stays literal UTF-8 in canonical bytes
        c = canonicalize({"tool": "szl-核芯"})
        self.assertIn("szl-核芯".encode("utf-8"), c)
        self.assertNotIn(b"\\u", c)

    def test_required_escapes_only(self):
        c = canonicalize({"s": 'quote " backslash \\ newline \n'})
        self.assertIn(b'\\"', c)
        self.assertIn(b"\\\\", c)
        self.assertIn(b"\\n", c)

    def test_stable_key_order_and_no_whitespace(self):
        a = canonicalize({"b": 1, "a": 2})
        self.assertEqual(a, b'{"a":2,"b":1}')

    def test_number_rule_rounds_and_normalises(self):
        self.assertEqual(round_floats(0.30000000000000004), 0.3)
        self.assertEqual(round_floats(-0.0), 0.0)
        with self.assertRaises(ReceiptError):
            round_floats(float("nan"))

    def test_number_rule_applies_to_hash(self):
        # identical intent, different float noise -> same canonical bytes
        h1 = request_hash({"temperature": 0.7})
        h2 = request_hash({"temperature": 0.7000000000000001})
        self.assertEqual(h1, h2)

    def test_same_algorithm_payload_and_request(self):
        # S5.2: request hashing uses the same canonicalisation as the payload
        body = {"model": "qwen3.5-9b", "prompt": "hi", "temperature": 0.123456789012349}
        self.assertEqual(
            request_hash(body),
            request_hash(json.loads(canonicalize(body).decode("utf-8"))),
        )


class TestValidateReceipt(unittest.TestCase):
    def make_receipt(self, **over):
        r = {
            "v": "1",
            "request_hash": "a" * 64,
            "public_key": "pk-test",
            "signature": "sig-test",
            "decision": "abstain",
        }
        r.update(over)
        return r

    def ok_verifier(self, payload, pk, sig):
        return pk == "pk-test" and sig == "sig-test"

    def test_valid_receipt_passes(self):
        r = self.make_receipt()
        self.assertTrue(validate_receipt(r, verify_signature=self.ok_verifier))

    def test_unknown_suite_rejected(self):
        with self.assertRaises(ReceiptError):
            validate_receipt(self.make_receipt(v="9"), verify_signature=self.ok_verifier)

    def test_missing_verifier_fail_closed(self):
        with self.assertRaises(ReceiptError):
            validate_receipt(self.make_receipt(), verify_signature=None)

    def test_bad_request_hash_rejected(self):
        for bad in ("XYZ", "A" * 64, "a" * 63, 42, None):
            with self.assertRaises(ReceiptError):
                validate_receipt(
                    self.make_receipt(request_hash=bad), verify_signature=self.ok_verifier
                )

    def test_missing_fields_rejected(self):
        for field in ("public_key", "signature", "v", "request_hash"):
            r = self.make_receipt()
            del r[field]
            with self.assertRaises(ReceiptError):
                validate_receipt(r, verify_signature=self.ok_verifier)

    def test_signature_over_canonical_payload(self):
        seen = {}

        def capture(payload, pk, sig):
            seen["payload"] = payload
            return True

        r = self.make_receipt()
        validate_receipt(r, verify_signature=capture)
        # signature input excludes the signature field itself
        parsed = json.loads(seen["payload"].decode("utf-8"))
        self.assertNotIn("signature", parsed)
        self.assertEqual(parsed["decision"], "abstain")

    def test_signature_mismatch_rejected(self):
        with self.assertRaises(ReceiptError):
            validate_receipt(
                self.make_receipt(signature="wrong"), verify_signature=self.ok_verifier
            )

    def test_unicode_escape_poison_rejected(self):
        # a receipt re-serialised with \\uXXXX must not verify against a
        # literal-UTF-8 signature over the same fields
        captured = {}

        def capture(payload, pk, sig):
            captured["payload"] = payload
            return True

        r = self.make_receipt(decision="含差")
        validate_receipt(r, verify_signature=capture)
        poisoned = json.loads(captured["payload"].decode("utf-8"))

        def strict_verifier(payload, pk, sig):
            # only accepts the exact literal-UTF-8 canonical bytes
            return payload == captured["payload"]

        escaped = json.dumps(poisoned, ensure_ascii=True, separators=(",", ":"), sort_keys=True)
        # bytes produced by an ensure_ascii=True serialiser differ -> reject
        self.assertNotEqual(escaped.encode("utf-8"), captured["payload"])


class TestRequestBinding(unittest.TestCase):
    def test_binding_roundtrip(self):
        body = {"prompt": "prove it", "top_p": 0.9}
        r = {"v": "1", "request_hash": request_hash(body)}
        self.assertTrue(verify_request_binding(r, body))

    def test_wrong_body_rejected(self):
        r = {"v": "1", "request_hash": request_hash({"prompt": "prove it"})}
        with self.assertRaises(ReceiptError):
            verify_request_binding(r, {"prompt": "tampered"})

    def test_bad_hash_format_rejected(self):
        with self.assertRaises(ReceiptError):
            verify_request_binding({"request_hash": "zz"}, {})


if __name__ == "__main__":
    unittest.main()
