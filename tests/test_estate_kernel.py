#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 SZL Holdings
"""Ported estate-receipt-kernel suite.

Imported from szl-holdings/estate-receipt-kernel (tests/test_kernel.py at
commit 9b28a0453184792c4b2605721c0aebaae44bb983), adapted for this repo:

- imports estate_kernel (the byte-identical imported kernel) instead of
  the standalone kernel module;
- test_length_checked no longer allocates a 4 GiB payload to trigger the
  length check: it tests the _le32 encoder boundary directly (the same
  ValueError the original test relied on), so CI never performs a
  multi-gigabyte allocation;
- every other assertion is preserved unchanged.
"""

import base64
import hashlib
import hmac
import json
import unittest

import estate_kernel
from estate_kernel import Deny, EstateChain, GENESIS_DIGEST

KEY = b"test-key-estate"
KEYS = {"k1": KEY}


def _stmt(predicate_type="estate/event/v1"):
    return {
        "_type": estate_kernel.STATEMENT_TYPE,
        "predicateType": predicate_type,
        "subject": [
            {"name": "artifact.bin", "digest": {"sha256": hashlib.sha256(b"blob").hexdigest()}}
        ],
        "predicate": {"kind": "test"},
    }


def _sign(payload):
    sig = hmac.new(KEY, estate_kernel.signing_pae(payload), hashlib.sha256).digest()
    return {
        "payloadType": estate_kernel.PAYLOAD_TYPE,
        "payload": base64.b64encode(payload).decode("ascii"),
        "signatures": [{"keyid": "k1", "sig": base64.b64encode(sig).decode("ascii")}],
    }


class PaeTests(unittest.TestCase):
    def test_golden_bytes(self):
        expected = b"DSSEv1" + b"\x02\x00\x00\x00" + b"hi" + b"\x00\x00\x00\x00"
        self.assertEqual(estate_kernel.signing_pae(b"hi"), expected)

    def test_length_checked_at_encoder_boundary(self):
        # Direct boundary test of the length encoder; no 4 GiB allocation.
        with self.assertRaises(ValueError):
            estate_kernel._le32(2 ** 32)
        with self.assertRaises(ValueError):
            estate_kernel._le32(-1)
        self.assertEqual(estate_kernel._le32(2 ** 32 - 1), (2 ** 32 - 1).to_bytes(4, "little"))
        self.assertEqual(estate_kernel._le32(0), b"\x00\x00\x00\x00")


class EnvelopeTests(unittest.TestCase):
    def test_valid_envelope_verified(self):
        env = estate_kernel.make_envelope(_stmt(), "k1", KEY)
        result = estate_kernel.verify_envelope(env, estate_kernel.hmac_verifier(KEYS))
        self.assertEqual(result.status, "VERIFIED")
        self.assertEqual(result.keyids, ["k1"])

    def test_tampered_payload_denied(self):
        env = estate_kernel.make_envelope(_stmt(), "k1", KEY)
        payload = json.loads(base64.b64decode(env["payload"]))
        payload["predicate"]["kind"] = "forged"
        env = dict(env, payload=base64.b64encode(estate_kernel.canonical_json(payload)).decode("ascii"))
        with self.assertRaises(Deny) as ctx:
            estate_kernel.verify_envelope(env, estate_kernel.hmac_verifier(KEYS))
        self.assertEqual(ctx.exception.reason, "SIGNATURE_REJECTED")

    def test_wrong_key_denied(self):
        env = estate_kernel.make_envelope(_stmt(), "k1", KEY)
        with self.assertRaises(Deny) as ctx:
            estate_kernel.verify_envelope(env, estate_kernel.hmac_verifier({"k1": b"other"}))
        self.assertEqual(ctx.exception.reason, "SIGNATURE_REJECTED")

    def test_unknown_keyid_denied(self):
        env = estate_kernel.make_envelope(_stmt(), "k1", KEY)
        with self.assertRaises(Deny):
            estate_kernel.verify_envelope(env, estate_kernel.hmac_verifier({"k2": KEY}))

    def test_unknown_predicate_type_denied(self):
        env = _sign(estate_kernel.canonical_json(_stmt(predicate_type="mystery/v9")))
        with self.assertRaises(Deny) as ctx:
            estate_kernel.verify_envelope(env, estate_kernel.hmac_verifier(KEYS))
        self.assertEqual(ctx.exception.reason, "PREDICATE_TYPE_NOT_ALLOWED")

    def test_bad_digest_denied(self):
        stmt = _stmt()
        stmt["subject"][0]["digest"]["sha256"] = "zz"
        env = _sign(estate_kernel.canonical_json(stmt))
        with self.assertRaises(Deny) as ctx:
            estate_kernel.verify_envelope(env, estate_kernel.hmac_verifier(KEYS))
        self.assertEqual(ctx.exception.reason, "BAD_DIGEST")

    def test_non_canonical_payload_denied(self):
        raw = json.dumps(_stmt(), sort_keys=True).encode("utf-8")  # spaces: non-canonical
        env = _sign(raw)
        with self.assertRaises(Deny) as ctx:
            estate_kernel.verify_envelope(env, estate_kernel.hmac_verifier(KEYS))
        self.assertEqual(ctx.exception.reason, "NON_CANONICAL_PAYLOAD")

    def test_payload_type_mismatch_denied(self):
        env = dict(estate_kernel.make_envelope(_stmt(), "k1", KEY), payloadType="other/v1")
        with self.assertRaises(Deny) as ctx:
            estate_kernel.verify_envelope(env, estate_kernel.hmac_verifier(KEYS))
        self.assertEqual(ctx.exception.reason, "PAYLOAD_TYPE_MISMATCH")

    def test_envelope_extra_key_denied(self):
        env = dict(estate_kernel.make_envelope(_stmt(), "k1", KEY), extra="x")
        with self.assertRaises(Deny) as ctx:
            estate_kernel.verify_envelope(env, estate_kernel.hmac_verifier(KEYS))
        self.assertEqual(ctx.exception.reason, "ENVELOPE_SCHEMA")

    def test_no_signatures_denied(self):
        env = dict(estate_kernel.make_envelope(_stmt(), "k1", KEY), signatures=[])
        with self.assertRaises(Deny) as ctx:
            estate_kernel.verify_envelope(env, estate_kernel.hmac_verifier(KEYS))
        self.assertEqual(ctx.exception.reason, "NO_SIGNATURES")

    def test_bad_base64_denied(self):
        env = dict(estate_kernel.make_envelope(_stmt(), "k1", KEY), payload="!!!not-base64!!!")
        with self.assertRaises(Deny) as ctx:
            estate_kernel.verify_envelope(env, estate_kernel.hmac_verifier(KEYS))
        self.assertEqual(ctx.exception.reason, "BAD_BASE64")


class SubjectBindingTests(unittest.TestCase):
    def test_bind_subject_digest(self):
        sub = estate_kernel.bind_subject("x.bin", b"content")
        self.assertEqual(sub["digest"]["sha256"], hashlib.sha256(b"content").hexdigest())

    def test_bind_subject_name_validated(self):
        with self.assertRaises(ValueError):
            estate_kernel.bind_subject("", b"c")


class ChainTests(unittest.TestCase):
    def test_chain_verify_ok(self):
        chain = EstateChain()
        self.assertEqual(chain.head, GENESIS_DIGEST)
        chain.append({"event": 1})
        chain.append({"event": 2})
        chain.verify()

    def test_tampered_event_detected(self):
        chain = EstateChain()
        chain.append({"event": 1})
        chain.events[0] = {"event": 999}
        with self.assertRaises(Deny) as ctx:
            chain.verify()
        self.assertEqual(ctx.exception.reason, "BROKEN_CHAIN")

    def test_head_sensitivity(self):
        a = EstateChain()
        a.append({"event": 1})
        b = EstateChain()
        b.append({"event": 2})
        self.assertNotEqual(a.head, b.head)

    def test_attest_chain_verified(self):
        chain = EstateChain()
        chain.append({"event": 1})
        env = estate_kernel.attest_chain(chain, "k1", KEY)
        result = estate_kernel.verify_envelope(env, estate_kernel.hmac_verifier(KEYS))
        self.assertEqual(result.status, "VERIFIED")


class SelfcheckTests(unittest.TestCase):
    def test_selfcheck_ok(self):
        self.assertTrue(estate_kernel.selfcheck()["ok"])


if __name__ == "__main__":
    unittest.main()
