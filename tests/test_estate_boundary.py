#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 SZL Holdings
"""GRS boundary tests for estate envelope parsing (estate_boundary.py).

Covers the bounded-parsing doctrine at the estate input boundary: strict
UTF-8, hard size cap, duplicate-member rejection, non-finite-number
rejection, hard depth cap, strict JSON syntax, and delegation to the
imported kernel for everything else.
"""

import hashlib
import json
import unittest

import estate_boundary
import estate_kernel
from estate_kernel import Deny

KEY = b"test-key-estate"
KEYS = {"k1": KEY}


def _envelope_bytes(stmt=None):
    stmt = stmt or {
        "_type": estate_kernel.STATEMENT_TYPE,
        "predicateType": "estate/event/v1",
        "subject": [
            {"name": "artifact.bin", "digest": {"sha256": hashlib.sha256(b"blob").hexdigest()}}
        ],
        "predicate": {"kind": "test"},
    }
    env = estate_kernel.make_envelope(stmt, "k1", KEY)
    return json.dumps(env, sort_keys=True, separators=(",", ":")).encode("utf-8")


class BoundedParseTests(unittest.TestCase):
    def test_valid_envelope_verifies_through_boundary(self):
        raw = _envelope_bytes()
        result = estate_boundary.verify_envelope_bounded(
            raw, estate_kernel.hmac_verifier(KEYS)
        )
        self.assertEqual(result.status, "VERIFIED")
        self.assertEqual(result.keyids, ["k1"])

    def test_duplicate_member_denied(self):
        raw = _envelope_bytes()
        text = raw.decode("utf-8")
        # Inject a duplicate key into the outer envelope object.
        text = text[:-1] + ',"payloadType":"estate-dsse-v1"}'
        with self.assertRaises(Deny) as ctx:
            estate_boundary.parse_estate_envelope_bytes(text.encode("utf-8"))
        self.assertEqual(ctx.exception.reason, "ESTATE_BOUNDARY_DUPLICATE_MEMBER")

    def test_non_finite_number_denied(self):
        raw = _envelope_bytes()
        text = raw.decode("utf-8")
        text = text[:-1] + ',"extra":NaN}'
        with self.assertRaises(Deny) as ctx:
            estate_boundary.parse_estate_envelope_bytes(text.encode("utf-8"))
        self.assertEqual(ctx.exception.reason, "ESTATE_BOUNDARY_NON_FINITE_NUMBER")

    def test_bad_utf8_denied(self):
        with self.assertRaises(Deny) as ctx:
            estate_boundary.parse_estate_envelope_bytes(b'{"a": "\xff"}')
        self.assertEqual(ctx.exception.reason, "ESTATE_BOUNDARY_BAD_UTF8")

    def test_size_cap_denied(self):
        with self.assertRaises(Deny) as ctx:
            estate_boundary.parse_estate_envelope_bytes(b"x" * (estate_boundary.MAX_ENVELOPE_BYTES + 1))
        self.assertEqual(ctx.exception.reason, "ESTATE_BOUNDARY_ENVELOPE_TOO_LARGE")

    def test_depth_cap_denied_by_walk(self):
        deep = b'{"a":' * (estate_boundary.MAX_JSON_DEPTH + 2) + b"1" + b"}" * (estate_boundary.MAX_JSON_DEPTH + 2)
        with self.assertRaises(Deny) as ctx:
            estate_boundary.parse_estate_envelope_bytes(deep)
        self.assertEqual(ctx.exception.reason, "ESTATE_BOUNDARY_DEPTH_EXCEEDED")

    def test_depth_cap_denied_by_parser_recursion(self):
        deep = b"[" * 100000 + b"]" * 100000
        with self.assertRaises(Deny) as ctx:
            estate_boundary.parse_estate_envelope_bytes(deep)
        self.assertEqual(ctx.exception.reason, "ESTATE_BOUNDARY_DEPTH_EXCEEDED")

    def test_bad_json_denied(self):
        with self.assertRaises(Deny) as ctx:
            estate_boundary.parse_estate_envelope_bytes(b"{not json")
        self.assertEqual(ctx.exception.reason, "ESTATE_BOUNDARY_BAD_JSON")

    def test_non_bytes_denied(self):
        with self.assertRaises(Deny) as ctx:
            estate_boundary.parse_estate_envelope_bytes("{}}")  # type: ignore[arg-type]
        self.assertEqual(ctx.exception.reason, "ESTATE_BOUNDARY_BAD_INPUT")

    def test_flat_wide_envelope_not_depth_denied(self):
        # 100 sibling objects in an array is flat, not deep: must parse.
        wide = b'{"payloadType":"estate-dsse-v1","payload":"","signatures":[' + b",".join(
            b'{"keyid":"k%d","sig":""}' % i for i in range(100)
        ) + b"]}"
        env = estate_boundary.parse_estate_envelope_bytes(wide)
        self.assertEqual(len(env["signatures"]), 100)


class BoundaryDelegationTests(unittest.TestCase):
    def test_kernel_defects_still_denied_through_boundary(self):
        raw = _envelope_bytes()
        env = json.loads(raw.decode("utf-8"))
        env["payloadType"] = "other/v1"
        bad = json.dumps(env, sort_keys=True, separators=(",", ":")).encode("utf-8")
        with self.assertRaises(Deny) as ctx:
            estate_boundary.verify_envelope_bounded(
                bad, estate_kernel.hmac_verifier(KEYS)
            )
        self.assertEqual(ctx.exception.reason, "PAYLOAD_TYPE_MISMATCH")

    def test_load_envelope_file_size_cap(self):
        import tempfile, os
        with tempfile.NamedTemporaryFile(delete=False) as handle:
            handle.write(b"x" * (estate_boundary.MAX_ENVELOPE_BYTES + 1))
            path = handle.name
        try:
            with self.assertRaises(Deny) as ctx:
                estate_boundary.load_envelope_file(path)
            self.assertEqual(ctx.exception.reason, "ESTATE_BOUNDARY_ENVELOPE_TOO_LARGE")
        finally:
            os.unlink(path)


if __name__ == "__main__":
    unittest.main()
