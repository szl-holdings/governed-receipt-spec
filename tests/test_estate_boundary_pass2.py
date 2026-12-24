#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 SZL Holdings
"""Pass-2 red-team regression tests (kimi-k3.1-pro seat, 2026-12-24).

Both findings were reproduced on the qualification device before fixing:

1. Non-object envelopes (b"null", b"[]", b"1", b"\"x\"") raised a non-Deny
   AttributeError inside _preflight_payload (env.get on a non-Mapping)
   before the frozen kernel could emit its typed BAD_ENVELOPE denial.
   Fix: verify_envelope_bounded skips preflight for non-Mapping input so
   the kernel owns the shape denial.
2. A huge --key-fd integer escaped the CLI denial contract (kimi predicted
   OverflowError; TypeError observed on this build) before the catch-all
   region. Fix: explicit fd range check plus OverflowError in the handler.
"""

import contextlib
import hashlib
import io
import json
import unittest

import estate_boundary
import estate_kernel
import verify_estate
from estate_kernel import Deny

KEY32 = b"\x11" * 32


def _valid_envelope_raw():
    stmt = {
        "_type": estate_kernel.STATEMENT_TYPE,
        "predicateType": "estate/event/v1",
        "subject": [{"name": "artifact.bin", "digest": {"sha256": hashlib.sha256(b"blob").hexdigest()}}],
        "predicate": {"kind": "test"},
    }
    env = estate_kernel.make_envelope(stmt, "k1", KEY32)
    return json.dumps(env, sort_keys=True, separators=(",", ":")).encode("utf-8")


class NonObjectEnvelopeTests(unittest.TestCase):
    def test_non_object_envelopes_get_typed_kernel_denial(self):
        for raw in (b"null", b"[]", b"1", b'"x"'):
            with self.subTest(raw=raw):
                with self.assertRaises(Deny) as ctx:
                    estate_boundary.verify_envelope_bounded(
                        raw, estate_kernel.hmac_verifier({"k1": KEY32})
                    )
                self.assertEqual(ctx.exception.reason, "BAD_ENVELOPE")

    def test_valid_envelope_still_verifies(self):
        result = estate_boundary.verify_envelope_bounded(
            _valid_envelope_raw(), estate_kernel.hmac_verifier({"k1": KEY32})
        )
        self.assertEqual(result.status, "VERIFIED")


class KeyFdRangeTests(unittest.TestCase):
    def _run(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = verify_estate.main(argv)
        return rc, out.getvalue(), err.getvalue()

    def test_huge_fd_denied_without_traceback(self):
        rc, _, err = self._run(["x.json", "--keyid", "k1", "--key-fd", "999999999999999999999999999999"])
        self.assertEqual(rc, 2)
        self.assertIn("DENY BAD_KEY_HEX", err)
        self.assertNotIn("Traceback", err)

    def test_negative_fd_denied(self):
        rc, _, err = self._run(["x.json", "--keyid", "k1", "--key-fd", "-1"])
        self.assertEqual(rc, 2)
        self.assertIn("DENY BAD_KEY_HEX", err)

    def test_non_integer_fd_denied(self):
        rc, _, err = self._run(["x.json", "--keyid", "k1", "--key-fd", "abc"])
        self.assertEqual(rc, 2)
        self.assertIn("DENY BAD_KEY_HEX", err)


if __name__ == "__main__":
    unittest.main()
