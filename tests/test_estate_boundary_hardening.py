#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 SZL Holdings
"""Hardening tests from the 2026-12-12 red-team lap (kimi + nemotron seats).

Covers the accepted adjudication items, all of which previously escaped as
non-Deny exceptions, silently changed values, or leaked key material:

- numeric token caps: 1e999 float overflow, bignum integer literals, and
  the boundary case where a 64-digit literal is still accepted;
- UTF-8 BOM and trailing garbage after a valid document;
- payload-interior policy: depth cap inside the signed statement, a
  non-string (unhashable) predicateType, and an isolated ud800 JSON
  escape that only materializes after parsing (with a well-formed
  surrogate pair as the positive control);
- verify_estate CLI: minimum key length, --key-fd, the --key-hex
  deprecation warning, flag conflicts, the fail-closed catch-all, and
  single-line sanitized Deny rendering.
"""

import base64
import hashlib
import hmac
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

import estate_boundary
import estate_kernel
import verify_estate
from estate_kernel import Deny

KEY32 = b"\x11" * 32
KEYS32 = {"k1": KEY32}
D = "00" * 32


def _statement(predicate=None, name="artifact.bin"):
    return {
        "_type": estate_kernel.STATEMENT_TYPE,
        "predicateType": "estate/event/v1",
        "subject": [{"name": name, "digest": {"sha256": hashlib.sha256(b"blob").hexdigest()}}],
        "predicate": predicate if predicate is not None else {"kind": "test"},
    }


def _envelope_raw(stmt=None):
    env = estate_kernel.make_envelope(stmt or _statement(), "k1", KEY32)
    return json.dumps(env, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _signed_payload_raw(payload_text):
    payload = (
        payload_text.encode("utf-8")
        if isinstance(payload_text, str)
        else bytes(payload_text)
    )
    sig = hmac.new(KEY32, estate_kernel.signing_pae(payload), hashlib.sha256).digest()
    env = {
        "payloadType": estate_kernel.PAYLOAD_TYPE,
        "payload": base64.b64encode(payload).decode("ascii"),
        "signatures": [{"keyid": "k1", "sig": base64.b64encode(sig).decode("ascii")}],
    }
    return json.dumps(env, sort_keys=True, separators=(",", ":")).encode("utf-8")


class NumericCapTests(unittest.TestCase):
    def test_float_overflow_1e999_denied(self):
        with self.assertRaises(Deny) as ctx:
            estate_boundary.parse_estate_envelope_bytes(b'{"x":1e999}')
        self.assertEqual(ctx.exception.reason, "ESTATE_BOUNDARY_NON_FINITE_NUMBER")

    def test_huge_integer_denied(self):
        with self.assertRaises(Deny) as ctx:
            estate_boundary.parse_estate_envelope_bytes(b'{"x":' + b"1" * 71 + b"}")
        self.assertEqual(ctx.exception.reason, "ESTATE_BOUNDARY_BAD_JSON")

    def test_integer_at_digit_cap_allowed(self):
        env = estate_boundary.parse_estate_envelope_bytes(b'{"x":' + b"1" * 64 + b"}")
        self.assertEqual(env["x"], int("1" * 64))

    def test_float_literal_at_digit_cap_denied_when_infinite(self):
        with self.assertRaises(Deny) as ctx:
            estate_boundary.parse_estate_envelope_bytes(b'{"x":1e99999999999999}')
        self.assertEqual(ctx.exception.reason, "ESTATE_BOUNDARY_NON_FINITE_NUMBER")


class ByteLevelSyntaxTests(unittest.TestCase):
    def test_bom_denied(self):
        with self.assertRaises(Deny) as ctx:
            estate_boundary.parse_estate_envelope_bytes(b"\xef\xbb\xbf{}")
        self.assertEqual(ctx.exception.reason, "ESTATE_BOUNDARY_BAD_UTF8")

    def test_trailing_garbage_denied(self):
        with self.assertRaises(Deny) as ctx:
            estate_boundary.parse_estate_envelope_bytes(b'{"x":0} trailing')
        self.assertEqual(ctx.exception.reason, "ESTATE_BOUNDARY_BAD_JSON")


class PayloadPreflightTests(unittest.TestCase):
    def _verify(self, raw):
        return estate_boundary.verify_envelope_bounded(raw, estate_kernel.hmac_verifier(KEYS32))

    def test_payload_depth_denied(self):
        node = 0
        for _ in range(70):
            node = [node]
        with self.assertRaises(Deny) as ctx:
            self._verify(_envelope_raw(_statement(predicate={"deep": node})))
        self.assertEqual(ctx.exception.reason, "ESTATE_BOUNDARY_DEPTH_EXCEEDED")

    def test_payload_depth_below_cap_verifies(self):
        node = 0
        for _ in range(40):
            node = [node]
        result = self._verify(_envelope_raw(_statement(predicate={"deep": node})))
        self.assertEqual(result.status, "VERIFIED")

    def test_unhashable_predicate_type_denied(self):
        payload = (
            '{"_type":"estate-statement/v1","subject":[{"name":"n","digest":{"sha256":"' + D + '"}}],'
            '"predicateType":[],"predicate":{}}'
        )
        with self.assertRaises(Deny) as ctx:
            self._verify(_signed_payload_raw(payload))
        self.assertEqual(ctx.exception.reason, "PREDICATE_TYPE_NOT_ALLOWED")

    def test_lone_surrogate_escape_denied(self):
        payload = (
            '{"_type":"estate-statement/v1","subject":[{"name":"\\ud800x","digest":{"sha256":"' + D + '"}}],'
            '"predicateType":"estate/event/v1","predicate":{}}'
        )
        with self.assertRaises(Deny) as ctx:
            self._verify(_signed_payload_raw(payload))
        self.assertEqual(ctx.exception.reason, "ESTATE_BOUNDARY_BAD_JSON")

    def test_wellformed_surrogate_pair_verifies(self):
        # The canonical form of a surrogate pair is the literal astral
        # character (U+1F600), not the escape sequence: json.loads pairs
        # well-formed escapes into astral characters (no isolated
        # surrogate reaches the scan), but the kernel requires
        # byte-exact canonical payloads, so the escape-encoded variant
        # denies NON_CANONICAL while the literal character verifies.
        stmt = {
            "_type": estate_kernel.STATEMENT_TYPE,
            "predicate": {},
            "predicateType": "estate/event/v1",
            "subject": [{"digest": {"sha256": D}, "name": "😀x"}],
        }
        canonical = estate_kernel.canonical_json(stmt)
        result = self._verify(_signed_payload_raw(canonical))
        self.assertEqual(result.status, "VERIFIED")
        escaped = canonical.replace("😀".encode("utf-8"), b"\\ud83d\\ude00")
        self.assertNotEqual(escaped, canonical)
        with self.assertRaises(Deny) as ctx:
            self._verify(_signed_payload_raw(escaped))
        self.assertEqual(ctx.exception.reason, "NON_CANONICAL_PAYLOAD")

    def test_envelope_level_surrogate_escape_denied(self):
        with self.assertRaises(Deny) as ctx:
            estate_boundary.parse_estate_envelope_bytes(b'{"x":"\\ud800"}')
        self.assertEqual(ctx.exception.reason, "ESTATE_BOUNDARY_BAD_JSON")


class SanitizeDetailTests(unittest.TestCase):
    def test_newlines_collapsed(self):
        self.assertEqual(
            verify_estate._sanitize_detail("line1\nline2\r\nline3\ttab"),
            "line1 line2 line3 tab",
        )

    def test_non_ascii_escaped(self):
        self.assertEqual(
            verify_estate._sanitize_detail("caf\xc3\xa9 \u039b"),
            "caf\\xc3\\xa9 \\u039b",
        )

    def test_capped_at_200(self):
        out = verify_estate._sanitize_detail("a" * 500)
        self.assertLessEqual(len(out), 200)
        self.assertTrue(out.endswith("..."))
        self.assertEqual(out, "a" * 197 + "...")


class VerifyEstateCliTests(unittest.TestCase):
    def _write_envelope(self):
        handle = tempfile.NamedTemporaryFile(delete=False, suffix=".json")
        handle.write(_envelope_raw())
        handle.close()
        self.addCleanup(os.unlink, handle.name)
        return handle.name

    def _run(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = verify_estate.main(argv)
        return rc, out.getvalue(), err.getvalue()

    def test_min_key_length_enforced(self):
        short_hex = (b"\x11" * 16).hex()
        rc, _, err = self._run([self._write_envelope(), "--keyid", "k1", "--key-hex", short_hex])
        self.assertEqual(rc, 2)
        self.assertIn("DENY BAD_KEY_HEX", err)
        self.assertIn("minimum", err)

    def test_key_hex_deprecated_warning_and_success(self):
        rc, out, err = self._run(
            [self._write_envelope(), "--keyid", "k1", "--key-hex", KEY32.hex()]
        )
        self.assertEqual(rc, 0)
        self.assertIn(verify_estate.ESTATE_VERIFIED_LABEL, out)
        self.assertIn("WARNING", err)
        self.assertIn("deprecated", err)

    def test_key_fd_success_without_warning(self):
        read_fd, write_fd = os.pipe()
        os.write(write_fd, KEY32.hex().encode("ascii"))
        os.close(write_fd)
        rc, out, err = self._run(
            [self._write_envelope(), "--keyid", "k1", "--key-fd", str(read_fd)]
        )
        self.assertEqual(rc, 0)
        self.assertIn(verify_estate.ESTATE_VERIFIED_LABEL, out)
        self.assertNotIn("WARNING", err)

    def test_key_flags_conflict_denied(self):
        rc, _, err = self._run(
            [self._write_envelope(), "--keyid", "k1", "--key-hex", KEY32.hex(), "--key-fd", "3"]
        )
        self.assertEqual(rc, 2)
        self.assertIn("DENY BAD_KEY_HEX", err)

    def test_no_key_flag_denied(self):
        rc, _, err = self._run([self._write_envelope(), "--keyid", "k1"])
        self.assertEqual(rc, 2)
        self.assertIn("DENY BAD_KEY_HEX", err)

    def test_key_fd_invalid_fd_denied(self):
        rc, _, err = self._run([self._write_envelope(), "--keyid", "k1", "--key-fd", "9999"])
        self.assertEqual(rc, 2)
        self.assertIn("DENY BAD_KEY_HEX", err)

    def test_key_fd_non_hex_content_denied(self):
        read_fd, write_fd = os.pipe()
        os.write(write_fd, b"not-hex-at-all")
        os.close(write_fd)
        rc, _, err = self._run(
            [self._write_envelope(), "--keyid", "k1", "--key-fd", str(read_fd)]
        )
        self.assertEqual(rc, 2)
        self.assertIn("DENY BAD_KEY_HEX", err)

    def test_catch_all_internal_error_fails_closed(self):
        with mock.patch(
            "estate_boundary.load_envelope_file", side_effect=RuntimeError("boom")
        ):
            rc, _, err = self._run(
                [self._write_envelope(), "--keyid", "k1", "--key-hex", KEY32.hex()]
            )
        self.assertEqual(rc, 2)
        self.assertIn("DENY INTERNAL_ERROR", err)
        self.assertNotIn("Traceback", err)
        self.assertNotIn("boom", err)

    def test_denial_line_is_single_line(self):
        handle = tempfile.NamedTemporaryFile(delete=False, suffix=".json")
        handle.write(b'{"x":1e999}')
        handle.close()
        self.addCleanup(os.unlink, handle.name)
        rc, _, err = self._run([handle.name, "--keyid", "k1", "--key-hex", KEY32.hex()])
        self.assertEqual(rc, 2)
        deny_lines = [line for line in err.splitlines() if line.startswith("DENY")]
        self.assertEqual(len(deny_lines), 1)
        self.assertTrue(err.splitlines()[-1].startswith("DENY"))


if __name__ == "__main__":
    unittest.main()
