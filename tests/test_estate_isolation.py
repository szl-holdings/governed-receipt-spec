#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 SZL Holdings
"""Isolation contract for the estate profile (static source guards).

Estate-profile code (estate_kernel.py, estate_boundary.py, verify_estate.py)
is imported INTO this repo but must stay architecturally separate from the
GRS real-receipt verifier. These tests enforce, at CI time:

- no GRS core module imports, references, or knows about estate modules;
- estate modules do not import GRS core modules (no reverse coupling);
- the estate verification label is distinct from GRS report vocabulary and
  is emitted nowhere in GRS core code;
- GRS core has no receipt-type registry that could auto-include the
  estate-dsse-v1 profile (verified by absence of the profile name in core
  sources).
"""

from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]

GRS_CORE_MODULES = (
    "verify.py",
    "governed_action.py",
    "ietf_receipts.py",
    "mral_attest.py",
    "quant_binding.py",
)

ESTATE_MODULES = (
    "estate_kernel.py",
    "estate_boundary.py",
    "verify_estate.py",
)

ESTATE_TOKENS = (
    "estate_kernel",
    "estate_boundary",
    "verify_estate",
    "estate-dsse-v1",
    "ESTATEv1",
)

ESTATE_LABEL = "VERIFIED (estate-dsse-v1; HMAC-SHA256; record integrity only)"


class EstateIsolationTests(unittest.TestCase):
    def test_grs_core_does_not_reference_estate_code(self):
        for module in GRS_CORE_MODULES:
            path = ROOT / module
            self.assertTrue(path.exists(), module)
            text = path.read_text(encoding="utf-8")
            for token in ESTATE_TOKENS:
                self.assertNotIn(
                    token,
                    text,
                    module + " must not reference estate token " + token,
                )

    def test_estate_modules_do_not_import_grs_core(self):
        import re
        for module in ESTATE_MODULES:
            text = (ROOT / module).read_text(encoding="utf-8")
            for core in GRS_CORE_MODULES:
                stem = core[:-3]
                pattern = r"^\s*(import|from)\s+" + re.escape(stem) + r"\b"
                self.assertIsNone(
                    re.search(pattern, text, re.MULTILINE),
                    module + " must not import GRS core module " + core,
                )

    def test_estate_label_is_distinct_and_only_in_estate_cli(self):
        # The label exists exactly once in source: in verify_estate.py.
        hits = []
        for path in ROOT.glob("*.py"):
            if ESTATE_LABEL in path.read_text(encoding="utf-8"):
                hits.append(path.name)
        self.assertEqual(sorted(hits), ["verify_estate.py"])

    def test_estate_label_not_a_grs_report_line(self):
        # GRS report vocabulary uses PASS/FAIL lines; the estate label must
        # not be confusable with them.
        verify_text = (ROOT / "verify.py").read_text(encoding="utf-8")
        self.assertNotIn("HMAC-SHA256", verify_text)
        self.assertNotIn("record integrity only", verify_text)

    def test_no_receipt_type_registry_auto_includes_estate(self):
        # Confirm by inspection-enforced absence: the estate profile name
        # appears in no GRS core module (covered by the first test) and
        # core has no generic "profile registry" dispatch list.
        for module in GRS_CORE_MODULES:
            text = (ROOT / module).read_text(encoding="utf-8")
            self.assertNotIn("PROFILE_REGISTRY", text)
            self.assertNotIn("RECEIPT_TYPE_REGISTRY", text)


if __name__ == "__main__":
    unittest.main()
