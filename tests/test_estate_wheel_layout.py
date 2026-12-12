#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 SZL Holdings
"""Wheel-layout import compatibility regression tests.

The repository root is packaged as the governed_receipt_verifier package
(pyproject package-dir = "."), so sibling modules that import each other
by absolute top-level name work in-repo and in CI but break inside an
installed wheel, where the same files live under governed_receipt_verifier/.
The 0.1.3 PyPI wheel shipped with this defect (found by installing it on
the qualification device and importing every module): estate_boundary,
verify_estate, and mral_attest raised ModuleNotFoundError. The fix is a
try/except wheel-compat import in each affected file. These tests pin the
pattern so it cannot silently regress.
"""

import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WHEEL_MARKER = "wheel layout: repo root packaged as governed_receipt_verifier"


class WheelLayoutCompatTests(unittest.TestCase):
    def test_estate_boundary_has_compat_import(self):
        src = (ROOT / "estate_boundary.py").read_text(encoding="utf-8")
        self.assertIn("import estate_kernel", src)
        self.assertIn("from . import estate_kernel", src)
        self.assertIn(WHEEL_MARKER, src)

    def test_verify_estate_has_compat_import(self):
        src = (ROOT / "verify_estate.py").read_text(encoding="utf-8")
        self.assertIn("import estate_boundary", src)
        self.assertIn("from . import estate_boundary", src)
        self.assertIn(WHEEL_MARKER, src)

    def test_mral_attest_has_compat_import(self):
        src = (ROOT / "mral_attest.py").read_text(encoding="utf-8")
        self.assertIn("from ietf_receipts import canonicalize", src)
        self.assertIn("from .ietf_receipts import canonicalize", src)
        self.assertIn(WHEEL_MARKER, src)

    def test_estate_kernel_stays_sibling_import_free(self):
        # The frozen kernel imports no siblings, so it needs no compat block;
        # this also guards against anyone "fixing" it and breaking the freeze.
        src = (ROOT / "estate_kernel.py").read_text(encoding="utf-8")
        self.assertNotIn("from .", src)
        self.assertNotIn("import estate_boundary", src)
        self.assertNotIn(WHEEL_MARKER, src)


if __name__ == "__main__":
    unittest.main()
