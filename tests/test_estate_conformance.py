#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 SZL Holdings
"""CI gate: replay the estate kernel conformance corpus.

Runs scripts/replay_estate_kernel_conformance.py as a subprocess, requires
exit 0, and asserts the ESTATE-CONFORMANCE summary line reports all
fixtures passing.
"""

import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "replay_estate_kernel_conformance.py"


class EstateConformanceReplayTests(unittest.TestCase):
    def test_corpus_replays_clean(self):
        proc = subprocess.run(
            [sys.executable, str(SCRIPT)],
            capture_output=True,
            text=True,
            cwd=str(ROOT),
            timeout=300,
        )
        self.assertEqual(
            proc.returncode,
            0,
            "estate conformance replay failed:\n" + proc.stdout + proc.stderr,
        )
        summary = [
            line for line in proc.stdout.splitlines() if line.startswith("ESTATE-CONFORMANCE")
        ]
        self.assertEqual(len(summary), 1)
        passed, total = summary[0].split()[1].split("/")
        self.assertGreater(int(total), 0)
        self.assertEqual(int(passed), int(total))


if __name__ == "__main__":
    unittest.main()
