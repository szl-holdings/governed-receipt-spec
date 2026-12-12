#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 SZL Holdings
"""Offline verifier CLI for estate-dsse-v1 envelopes (estate profile ONLY).

This entry point is deliberately separate from verify.py. It verifies
estate-receipt-kernel profile envelopes, which are MACed with HMAC-SHA256,
not signed with ECDSA, and it emits an estate-specific label that no GRS
automation may consume:

    VERIFIED (estate-dsse-v1; HMAC-SHA256; record integrity only)

Exit codes: 0 verified, 2 denied (with a DENY <reason> line on stderr).
Fail-closed: any defect, malformed input, or failed MAC check denies.
"""

from __future__ import annotations

import argparse
import sys
from typing import List, Optional

import estate_boundary
import estate_kernel

ESTATE_VERIFIED_LABEL = "VERIFIED (estate-dsse-v1; HMAC-SHA256; record integrity only)"


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="verify-estate-receipt",
        description=(
            "Verify an estate-dsse-v1 envelope (HMAC-SHA256 MAC; "
            "record integrity only; no DSSE/in-toto interoperability)."
        ),
    )
    parser.add_argument("envelope", help="path to the envelope JSON file")
    parser.add_argument(
        "--keyid",
        required=True,
        help="keyid of the HMAC key to verify against",
    )
    parser.add_argument(
        "--key-hex",
        required=True,
        help="HMAC verification key as lowercase hex (explicit mechanism)",
    )
    args = parser.parse_args(argv)

    try:
        key = bytes.fromhex(args.key_hex)
    except ValueError:
        print("DENY BAD_KEY_HEX: --key-hex is not valid hex", file=sys.stderr)
        return 2
    if not key:
        print("DENY BAD_KEY_HEX: empty key", file=sys.stderr)
        return 2

    try:
        raw = estate_boundary.load_envelope_file(args.envelope)
        result = estate_boundary.verify_envelope_bounded(
            raw, estate_kernel.hmac_verifier({args.keyid: key})
        )
    except estate_kernel.Deny as exc:
        print(
            "DENY " + exc.reason + (": " + exc.detail if exc.detail else ""),
            file=sys.stderr,
        )
        return 2
    except OSError as exc:
        print("DENY IO_ERROR: " + str(exc), file=sys.stderr)
        return 2

    if result.status != "VERIFIED" or args.keyid not in result.keyids:
        print("DENY NOT_VERIFIED", file=sys.stderr)
        return 2
    print(ESTATE_VERIFIED_LABEL)
    return 0


if __name__ == "__main__":
    sys.exit(main())
