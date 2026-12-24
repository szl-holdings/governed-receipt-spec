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
Deny details are rendered single-line, ASCII-escaped, and capped, so a
hostile document cannot smuggle control characters or flood stderr, and
no key material ever reaches stderr.

Hardening (2026-12-12 red-team lap):

- --key-hex is deprecated: key material on an argv is visible to any
  process listing arguments on the host. It still works (existing
  scripts depend on it) but prints a deprecation warning on stderr.
- --key-fd FD reads the hex key from an open file descriptor (pipe,
  file, or inherited handle) so the key never appears in argv.
- Decoded keys shorter than 32 bytes deny with BAD_KEY_HEX: a short
  HMAC key is brute-forceable and has no legitimate use in this
  profile.
- A catch-all handler converts any unexpected exception into
  DENY INTERNAL_ERROR with no traceback, so unknown defects fail
  closed without leaking interpreter internals.
"""

from __future__ import annotations

import argparse
import os
import sys
from typing import List, Optional

try:  # repo layout: estate modules live at the repository root
    import estate_boundary
    import estate_kernel
except ImportError:  # wheel layout: repo root packaged as governed_receipt_verifier
    from . import estate_boundary  # type: ignore[no-redef]
    from . import estate_kernel  # type: ignore[no-redef]

ESTATE_VERIFIED_LABEL = "VERIFIED (estate-dsse-v1; HMAC-SHA256; record integrity only)"

MIN_KEY_BYTES = 32
MAX_DETAIL_CHARS = 200


def _sanitize_detail(detail: str) -> str:
    """Single-line, ASCII-escaped, capped rendering of a Deny detail."""
    text = " ".join(detail.split())
    text = text.encode("ascii", errors="backslashreplace").decode("ascii")
    if len(text) > MAX_DETAIL_CHARS:
        text = text[: MAX_DETAIL_CHARS - 3] + "..."
    return text


def _deny(reason: str, detail: str = "") -> int:
    if detail:
        print("DENY " + reason + ": " + _sanitize_detail(detail), file=sys.stderr)
    else:
        print("DENY " + reason, file=sys.stderr)
    return 2


def _read_key_from_fd(fd_text: str) -> bytes:
    try:
        fd = int(fd_text, 10)
    except ValueError:
        raise ValueError("--key-fd is not an integer file descriptor")
    if fd < 0 or fd > 2**31 - 1:
        raise ValueError("--key-fd out of range (must fit a C file descriptor)")
    chunks: List[bytes] = []
    total = 0
    with os.fdopen(fd, "rb", closefd=True) as handle:
        while True:
            chunk = handle.read(4096)
            if not chunk:
                break
            total += len(chunk)
            if total > 4096:
                raise ValueError("key material from --key-fd exceeds 4096 bytes")
            chunks.append(chunk)
    return b"".join(chunks)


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
        help=(
            "HMAC verification key as lowercase hex; DEPRECATED: key "
            "material in argv is visible to process listings"
        ),
    )
    parser.add_argument(
        "--key-fd",
        help=(
            "file descriptor holding the hex key (preferred: the key "
            "never appears in argv)"
        ),
    )
    args = parser.parse_args(argv)

    if args.key_hex is None and args.key_fd is None:
        return _deny("BAD_KEY_HEX", "provide exactly one of --key-hex or --key-fd")
    if args.key_hex is not None and args.key_fd is not None:
        return _deny("BAD_KEY_HEX", "provide exactly one of --key-hex or --key-fd, not both")

    if args.key_hex is not None:
        print(
            "WARNING: --key-hex is deprecated and exposes key material "
            "in process listings; prefer --key-fd",
            file=sys.stderr,
        )
        hex_text = args.key_hex.strip()
    else:
        try:
            hex_text = _read_key_from_fd(args.key_fd).decode("ascii").strip()
        except (OSError, UnicodeDecodeError, ValueError, OverflowError) as exc:
            return _deny("BAD_KEY_HEX", str(exc))

    try:
        key = bytes.fromhex(hex_text)
    except ValueError:
        return _deny("BAD_KEY_HEX", "key is not valid hex")
    if not key:
        return _deny("BAD_KEY_HEX", "empty key")
    if len(key) < MIN_KEY_BYTES:
        return _deny(
            "BAD_KEY_HEX",
            "key is " + str(len(key)) + " bytes; minimum is " + str(MIN_KEY_BYTES),
        )

    try:
        raw = estate_boundary.load_envelope_file(args.envelope)
        result = estate_boundary.verify_envelope_bounded(
            raw, estate_kernel.hmac_verifier({args.keyid: key})
        )
    except estate_kernel.Deny as exc:
        return _deny(exc.reason, exc.detail or "")
    except OSError as exc:
        return _deny("IO_ERROR", str(exc))
    except Exception:  # noqa: BLE001 - fail closed, no traceback leak
        return _deny("INTERNAL_ERROR")

    if result.status != "VERIFIED" or args.keyid not in result.keyids:
        return _deny("NOT_VERIFIED")

    print(ESTATE_VERIFIED_LABEL)
    return 0


if __name__ == "__main__":
    sys.exit(main())
