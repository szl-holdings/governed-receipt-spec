# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 SZL Holdings
"""GRS-side input boundary for the estate-receipt-kernel profile.

This module is GRS-local code (not part of the byte-imported kernel) that
applies this repository's bounded-parsing doctrine to estate envelopes
before they reach estate_kernel.verify_envelope.

Isolation contract (enforced by tests/test_estate_isolation.py):

- estate_kernel.py and this module are estate-profile code. They must never
  be imported by verify.py, governed_action.py, ietf_receipts.py,
  mral_attest.py, or quant_binding.py, and estate verification must never
  be routed through GRS real-receipt verification or its report vocabulary.
- Conversely, this module must not import GRS core modules.
- The verification callback supplied to estate_kernel.verify_envelope is
  estate-internal. It is a pluggable mechanism for the estate profile only
  and must not be used in any GRS ECDSA/DSSE verification path.

Trust boundary (honest scope):

- The built-in verifier is HMAC-SHA256: a MAC, not an asymmetric signature.
  Every holder of the shared secret can forge receipts. This establishes
  record integrity only, not signer identity, non-repudiation, predicate
  truth, or any DSSE/in-toto wire interoperability.
"""

from __future__ import annotations

import json
from typing import Any, Callable, Mapping

import estate_kernel
from estate_kernel import Deny

# Bounded-parsing limits for estate envelopes at the GRS boundary.
MAX_ENVELOPE_BYTES = 1 << 20  # 1 MiB
MAX_JSON_DEPTH = 64

BOUNDARY_DENY_PREFIX = "ESTATE_BOUNDARY_"


def _no_duplicate_keys(pairs: Any) -> dict:
    result: dict = {}
    for key, value in pairs:
        if key in result:
            raise Deny(
                BOUNDARY_DENY_PREFIX + "DUPLICATE_MEMBER",
                "duplicate object member: " + repr(key)[:64],
            )
        result[key] = value
    return result


def _reject_constant(token_text: str) -> float:
    raise Deny(
        BOUNDARY_DENY_PREFIX + "NON_FINITE_NUMBER",
        "non-finite JSON number: " + token_text[:32],
    )


def _check_depth(node: Any) -> None:
    """Iterative (non-recursive) depth check over a parsed JSON tree."""
    stack = [(node, 1)]
    while stack:
        current, depth = stack.pop()
        if depth > MAX_JSON_DEPTH:
            raise Deny(
                BOUNDARY_DENY_PREFIX + "DEPTH_EXCEEDED",
                "nesting depth > " + str(MAX_JSON_DEPTH),
            )
        if isinstance(current, Mapping):
            for value in current.values():
                stack.append((value, depth + 1))
        elif isinstance(current, (list, tuple)):
            for item in current:
                stack.append((item, depth + 1))


def parse_estate_envelope_bytes(raw: bytes) -> Mapping:
    """Bounded, fail-closed parse of an estate envelope document.

    Enforces, before estate_kernel sees anything: valid UTF-8, a hard size
    cap, duplicate-member rejection, non-finite-number rejection, a hard
    nesting-depth cap (both the stdlib parser's recursion limit, mapped to
    a typed Deny, and a post-parse depth walk), and strict JSON syntax.
    Every violation raises estate_kernel.Deny with an ESTATE_BOUNDARY_*
    reason.
    """
    if not isinstance(raw, (bytes, bytearray)):
        raise Deny(BOUNDARY_DENY_PREFIX + "BAD_INPUT", "envelope must be bytes")
    if len(raw) > MAX_ENVELOPE_BYTES:
        raise Deny(
            BOUNDARY_DENY_PREFIX + "ENVELOPE_TOO_LARGE",
            str(len(raw)) + " bytes > " + str(MAX_ENVELOPE_BYTES),
        )
    try:
        text = bytes(raw).decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise Deny(BOUNDARY_DENY_PREFIX + "BAD_UTF8", str(exc)) from None

    try:
        env = json.loads(
            text,
            object_pairs_hook=_no_duplicate_keys,
            parse_constant=_reject_constant,
        )
    except Deny:
        raise
    except RecursionError:
        raise Deny(
            BOUNDARY_DENY_PREFIX + "DEPTH_EXCEEDED",
            "parser recursion limit exceeded",
        ) from None
    except json.JSONDecodeError as exc:
        raise Deny(BOUNDARY_DENY_PREFIX + "BAD_JSON", str(exc)) from None

    _check_depth(env)
    return env


def verify_envelope_bounded(
    raw: bytes,
    verify_signature: Callable[[str, bytes, bytes], bool],
) -> estate_kernel.VerifyResult:
    """Parse bounded, then delegate to the imported kernel's verifier."""
    env = parse_estate_envelope_bytes(raw)
    return estate_kernel.verify_envelope(env, verify_signature)


def load_envelope_file(path: str) -> bytes:
    """Read an envelope file with the same hard size cap."""
    with open(path, "rb") as handle:
        raw = handle.read(MAX_ENVELOPE_BYTES + 1)
    if len(raw) > MAX_ENVELOPE_BYTES:
        raise Deny(
            BOUNDARY_DENY_PREFIX + "ENVELOPE_TOO_LARGE",
            "file exceeds " + str(MAX_ENVELOPE_BYTES) + " bytes",
        )
    return raw
