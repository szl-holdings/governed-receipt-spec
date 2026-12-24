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
  Every holder of the verification secret can forge receipts. This
  establishes record integrity only, not signer identity, non-repudiation,
  predicate truth, or any DSSE/in-toto wire interoperability.

Hardening (2026-12-12 red-team lap, kimi + nemotron seats):

- Numeric tokens are length-capped and finite-checked (parse_int and
  parse_float hooks): 1e999-style overflow and bignum-DoS integer literals
  deny with typed reasons instead of silently producing inf or huge ints.
- A UTF-8 BOM denies with ESTATE_BOUNDARY_BAD_UTF8.
- Isolated UTF-16 surrogate code points deny with
  ESTATE_BOUNDARY_BAD_JSON (they would otherwise reach the frozen kernel's
  canonical encoder and raise a non-Deny exception).
- The payload inside the envelope (base64-decoded statement bytes) is
  preflighted with the same bounded machinery before kernel delegation, so
  the depth cap, numeric policy, and surrogate policy apply inside the
  payload too, and the frozen kernel's unbounded json.loads never sees a
  document outside these bounds.
- A non-string predicateType in an otherwise estate-shaped statement is
  denied with the kernel's own typed reason (PREDICATE_TYPE_NOT_ALLOWED)
  instead of escaping as a TypeError from the frozen allowlist check.
- The depth walk uses iterator-based traversal, so auxiliary traversal
  storage tracks active depth rather than the width of the widest
  container.
"""

from __future__ import annotations

import base64
import binascii
import json
import math
from typing import Any, Callable, Mapping

try:  # repo layout: estate modules live at the repository root
    import estate_kernel
    from estate_kernel import Deny
except ImportError:  # wheel layout: repo root packaged as governed_receipt_verifier
    from . import estate_kernel  # type: ignore[no-redef]
    from .estate_kernel import Deny  # type: ignore[no-redef]

# Bounded-parsing limits for estate documents at the GRS boundary.
MAX_ENVELOPE_BYTES = 1 << 20  # 1 MiB
MAX_JSON_DEPTH = 64
MAX_NUMBER_DIGITS = 64  # decimal digits allowed in one JSON number token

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


def _bounded_int(token_text: str) -> int:
    if len(token_text.lstrip("-")) > MAX_NUMBER_DIGITS:
        raise Deny(
            BOUNDARY_DENY_PREFIX + "BAD_JSON",
            "integer literal exceeds " + str(MAX_NUMBER_DIGITS) + " digits",
        )
    return int(token_text)


def _bounded_float(token_text: str) -> float:
    if len(token_text.lstrip("-")) > MAX_NUMBER_DIGITS:
        raise Deny(
            BOUNDARY_DENY_PREFIX + "BAD_JSON",
            "float literal exceeds " + str(MAX_NUMBER_DIGITS) + " digits",
        )
    value = float(token_text)
    if not math.isfinite(value):
        raise Deny(
            BOUNDARY_DENY_PREFIX + "NON_FINITE_NUMBER",
            "float literal overflows to a non-finite value: " + token_text[:32],
        )
    return value


def _reject_surrogates(text: str, where: str) -> None:
    for index, char in enumerate(text):
        code = ord(char)
        if 0xD800 <= code <= 0xDFFF:
            raise Deny(
                BOUNDARY_DENY_PREFIX + "BAD_JSON",
                where + ": isolated UTF-16 surrogate code point at offset "
                + str(index),
            )


def _reject_surrogates_obj(root: Any) -> None:
    r"""Reject isolated surrogates introduced by \\udXXX JSON escapes.

    A text-level scan cannot see surrogates that arrive as JSON escape
    sequences: they materialize only inside strings after json.loads,
    where the frozen kernel's canonical encoder (ensure_ascii=False)
    would raise a non-Deny UnicodeEncodeError. Python's JSON decoder
    pairs well-formed surrogate pairs into astral characters, so any
    remaining code point in the D800-DFFF range is isolated.
    """
    pending: list = [root]
    while pending:
        node = pending.pop()
        if isinstance(node, str):
            _reject_surrogates(node, "parsed document string")
        elif isinstance(node, Mapping):
            pending.extend(node.keys())
            pending.extend(node.values())
        elif isinstance(node, (list, tuple)):
            pending.extend(node)


def _iter_depth_check(root: Any) -> None:
    """Iterator-based depth walk.

    Auxiliary storage holds one iterator per active nesting level (O(depth)),
    not the children of the widest container. Total work stays O(nodes),
    which the input size cap already bounds.
    """
    if MAX_JSON_DEPTH < 1:
        raise Deny(BOUNDARY_DENY_PREFIX + "DEPTH_EXCEEDED", "depth cap < 1")
    pending: list = [(root, 1)]
    stack: list = []  # (child_iterator, parent_depth)
    while pending or stack:
        if pending:
            node, depth = pending.pop()
            if depth > MAX_JSON_DEPTH:
                raise Deny(
                    BOUNDARY_DENY_PREFIX + "DEPTH_EXCEEDED",
                    "nesting depth > " + str(MAX_JSON_DEPTH),
                )
            if isinstance(node, Mapping):
                stack.append((iter(node.values()), depth))
            elif isinstance(node, (list, tuple)):
                stack.append((iter(node), depth))
            continue
        iterator, parent_depth = stack[-1]
        advanced = False
        for item in iterator:
            pending.append((item, parent_depth + 1))
            advanced = True
            break
        if not advanced:
            stack.pop()


def _bounded_json_loads(text: str) -> Any:
    try:
        return json.loads(
            text,
            object_pairs_hook=_no_duplicate_keys,
            parse_constant=_reject_constant,
            parse_int=_bounded_int,
            parse_float=_bounded_float,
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
    except (ValueError, OverflowError) as exc:
        # Normalization for any numeric edge the hooks did not type.
        raise Deny(BOUNDARY_DENY_PREFIX + "BAD_JSON", str(exc)) from None


def parse_estate_envelope_bytes(raw: bytes) -> Mapping:
    """Bounded, fail-closed parse of an estate envelope document.

    Enforces, before estate_kernel sees anything: valid UTF-8 with no BOM,
    a hard size cap, duplicate-member rejection, finite and length-bounded
 numbers, strict JSON syntax with no trailing content, a hard
    nesting-depth cap, and no isolated surrogate code points.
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
    if text.startswith("\ufeff"):
        raise Deny(
            BOUNDARY_DENY_PREFIX + "BAD_UTF8",
            "UTF-8 BOM is not allowed in estate envelopes",
        )

    env = _bounded_json_loads(text)
    _iter_depth_check(env)
    _reject_surrogates(text, "envelope document")
    _reject_surrogates_obj(env)
    return env


def _preflight_payload(env: Mapping) -> None:
    """Apply the same bounded policy inside the base64 payload.

    Runs after the outer envelope parses and before kernel delegation. If
    the payload is not valid base64, the kernel's own BAD_BASE64 denial
    fires later; here we only preflight what decodes. A decoded estate
    statement is bounded-parsed with the identical machinery, and an
    estate-shaped statement with a non-string predicateType is denied with
    the kernel's own typed reason instead of escaping as a TypeError from
    the frozen allowlist membership check.
    """
    payload = env.get("payload")
    if not isinstance(payload, str):
        return
    try:
        decoded = base64.b64decode(payload, validate=True)
    except (binascii.Error, ValueError, TypeError):
        return  # kernel owns BAD_BASE64
    if len(decoded) > MAX_ENVELOPE_BYTES:
        raise Deny(
            BOUNDARY_DENY_PREFIX + "ENVELOPE_TOO_LARGE",
            "decoded payload exceeds " + str(MAX_ENVELOPE_BYTES) + " bytes",
        )
    try:
        text = decoded.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise Deny(BOUNDARY_DENY_PREFIX + "BAD_UTF8", str(exc)) from None
    _reject_surrogates(text, "payload document")
    stmt = _bounded_json_loads(text)
    _iter_depth_check(stmt)
    _reject_surrogates_obj(stmt)
    if (
        isinstance(stmt, Mapping)
        and stmt.get("_type") == estate_kernel.STATEMENT_TYPE
    ):
        predicate_type = stmt.get("predicateType")
        if "predicateType" in stmt and not isinstance(predicate_type, str):
            raise Deny(
                "PREDICATE_TYPE_NOT_ALLOWED",
                "predicateType must be a string in "
                + estate_kernel.STATEMENT_TYPE,
            )


def verify_envelope_bounded(
    raw: bytes,
    verify_signature: Callable[[str, bytes, bytes], bool],
) -> estate_kernel.VerifyResult:
    """Parse bounded, preflight the payload, then delegate to the kernel."""
    env = parse_estate_envelope_bytes(raw)
    if isinstance(env, Mapping):
        _preflight_payload(env)
    # Non-object envelopes skip preflight so the frozen kernel produces its own
    # typed BAD_ENVELOPE denial instead of a non-Deny AttributeError escaping.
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
