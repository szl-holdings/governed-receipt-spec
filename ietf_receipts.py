"""IETF attestation-receipts aligned canonicalisation, request hashing and
fail-closed receipt validation for governed-receipt-spec.

Absorbed from draft-chueayen-attestation-receipts-02 (Enforcement Attestation
Receipts for AI Inference Decisions), August 2026.
Doctrine: fail-closed. No manufactured green. Unknown suite -> reject.

Rules implemented (draft section references in comments):
- v names the COMPLETE cryptographic suite; algorithm MUST be selected from
  v, never inferred from signature length (S5.1).
- request_hash = SHA-256, 64 lowercase hex, over the request body serialised
  with the same canonicalisation algorithm as the payload, including the
  number rule (S5.2).
- Strings literal UTF-8; \\uXXXX escaping of non-ASCII MUST NOT be done; only
  RFC 8259 required escapes are permitted (S5.3).
- Numbers in exponential range SHOULD be rounded before hashing (S5.2).
- Verification MUST-checks on required fields and types (S6).
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Callable, Dict, Optional

# Suites named by the receipt version field (S5.1). A verifier MUST select
# the suite from v and MUST reject unknown suites.
SUITE_V1_ED25519 = "1"
KNOWN_SUITES = {SUITE_V1_ED25519: "ed25519/rfc8032"}

_HEX64 = re.compile(r"^[0-9a-f]{64}$")
# RFC 8259 required escapes only; non-ASCII stays literal UTF-8 (S5.3).

class ReceiptError(Exception):
    """Raised when a receipt fails validation. Fail-closed: no lenient path."""

def round_floats(value: Any, sig_digits: int = 12) -> Any:
    """S5.2 number rule: round exponential-range numbers before hashing.

    temperature/top_p style floats are rounded to sig_digits significant
    digits so both issuer and verifier produce identical canonical bytes.
    """
    if isinstance(value, bool):
        return value
    if isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            raise ReceiptError("NaN/Infinity not canonicalisable")
        r = round(value, sig_digits)
        # normalise -0.0 to 0.0 so signed zeros hash identically
        return r + 0.0
    if isinstance(value, dict):
        return {k: round_floats(v, sig_digits) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [round_floats(v, sig_digits) for v in value]
    return value

def canonicalize(value: Any) -> bytes:
    """Canonical JSON bytes per draft S5.2/S5.3.

    - literal UTF-8 strings (ensure_ascii=False), RFC 8259 required escapes only
    - number rule applied (round_floats)
    - no insignificant whitespace, stable key order (sorted, as in the draft's
      canonicalisation example)
    """
    prepared = round_floats(value)
    return json.dumps(
        prepared,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
        allow_nan=False,
    ).encode("utf-8")

def request_hash(request_body: Any) -> str:
    """SHA-256 over the canonicalised request body, 64 lowercase hex (S5.2)."""
    return hashlib.sha256(canonicalize(request_body)).hexdigest()

def validate_receipt(
    receipt: Dict[str, Any],
    *,
    verify_signature: Optional[Callable[[bytes, str, str], bool]] = None,
) -> bool:
    """Fail-closed receipt validation per draft S6.

    verify_signature(canonical_payload_bytes, public_key, signature) -> bool
    must implement the suite named by receipt['v']. When no verifier for the
    suite is available this function rejects (fail-closed), it never guesses.

    Returns True only when every check passes.
    Raises ReceiptError with a reason otherwise.
    """
    if not isinstance(receipt, dict):
        raise ReceiptError("receipt must be a JSON object")

    # v selects the complete cryptographic suite (S5.1)
    v = receipt.get("v")
    if v not in KNOWN_SUITES:
        raise ReceiptError(f"unknown suite v={v!r}: reject, do not guess")
    if verify_signature is None:
        raise ReceiptError("no signature verifier supplied: reject")

    rh = receipt.get("request_hash")
    if not isinstance(rh, str) or not _HEX64.match(rh):
        raise ReceiptError("request_hash must be 64 lowercase hex characters")

    for field in ("public_key", "signature"):
        val = receipt.get(field)
        if not isinstance(val, str) or not val:
            raise ReceiptError(f"missing or mistyped field: {field}")

    # Signature is over the canonical payload with the receipt's own
    # signature field removed (the draft signs the payload, then places the
    # signature). Rebuild payload bytes deterministically.
    payload = {k: w for k, w in receipt.items() if k != "signature"}
    canonical_payload = canonicalize(payload)

    sig = receipt["signature"]
    if not verify_signature(canonical_payload, receipt["public_key"], sig):
        raise ReceiptError("signature verification failed")

    return True

def verify_request_binding(receipt: Dict[str, Any], request_body: Any) -> bool:
    """Confirm request_hash matches a held original request (S5.2).

    A verifier that holds the original request can reproduce the digest.
    """
    rh = receipt.get("request_hash")
    if not isinstance(rh, str) or not _HEX64.match(rh):
        raise ReceiptError("request_hash must be 64 lowercase hex characters")
    if request_hash(request_body) != rh:
        raise ReceiptError("request_hash does not bind this request body")
    return True
