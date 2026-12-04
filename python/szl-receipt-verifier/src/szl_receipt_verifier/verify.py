"""Structural verifier for DSSE in-toto receipt envelopes (szl.receipt/v1).

STATUS: SKELETON (0.0.1). This module verifies envelope STRUCTURE only:

- the envelope is a JSON object with ``payloadType`` and ``payload``;
- ``payloadType`` is the DSSE in-toto payload type;
- ``payload`` is valid base64 decoding to a JSON in-toto statement;
- the decoded statement's ``subject[0].digest.sha256`` (when present)
  binds the statement to an artifact digest;
- DSSE PAE (pre-authentication encoding) can be constructed for the
  signature rung that is NOT implemented here.

It does NOT verify signatures. Public-key binding and signature
verification are the owner-gated next rung. Do not treat this module
as a security boundary.
"""

from __future__ import annotations

import base64
import binascii
import json
from typing import Any

DSSE_PAYLOAD_TYPE = "application/vnd.in-toto+json"
SCHEMA = "szl.receipt-verify/v1"


class StructuralError(ValueError):
    """Raised when a receipt envelope fails a structural check."""


def load_envelope(data: "str | bytes | dict[str, Any]") -> dict[str, Any]:
    """Parse and minimally validate an envelope object."""
    if isinstance(data, (str, bytes)):
        try:
            obj = json.loads(data)
        except json.JSONDecodeError as exc:
            raise StructuralError("envelope is not valid JSON") from exc
    else:
        obj = data
    if not isinstance(obj, dict):
        raise StructuralError("envelope must be a JSON object")
    for key in ("payloadType", "payload"):
        if key not in obj:
            raise StructuralError(f"envelope missing required field {key!r}")
    return obj


def check_payload_type(envelope: dict[str, Any]) -> str:
    """Require the DSSE in-toto payload type."""
    if envelope["payloadType"] != DSSE_PAYLOAD_TYPE:
        raise StructuralError(
            f"payloadType must be {DSSE_PAYLOAD_TYPE!r}, "
            f"got {envelope['payloadType']!r}"
        )
    return envelope["payloadType"]


def decode_payload(envelope: dict[str, Any]) -> bytes:
    """Decode the base64 payload."""
    try:
        return base64.b64decode(envelope["payload"], validate=True)
    except (binascii.Error, ValueError) as exc:
        raise StructuralError("payload is not valid base64") from exc


def parse_statement(payload: bytes) -> dict[str, Any]:
    """Parse the decoded payload as a JSON in-toto statement."""
    try:
        statement = json.loads(payload)
    except json.JSONDecodeError as exc:
        raise StructuralError("payload does not decode to JSON") from exc
    if not isinstance(statement, dict):
        raise StructuralError("in-toto statement must be a JSON object")
    for key in ("_type", "subject"):
        if key not in statement:
            raise StructuralError(f"in-toto statement missing {key!r}")
    return statement


def subject_digest_sha256(statement: dict[str, Any]) -> "str | None":
    """Return the first subject's sha256 digest, or None when absent."""
    subjects = statement.get("subject") or []
    if not isinstance(subjects, list) or not subjects:
        return None
    first = subjects[0]
    if not isinstance(first, dict):
        return None
    digest = first.get("digest") or {}
    if not isinstance(digest, dict):
        return None
    value = digest.get("sha256")
    if not isinstance(value, str):
        return None
    return value


def pae(payload_type: bytes, payload: bytes) -> bytes:
    """DSSE pre-authentication encoding.

    ``DSSEv1 <len(type)> <type> <len(payload)> <payload>``
    """
    return (
        b"DSSEv1 "
        + str(len(payload_type)).encode()
        + b" "
        + payload_type
        + b" "
        + str(len(payload)).encode()
        + b" "
        + payload
    )


def verify_structure(data: "str | bytes | dict[str, Any]") -> dict[str, Any]:
    """Run all structural checks and return a machine-readable report.

    Raises StructuralError on the first failed check. This function
    verifies structure only; it does not verify any signature.
    """
    envelope = load_envelope(data)
    payload_type = check_payload_type(envelope)
    payload = decode_payload(envelope)
    statement = parse_statement(payload)
    digest = subject_digest_sha256(statement)
    encoding = pae(payload_type.encode(), payload)
    return {
        "schema": SCHEMA,
        "ok": True,
        "checks": {
            "envelope_object": True,
            "payload_type": payload_type,
            "payload_base64": True,
            "payload_json_statement": True,
            "subject_sha256_present": digest is not None,
            "signature_verified": False,
        },
        "subject_sha256": digest,
        "pae_sha256": __import__("hashlib").sha256(encoding).hexdigest(),
        "limits": [
            "structure only; no signature verification",
            "not a security boundary",
        ],
    }
