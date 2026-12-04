"""Tests for szl_receipt_verifier.verify (structural checks only)."""

from __future__ import annotations

import base64
import hashlib
import json

import pytest

from szl_receipt_verifier.verify import (
    DSSE_PAYLOAD_TYPE,
    StructuralError,
    pae,
    verify_structure,
)


def make_envelope(digest_hex: str, payload_type: str = DSSE_PAYLOAD_TYPE) -> dict:
    statement = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": "artifact.bin", "digest": {"sha256": digest_hex}}],
        "predicateType": "szl.receipt/v1",
        "predicate": {"status": "MEASURED"},
    }
    payload = json.dumps(statement).encode()
    return {
        "payloadType": payload_type,
        "payload": base64.b64encode(payload).decode(),
    }


def test_valid_envelope_passes_structure():
    digest = hashlib.sha256(b"artifact").hexdigest()
    report = verify_structure(make_envelope(digest))
    assert report["ok"] is True
    assert report["checks"]["payload_type"] == DSSE_PAYLOAD_TYPE
    assert report["subject_sha256"] == digest
    assert report["checks"]["signature_verified"] is False


def test_wrong_payload_type_fails():
    digest = hashlib.sha256(b"artifact").hexdigest()
    env = make_envelope(digest, payload_type="application/vnd.unknown+json")
    with pytest.raises(StructuralError):
        verify_structure(env)


def test_invalid_base64_fails():
    digest = hashlib.sha256(b"artifact").hexdigest()
    env = make_envelope(digest)
    env["payload"] = "!!!not-base64!!!"
    with pytest.raises(StructuralError):
        verify_structure(env)


def test_non_json_payload_fails():
    env = {
        "payloadType": DSSE_PAYLOAD_TYPE,
        "payload": base64.b64encode(b"not json").decode(),
    }
    with pytest.raises(StructuralError):
        verify_structure(env)


def test_missing_field_fails():
    with pytest.raises(StructuralError):
        verify_structure({"payloadType": DSSE_PAYLOAD_TYPE})


def test_pae_matches_dsse_v1():
    payload = b'{"a":1}'
    expected = (
        b"DSSEv1 "
        + str(len(DSSE_PAYLOAD_TYPE)).encode()
        + b" "
        + DSSE_PAYLOAD_TYPE.encode()
        + b" "
        + str(len(payload)).encode()
        + b" "
        + payload
    )
    assert pae(DSSE_PAYLOAD_TYPE.encode(), payload) == expected


def test_statement_without_digest_is_reported_not_fatal():
    statement = {"_type": "https://in-toto.io/Statement/v1", "subject": []}
    env = {
        "payloadType": DSSE_PAYLOAD_TYPE,
        "payload": base64.b64encode(json.dumps(statement).encode()).decode(),
    }
    report = verify_structure(env)
    assert report["ok"] is True
    assert report["checks"]["subject_sha256_present"] is False
