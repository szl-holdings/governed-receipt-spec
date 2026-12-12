# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 SZL Holdings
"""estate-receipt-kernel: strict, fail-closed receipt verification kernel.

Scope (honest):
- Envelope verification under the estate-dsse-v1 profile: DSSE-inspired,
  fully specified here, pinned by golden test vectors. NO byte-level
  interop claim against securesystemslib DSSE.
- Typed statements (estate-statement/v1) with an allowlisted predicate set,
  in the spirit of in-toto.
- Content-addressed subject binding: a subject digest is the sha256 of the
  named content.
- ESTATEv1 hash chain: h_i = H("ESTATEv1" || h_{i-1} || canonical(event_i)).
- The built-in verifier is HMAC-SHA256, a MAC, not an asymmetric signature.
  Asymmetric verifiers (Ed25519/ECDSA) plug in via verify_signature=.
- This kernel establishes RECORD INTEGRITY only. It does not establish the
  semantic truth of any predicate. CPU reference; no performance claim.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Mapping

KERNEL_VERSION = "estate-receipt-kernel/0.1.0"
PAYLOAD_TYPE = "estate-dsse-v1"
STATEMENT_TYPE = "estate-statement/v1"
CHAIN_LABEL = "ESTATEv1"
GENESIS_DIGEST = hashlib.sha256(b"ESTATEv1-genesis").hexdigest()

ALLOWED_PREDICATE_TYPES = frozenset({
    "estate/event/v1",
    "estate/attestation/v1",
    "estate/witness/v1",
    "estate/deny/v1",
})
ALLOWED_HASH_ALGS = frozenset({"sha256"})
ENVELOPE_KEYS = frozenset({"payloadType", "payload", "signatures"})


class Deny(Exception):
    """Fail-closed verification refusal with a machine-readable reason."""

    def __init__(self, reason: str, detail: str = "") -> None:
        super().__init__("DENY " + reason + (": " + detail if detail else ""))
        self.reason = reason
        self.detail = detail


def canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _le32(n: int) -> bytes:
    if not 0 <= n < 2 ** 32:
        raise ValueError("length out of range")
    return n.to_bytes(4, "little")


def signing_pae(payload: bytes) -> bytes:
    """estate-dsse-v1 PAE: b"DSSEv1" || le32(len(payload)) || payload || le32(0).

    The signature slot carries the empty placeholder at signing time (this
    profile's explicit resolution of the DSSE signature-slot circularity).
    """
    return b"DSSEv1" + _le32(len(payload)) + payload + _le32(0)


def _is_hex64(value: Any) -> bool:
    return (
        isinstance(value, str)
        and len(value) == 64
        and all(c in "0123456789abcdef" for c in value)
    )


def bind_subject(name: str, content: bytes) -> Dict[str, Any]:
    """Content-addressed subject: digest is the sha256 of content."""
    if not isinstance(name, str) or not name:
        raise ValueError("subject name must be a non-empty string")
    return {"name": name, "digest": {"sha256": hashlib.sha256(content).hexdigest()}}


def validate_statement(stmt: Any) -> None:
    if not isinstance(stmt, Mapping):
        raise Deny("BAD_STATEMENT", "not an object")
    if stmt.get("_type") != STATEMENT_TYPE:
        raise Deny("BAD_STATEMENT_TYPE", repr(stmt.get("_type")))
    predicate_type = stmt.get("predicateType")
    if predicate_type not in ALLOWED_PREDICATE_TYPES:
        raise Deny("PREDICATE_TYPE_NOT_ALLOWED", repr(predicate_type))
    subjects = stmt.get("subject")
    if not isinstance(subjects, list) or not subjects:
        raise Deny("BAD_SUBJECT", "subject must be a non-empty list")
    for subject in subjects:
        if not isinstance(subject, Mapping):
            raise Deny("BAD_SUBJECT", "entry not an object")
        if not isinstance(subject.get("name"), str) or not subject["name"]:
            raise Deny("BAD_SUBJECT", "name missing")
        digests = subject.get("digest")
        if not isinstance(digests, Mapping) or not digests:
            raise Deny("BAD_SUBJECT", "digest map missing")
        for alg, value in digests.items():
            if alg not in ALLOWED_HASH_ALGS:
                raise Deny("HASH_ALG_NOT_ALLOWED", repr(alg))
            if not _is_hex64(value):
                raise Deny("BAD_DIGEST", repr(alg))
    if not isinstance(stmt.get("predicate"), Mapping):
        raise Deny("BAD_PREDICATE", "predicate must be an object")


def make_envelope(stmt: Mapping, keyid: str, key: bytes) -> Dict[str, Any]:
    """Build a valid envelope: canonical payload + HMAC-SHA256 over the PAE."""
    validate_statement(dict(stmt))
    payload = canonical_json(dict(stmt))
    sig = hmac.new(key, signing_pae(payload), hashlib.sha256).digest()
    return {
        "payloadType": PAYLOAD_TYPE,
        "payload": base64.b64encode(payload).decode("ascii"),
        "signatures": [{"keyid": keyid, "sig": base64.b64encode(sig).decode("ascii")}],
    }


@dataclass(frozen=True)
class VerifyResult:
    status: str
    keyids: List[str]


def hmac_verifier(keys: Mapping[str, bytes]) -> Callable[[str, bytes, bytes], bool]:
    """Built-in verifier: HMAC-SHA256 (a MAC, not an asymmetric signature)."""

    def verify(keyid: str, pae_bytes: bytes, sig_bytes: bytes) -> bool:
        key = keys.get(keyid)
        if key is None:
            return False
        expected = hmac.new(key, pae_bytes, hashlib.sha256).digest()
        return hmac.compare_digest(expected, sig_bytes)

    return verify


def verify_envelope(env: Any, verify_signature: Callable[[str, bytes, bytes], bool]) -> VerifyResult:
    if not isinstance(env, Mapping):
        raise Deny("BAD_ENVELOPE", "not an object")
    extra = set(env) - ENVELOPE_KEYS
    if extra:
        raise Deny("ENVELOPE_SCHEMA", "unexpected keys: " + ",".join(sorted(extra)))
    if env.get("payloadType") != PAYLOAD_TYPE:
        raise Deny("PAYLOAD_TYPE_MISMATCH", repr(env.get("payloadType")))
    try:
        payload = base64.b64decode(env.get("payload"), validate=True)
    except (binascii.Error, TypeError, ValueError) as exc:
        raise Deny("BAD_BASE64", str(exc)) from None
    signatures = env.get("signatures")
    if not isinstance(signatures, list) or not signatures:
        raise Deny("NO_SIGNATURES")
    try:
        stmt = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise Deny("BAD_PAYLOAD_JSON", str(exc)) from None
    validate_statement(stmt)
    if canonical_json(stmt) != payload:
        raise Deny("NON_CANONICAL_PAYLOAD")
    pae_bytes = signing_pae(payload)
    verified: List[str] = []
    for entry in signatures:
        if not isinstance(entry, Mapping) or set(entry) != {"keyid", "sig"}:
            raise Deny("BAD_SIGNATURE_ENTRY")
        keyid = entry.get("keyid")
        if not isinstance(keyid, str) or not keyid:
            raise Deny("BAD_KEYID")
        try:
            sig_bytes = base64.b64decode(entry.get("sig"), validate=True)
        except (binascii.Error, TypeError, ValueError) as exc:
            raise Deny("BAD_SIG_BASE64", str(exc)) from None
        if not verify_signature(keyid, pae_bytes, sig_bytes):
            raise Deny("SIGNATURE_REJECTED", keyid)
        verified.append(keyid)
    return VerifyResult("VERIFIED", verified)


def chain_step(prev_digest: str, event: Mapping) -> str:
    if not _is_hex64(prev_digest):
        raise Deny("BAD_PREV_DIGEST", repr(prev_digest[:16]))
    h = hashlib.sha256()
    h.update(CHAIN_LABEL.encode("ascii"))
    h.update(bytes.fromhex(prev_digest))
    h.update(canonical_json(event))
    return h.hexdigest()


@dataclass
class EstateChain:
    """ESTATEv1 hash chain: h_i = H("ESTATEv1" || h_{i-1} || canonical(event_i))."""

    events: List[Mapping] = field(default_factory=list)
    head: str = GENESIS_DIGEST

    def append(self, event: Mapping) -> str:
        self.head = chain_step(self.head, event)
        self.events.append(event)
        return self.head

    def verify(self) -> None:
        digest = GENESIS_DIGEST
        for event in self.events:
            digest = chain_step(digest, event)
        if digest != self.head:
            raise Deny("BROKEN_CHAIN", "recomputed head does not match")


def attest_chain(chain: EstateChain, keyid: str, key: bytes) -> Dict[str, Any]:
    """Envelope whose statement binds the chain head as its subject."""
    stmt = {
        "_type": STATEMENT_TYPE,
        "predicateType": "estate/attestation/v1",
        "subject": [bind_subject("estate-chain-head", bytes.fromhex(chain.head))],
        "predicate": {
            "kernel": KERNEL_VERSION,
            "chain_label": CHAIN_LABEL,
            "chain_length": len(chain.events),
        },
    }
    return make_envelope(stmt, keyid, key)


def selfcheck() -> Dict[str, Any]:
    key = b"estate-selfcheck-key"
    env = make_envelope(
        {
            "_type": STATEMENT_TYPE,
            "predicateType": "estate/event/v1",
            "subject": [bind_subject("selfcheck", b"estate-receipt-kernel")],
            "predicate": {"kind": "selfcheck"},
        },
        "k1",
        key,
    )
    result = verify_envelope(env, hmac_verifier({"k1": key}))
    chain = EstateChain()
    chain.append({"n": 1})
    chain.verify()
    if result.status != "VERIFIED":
        return {"ok": False, "kernel": KERNEL_VERSION}
    return {"ok": True, "kernel": KERNEL_VERSION, "profile": PAYLOAD_TYPE}
