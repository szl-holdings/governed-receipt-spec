#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 SZL Holdings
"""Replay the estate-kernel conformance corpus (conformance/estate-kernel/).

Deterministic, stdlib-only: no network, no clock, no randomness. Every
fixture is constructed from declarative data, run through estate_boundary
and estate_kernel, and its outcome compared against the typed expectation.
A fixture passes only when the observed result AND (for denials) the exact
typed deny reason match. Any mismatch, schema violation, or unknown deny
reason fails the replay and exits nonzero.

Output contract: one line per fixture ("<name> PASS|FAIL <detail>"), then
"ESTATE-CONFORMANCE <passed>/<total>", exit 0 only if all passed.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import sys
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import estate_boundary  # noqa: E402
import estate_kernel  # noqa: E402
DEFAULT_FIXTURES = ROOT / "conformance" / "estate-kernel" / "fixtures.json"

# Audit set (enforced at load time): every deny_reason declared by a fixture
# must be a typed reason that actually exists in the imported modules.
KERNEL_DENY_REASONS = frozenset({
    "BAD_ENVELOPE", "ENVELOPE_SCHEMA", "PAYLOAD_TYPE_MISMATCH", "BAD_BASE64",
    "NO_SIGNATURES", "BAD_PAYLOAD_JSON", "BAD_STATEMENT", "BAD_STATEMENT_TYPE",
    "PREDICATE_TYPE_NOT_ALLOWED", "BAD_SUBJECT", "HASH_ALG_NOT_ALLOWED",
    "BAD_DIGEST", "BAD_PREDICATE", "NON_CANONICAL_PAYLOAD",
    "BAD_SIGNATURE_ENTRY", "BAD_KEYID", "BAD_SIG_BASE64", "SIGNATURE_REJECTED",
    "BAD_PREV_DIGEST", "BROKEN_CHAIN",
})
BOUNDARY_DENY_REASONS = frozenset({
    "ESTATE_BOUNDARY_" + r for r in (
        "BAD_INPUT", "ENVELOPE_TOO_LARGE", "BAD_UTF8", "DUPLICATE_MEMBER",
        "NON_FINITE_NUMBER", "DEPTH_EXCEEDED", "BAD_JSON",
    )
})
KNOWN_DENY_REASONS = KERNEL_DENY_REASONS | BOUNDARY_DENY_REASONS


def _keys_from_hex(mapping: Mapping[str, str]) -> Dict[str, bytes]:
    return {keyid: bytes.fromhex(hexstr) for keyid, hexstr in mapping.items()}


def _sign_payload(payload: bytes, keyid: str, key: bytes) -> Dict[str, Any]:
    sig = hmac.new(key, estate_kernel.signing_pae(payload), hashlib.sha256).digest()
    return {
        "payloadType": estate_kernel.PAYLOAD_TYPE,
        "payload": base64.b64encode(payload).decode("ascii"),
        "signatures": [{"keyid": keyid, "sig": base64.b64encode(sig).decode("ascii")}],
    }


def _envelope_bytes(env: Mapping[str, Any]) -> bytes:
    return json.dumps(env, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _apply_post_sign(env: Dict[str, Any], ops: List[Mapping[str, Any]]) -> Dict[str, Any]:
    for op in ops:
        name = op["op"]
        if name == "replace_payload_with_statement":
            payload = estate_kernel.canonical_json(dict(op["statement"]))
            env["payload"] = base64.b64encode(payload).decode("ascii")
        elif name == "set_envelope_member":
            env[op["name"]] = op["value"]
        elif name == "set_signatures":
            env["signatures"] = op["value"]
        elif name == "set_signature_entry":
            env["signatures"][op["index"]] = op["value"]
        elif name == "set_signature_entry_member":
            env["signatures"][op["index"]][op["name"]] = op["value"]
        else:
            raise ValueError("unknown post_sign op: " + repr(name))
    return env


def _build_chain(records: List[Mapping[str, Any]]) -> estate_kernel.EstateChain:
    chain = estate_kernel.EstateChain()
    for record in records:
        chain.append(dict(record["event"]))
    return chain


def _construct_raw(construct: Mapping[str, Any]) -> bytes:
    if "raw_utf8" in construct:
        return str(construct["raw_utf8"]).encode("utf-8")
    if "raw_hex" in construct:
        return bytes.fromhex(construct["raw_hex"])
    generator = construct["generator"]
    op = generator["op"]
    if op == "repeat_byte":
        if generator["max_envelope_bytes"] != estate_boundary.MAX_ENVELOPE_BYTES:
            raise ValueError("fixture max_envelope_bytes disagrees with estate_boundary.MAX_ENVELOPE_BYTES")
        if generator["count"] != generator["max_envelope_bytes"] + 1:
            raise ValueError("fixture count must be max_envelope_bytes + 1")
        return bytes.fromhex(generator["byte_hex"]) * generator["count"]
    if op == "nested_array":
        depth = generator["depth"]
        if depth != estate_boundary.MAX_JSON_DEPTH + 1:
            raise ValueError("fixture depth must be MAX_JSON_DEPTH + 1")
        return (b"[" * depth) + str(generator["leaf_utf8"]).encode("utf-8") + (b"]" * depth)
    raise ValueError("unknown boundary construct")


def run_fixture(fixture: Mapping[str, Any]) -> Tuple[bool, str]:
    kind = fixture["kind"]
    construct = fixture["construct"]
    expected = fixture["expected_outcome"]
    expected_result = expected["result"]
    expected_reason = expected.get("deny_reason")
    verifier: Optional[Callable[[str, bytes, bytes], bool]] = None

    if kind == "pae":
        payload = str(construct["payload_utf8"]).encode("utf-8")
        observed_hex = estate_kernel.signing_pae(payload).hex()
        if observed_hex == construct["expected_pae_hex"].lower():
            return True, "pae hex match"
        return False, "pae hex mismatch: " + observed_hex

    if kind == "envelope":
        try:
            if construct["mode"] == "signed_statement":
                signing = construct["signing"]
                statement = dict(construct["statement"])
                if "predicate_nested_arrays" in construct:
                    spec = construct["predicate_nested_arrays"]
                    depth = int(spec["depth"])
                    if depth <= estate_boundary.MAX_JSON_DEPTH:
                        raise ValueError("predicate_nested_arrays depth must exceed MAX_JSON_DEPTH")
                    node: Any = spec.get("leaf", 0)
                    for _ in range(depth):
                        node = [node]
                    statement["predicate"] = {"deep": node}
                # Construction itself is fail-closed: make_envelope validates
                # the statement before signing, so invalid statements Deny
                # here with the same typed reason the fixture expects.
                env = estate_kernel.make_envelope(
                    statement,
                    signing["keyid"],
                    bytes.fromhex(signing["key_hex"]),
                )
                env = _apply_post_sign(env, construct.get("post_sign", []))
            elif construct["mode"] == "signed_payload":
                signing = construct["signing"]
                payload = str(construct["payload_utf8"]).encode("utf-8")
                env = _sign_payload(payload, signing["keyid"], bytes.fromhex(signing["key_hex"]))
            else:
                return False, "unknown envelope mode: " + repr(construct["mode"])
            verifier = estate_kernel.hmac_verifier(_keys_from_hex(construct["verification_keys"]))
            raw = _envelope_bytes(env)
            result = estate_boundary.verify_envelope_bounded(raw, verifier)
        except estate_kernel.Deny as exc:
            return _compare_denial(expected_result, expected_reason, "DENIED", exc.reason, exc.detail)
        return _compare_verified(expected_result, result, fixture.get("expected_keyids"))

    if kind == "chain":
        chain = _build_chain(construct["records"])
        for op in construct.get("post_build", []):
            if op["op"] == "replace_event":
                chain.events[op["record_index"]] = dict(op["replacement_event"])
            else:
                return False, "unknown chain post_build op: " + repr(op["op"])
        try:
            chain.verify()
        except estate_kernel.Deny as exc:
            return _compare_denial(expected_result, expected_reason, "DENIED", exc.reason, exc.detail)
        return _compare_verified(expected_result, None, None)

    if kind == "attest":
        inner = construct["chain"]
        chain = _build_chain(inner["records"])
        attest_with = construct["attest_with"]
        env = estate_kernel.attest_chain(
            chain, attest_with["keyid"], bytes.fromhex(attest_with["key_hex"])
        )
        verifier = estate_kernel.hmac_verifier(_keys_from_hex(construct["verification_keys"]))
        raw = _envelope_bytes(env)
        try:
            result = estate_boundary.verify_envelope_bounded(raw, verifier)
        except estate_kernel.Deny as exc:
            return _compare_denial(expected_result, expected_reason, "DENIED", exc.reason, exc.detail)
        return _compare_verified(expected_result, result, fixture.get("expected_keyids"))

    if kind == "boundary":
        raw = _construct_raw(construct)
        try:
            estate_boundary.parse_estate_envelope_bytes(raw)
        except estate_kernel.Deny as exc:
            return _compare_denial(expected_result, expected_reason, "DENIED", exc.reason, exc.detail)
        return _compare_verified(expected_result, None, None)

    return False, "unknown fixture kind: " + repr(kind)


def _compare_denial(expected_result, expected_reason, observed_result, observed_reason, detail):
    if expected_result != observed_result:
        return False, "expected " + str(expected_result) + " but observed VERIFIED"
    if expected_reason != observed_reason:
        return False, "deny reason mismatch: expected " + repr(expected_reason) + " got " + repr(observed_reason)
    return True, "DENIED " + observed_reason + (" (" + detail + ")" if detail else "")


def _compare_verified(expected_result, result, expected_keyids):
    if expected_result != "VERIFIED":
        return False, "expected DENIED " + str(expected_result) + " but observed VERIFIED"
    if expected_keyids is not None and result is not None:
        if list(result.keyids) != list(expected_keyids):
            return False, "keyids mismatch: expected " + repr(list(expected_keyids)) + " got " + repr(list(result.keyids))
    return True, "VERIFIED" if result is not None else "VERIFIED (no result object)"


def load_corpus(path: Path) -> List[Mapping[str, Any]]:
    doc = json.loads(path.read_text(encoding="utf-8"))
    fixtures = doc["fixtures"]
    names = set()
    for fixture in fixtures:
        name = fixture["name"]
        if name in names:
            raise ValueError("duplicate fixture name: " + name)
        names.add(name)
        expected = fixture["expected_outcome"]
        if expected["result"] not in ("VERIFIED", "DENIED"):
            raise ValueError(name + ": bad expected result")
        if expected["result"] == "DENIED":
            reason = expected.get("deny_reason")
            if not isinstance(reason, str) or reason not in KNOWN_DENY_REASONS:
                raise ValueError(name + ": deny_reason not in audited constant set: " + repr(reason))
        elif expected.get("deny_reason") is not None:
            raise ValueError(name + ": VERIFIED fixture must not declare deny_reason")
    return fixtures


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Replay the estate-kernel conformance corpus.")
    parser.add_argument("--fixtures", type=Path, default=DEFAULT_FIXTURES)
    args = parser.parse_args(argv)

    fixtures = load_corpus(args.fixtures)
    passed = 0
    failures = 0
    for fixture in fixtures:
        try:
            ok, detail = run_fixture(fixture)
        except Exception as exc:  # fail-closed: any defect is a failure
            ok, detail = False, "EXCEPTION " + type(exc).__name__ + ": " + str(exc)[:200]
        status = "PASS" if ok else "FAIL"
        if ok:
            passed += 1
        else:
            failures += 1
        print(fixture["name"] + " " + status + " " + detail)
    print("ESTATE-CONFORMANCE " + str(passed) + "/" + str(len(fixtures)))
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
