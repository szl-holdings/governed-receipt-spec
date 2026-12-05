#!/usr/bin/env python3
"""Build the szl-governed-receipt-profile/v1 conformance vectors.

Deterministic, offline, stdlib + pinned cryptography only. Generates the
fixtures under valid/, invalid/, gated/ plus manifest.json and a test-only
P-256 public key. The private key is generated, used to sign one fixture,
and never persisted.

Honesty: every fixture is replayed against ../../verify.py by the test suite;
expected verdicts in manifest.json are the verifier's actual behavior, not
aspirations. The 'reordered' vector intentionally records PASS because
verify.py restores chain order by sorting on seq (disclosed in the README).
"""
import base64
import hashlib
import json
import os

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

DIR = os.path.dirname(os.path.abspath(__file__))
KEYS = os.path.join(DIR, "keys")
ZERO = "0" * 64
PROFILE = "szl-governed-receipt-profile/v1"


def canon(obj):
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def dsse_pae(payload_type, body):
    return (b"DSSEv1 " + str(len(payload_type.encode("utf-8"))).encode("ascii")
            + b" " + payload_type.encode("utf-8")
            + b" " + str(len(body)).encode("ascii") + b" " + body)


def decision(seq, prev, profile=PROFILE):
    d = {
        "action": "conformance-fixture",
        "ns": "szl-receipt-v1",
        "seq": seq,
        "prev": prev,
        "digest": "",
        "payload_digest": "",
        "ts": "2026-12-05T04:00:00Z",
        "profile": profile,
    }
    body = canon({k: v for k, v in d.items() if k != "digest"})
    d["payload_digest"] = sha256_hex(body)
    d["digest"] = sha256_hex((d["payload_digest"] + prev).encode("utf-8"))
    return d


def chain(n):
    ds = []
    prev = ZERO
    for i in range(n):
        d = decision(i, prev)
        ds.append(d)
        prev = d["digest"]
    return ds


def lake(d):
    return {"id": "vec-" + d["digest"][:12], "kind": "receipt", "payload": d}


def signed_envelope(d, private_key, ptype="application/vnd.szl.receipt+json"):
    body = canon(d)
    pae = dsse_pae(ptype, body)
    sig = private_key.sign(pae, ec.ECDSA(hashes.SHA256()))
    return {
        "payloadType": ptype,
        "payload": base64.b64encode(body).decode("ascii"),
        "signatures": [{"keyid": "szl-receipt-v1-test-only", "sig": base64.b64encode(sig).decode("ascii")}],
        "_pae_sha256": sha256_hex(pae),
        "signed": True,
    }


def write_json(path, obj):
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(obj, fh, indent=1)
        fh.write("\n")


def write_raw(path, text):
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def main():
    for sub in ("valid", "invalid", "gated", "keys"):
        os.makedirs(os.path.join(DIR, sub), exist_ok=True)

    private_key = ec.generate_private_key(ec.SECP256R1())
    public_pem = private_key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")
    with open(os.path.join(KEYS, "test-p256.pub"), "w", encoding="ascii", newline="\n") as fh:
        fh.write(public_pem)

    good = chain(3)
    d0, d1, d2 = good

    # valid/mixed-signing.json: signed DSSE receipt (seq 0) + unsigned lake receipt (seq 1)
    write_json(os.path.join(DIR, "valid", "mixed-signing.json"),
               [signed_envelope(d0, private_key), lake(d1)])

    # valid/signature-verified.json: single genuinely signed receipt
    write_json(os.path.join(DIR, "valid", "signature-verified.json"),
               [signed_envelope(decision(0, ZERO), private_key)])

    # valid/opaque-payload.json: DSSE envelope over non-JSON bytes
    blob = b"\x00\x01\x02opaque-fixture-bytes-not-json"
    pae = dsse_pae("application/octet-stream", blob)
    write_json(os.path.join(DIR, "valid", "opaque-payload.json"),
               [{"payloadType": "application/octet-stream",
                 "payload": base64.b64encode(blob).decode("ascii"),
                 "signatures": [],
                 "_pae_sha256": sha256_hex(pae),
                 "signed": False}])

    # valid/reordered.json: full chain serialized out of order; verify.py sorts by seq
    write_json(os.path.join(DIR, "valid", "reordered.json"), [lake(d2), lake(d0), lake(d1)])

    # invalid/bad-prev.json: second prev != first digest
    broken = decision(1, "f" * 64)
    write_json(os.path.join(DIR, "invalid", "bad-prev.json"), [lake(d0), lake(broken)])

    # invalid/bad-seq.json: seq skips (0, 1, 3) with prev links otherwise intact
    d3 = decision(3, d2["digest"])
    write_json(os.path.join(DIR, "invalid", "bad-seq.json"), [lake(d0), lake(d1), lake(d3)])

    # invalid/filtered-subset.json: chain tail without genesis, no --allow-partial
    write_json(os.path.join(DIR, "invalid", "filtered-subset.json"), [lake(d1), lake(d2)])

    # invalid/duplicate-keys.json: raw text with a repeated key
    write_raw(os.path.join(DIR, "invalid", "duplicate-keys.json"),
              '{"action":"conformance-fixture","ns":"szl-receipt-v1","seq":0,'
              '"prev":"' + ZERO + '","seq":1}')

    # invalid/non-finite.json: raw text containing NaN
    write_raw(os.path.join(DIR, "invalid", "non-finite.json"),
              '{"action":"conformance-fixture","ns":"szl-receipt-v1","seq":NaN,'
              '"prev":"' + ZERO + '","digest":"' + "9" * 64 + '",'
              '"payload_digest":"' + "8" * 64 + '","ts":"2026-12-05T04:00:00Z"}')

    # gated/unknown-label.json: honest integrity but a profile label we do not qualify
    write_json(os.path.join(DIR, "gated", "unknown-label.json"),
               [lake(decision(0, ZERO, profile="szl-governed-receipt-profile/v999"))])

    manifest = [
        {"id": "mixed-signing", "file": "valid/mixed-signing.json",
         "verifier": "verify.py", "key_mode": "none",
         "expected_overall": "PASS", "expected_result": "integrity-only",
         "expected_anchors": ["RESULT: PASS (integrity-only", "signature not cryptographically verified"],
         "profile_gate": None},
        {"id": "signature-verified", "file": "valid/signature-verified.json",
         "verifier": "verify.py --verify-key keys/test-p256.pub", "key_mode": "p256",
         "expected_overall": "PASS", "expected_result": "signatures verified",
         "expected_anchors": ["signatures verified with supplied key"],
         "profile_gate": None,
         "note": "test-only keypair; private key generated and discarded at build time"},
        {"id": "opaque-payload", "file": "valid/opaque-payload.json",
         "verifier": "verify.py", "key_mode": "none",
         "expected_overall": "PASS", "expected_result": "integrity-only",
         "expected_anchors": ["RESULT: PASS (integrity-only"],
         "profile_gate": None,
         "note": "opaque payload: integrity only, no JSON interpretation imposed"},
        {"id": "reordered", "file": "valid/reordered.json",
         "verifier": "verify.py", "key_mode": "none",
         "expected_overall": "PASS", "expected_result": "integrity-only",
         "expected_anchors": ["hash chain intact across 3 receipt(s)"],
         "profile_gate": None,
         "note": "verify.py restores order by sorting on seq; recorded honestly as PASS"},
        {"id": "bad-prev", "file": "invalid/bad-prev.json",
         "verifier": "verify.py", "key_mode": "none",
         "expected_overall": "FAIL", "expected_result": "FAIL",
         "expected_anchors": ["prev "],
         "profile_gate": None},
        {"id": "bad-seq", "file": "invalid/bad-seq.json",
         "verifier": "verify.py", "key_mode": "none",
         "expected_overall": "FAIL", "expected_result": "FAIL",
         "expected_anchors": ["seq not contiguous"],
         "profile_gate": None},
        {"id": "filtered-subset", "file": "invalid/filtered-subset.json",
         "verifier": "verify.py", "key_mode": "none",
         "expected_overall": "FAIL", "expected_result": "FAIL",
         "expected_anchors": ["chain does not start at genesis"],
         "profile_gate": None},
        {"id": "duplicate-keys", "file": "invalid/duplicate-keys.json",
         "verifier": "verify.py", "key_mode": "none",
         "expected_overall": "FAIL", "expected_result": "FAIL",
         "expected_anchors": ["malformed"],
         "profile_gate": None,
         "note": "raw text fixture: never round-tripped through json.loads"},
        {"id": "non-finite", "file": "invalid/non-finite.json",
         "verifier": "verify.py", "key_mode": "none",
         "expected_overall": "FAIL", "expected_result": "FAIL",
         "expected_anchors": ["malformed"],
         "profile_gate": None,
         "note": "strict finite JSON: NaN rejected at ingestion, never treated as a number"},
        {"id": "unknown-label", "file": "gated/unknown-label.json",
         "verifier": "verify.py", "key_mode": "none",
         "expected_overall": "PASS", "expected_result": "integrity-only",
         "expected_anchors": ["RESULT: PASS (integrity-only"],
         "profile_gate": "REJECT",
         "note": "verify.py passes integrity (additionalProperties); the profile qualification gate rejects the unknown label; both facts are asserted"},
    ]
    write_json(os.path.join(DIR, "manifest.json"), {
        "profile": PROFILE,
        "verifier_revision": "126a16e370447cd43828c424cfc51f011f4f38a0",
        "schema": "schema/governed-receipt.schema.json",
        "dependency_pins": {"in-toto-attestation": "0.9.3", "cryptography": "50.0.1"},
        "network_access": "none",
        "vectors": manifest,
    })
    print("BUILD_DONE", len(manifest), "vectors")


if __name__ == "__main__":
    main()