"""Merkle-Rooted Attestation Logits (MRAL) for governed-receipt-spec.

Design provenance: OUROBOROS multi-model meditation 2026-12-09
(nemotron-3-ultra R1 proposal + ABSORB_NOW evaluation, kimi-estate-ops R2
cross-sign; orchestrating seat implementation). Absorbed alongside
draft-chueayen-attestation-receipts-02 (see ietf_receipts.py).

Binds a training checkpoint's logit trajectory to an immutable Merkle root
committed to the estate ledger. At verification time the root is recomputed
from held tuples and compared; any mismatch fails closed.

Doctrine: fail-closed, no manufactured green. Pure stdlib (no numpy):
logit vectors are sequences of floats canonicalised with the estate's
number rule before hashing, so the same bytes hash on every machine.
"""

from __future__ import annotations

import hashlib
import hmac
import re
from typing import Any, Dict, List, Sequence, Tuple

try:  # repo layout: sibling modules live at the repository root
    from ietf_receipts import canonicalize
except ImportError:  # wheel layout: repo root packaged as governed_receipt_verifier
    from .ietf_receipts import canonicalize  # type: ignore[no-redef]

# Domain separation tags (never concatenated without a tag).
_MRAL_LEAF_TAG = b"mral/leaf/v1"
_MRAL_NODE_TAG = b"mral/node/v1"
_MRAL_ROOT_TAG = b"mral/root/v1"

_HEX64_STRICT = re.compile(r"^[0-9a-f]{64}$")


class MraleError(Exception):
    """Raised on any MRAL validation failure. Fail-closed: no lenient path."""


def _is_real_float(x: Any) -> bool:
    return (
        isinstance(x, float)
        and x == x  # NaN rejected
        and x not in (float("inf"), float("-inf"))
    )


def _leaf_hash(sample_hash: str, logit_vector: Sequence[float], vocab_width: int) -> bytes:
    """Leaf = H(tag || sample_hash-bytes || canonical(logit_vector))."""
    if not isinstance(sample_hash, str) or len(sample_hash) != 64:
        raise MraleError("sample_hash must be 64 lowercase hex characters")
    if len(logit_vector) != vocab_width:
        raise MraleError(
            f"logit_vector width {len(logit_vector)} != declared {vocab_width}: reject"
        )
    for x in logit_vector:
        if not _is_real_float(x):
            raise MraleError("logit_vector must contain only finite floats: reject")
    leaf_payload = canonicalize(
        {"sample_hash": sample_hash, "logits": list(logit_vector)}
    )
    return hashlib.sha256(_MRAL_LEAF_TAG + leaf_payload).digest()


def _merkle_root(leaves: List[bytes]) -> bytes:
    """Standard binary Merkle tree; odd node promoted (duplicated) per level."""
    if not leaves:
        raise MraleError("no leaves: reject")
    level = list(leaves)
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        level = [
            hashlib.sha256(_MRAL_NODE_TAG + level[i] + level[i + 1]).digest()
            for i in range(0, len(level), 2)
        ]
    return level[0]


def build_mral_root(
    checkpoint_id: str, vocab_width: int, tuples: Sequence[Tuple[str, Sequence[float]]]
) -> Dict[str, Any]:
    """Build the MRAL commitment for a checkpoint.

    tuples: (sample_hash, logit_vector) pairs. Returns the commitment record:
    the Merkle root, leaf count, and the parameters needed to re-verify.
    """
    if not isinstance(checkpoint_id, str) or not checkpoint_id:
        raise MraleError("checkpoint_id required")
    if not isinstance(vocab_width, int) or vocab_width <= 0:
        raise MraleError("vocab_width must be a positive int")
    if not tuples:
        raise MraleError("no tuples: reject")
    leaves = [_leaf_hash(h, v, vocab_width) for h, v in tuples]
    root = _merkle_root(leaves)
    root_sig_material = (
        _MRAL_ROOT_TAG
        + canonicalize(
            {"checkpoint_id": checkpoint_id, "leaf_count": len(leaves), "vocab_width": vocab_width}
        )
        + root
    )
    commitment = hashlib.sha256(root_sig_material).hexdigest()
    return {
        "kind": "mral/v1",
        "checkpoint_id": checkpoint_id,
        "leaf_count": len(leaves),
        "vocab_width": vocab_width,
        "merkle_root_hex": root.hex(),
        "commitment_sha256": commitment,
    }


def verify_mral_root(
    commitment: Dict[str, Any],
    tuples: Sequence[Tuple[str, Sequence[float]]],
) -> bool:
    """Fail-closed re-verification of a commitment against held tuples.

    Returns True only on exact match. Raises MraleError otherwise.
    """
    if not isinstance(commitment, dict) or commitment.get("kind") != "mral/v1":
        raise MraleError("not an mral/v1 commitment: reject")
    rebuilt = build_mral_root(
        commitment.get("checkpoint_id"), commitment.get("vocab_width"), tuples
    )
    if len(tuples) != commitment.get("leaf_count"):
        raise MraleError(
            f"leaf count {len(tuples)} != committed {commitment.get('leaf_count')}: reject"
        )
    for field in ("merkle_root_hex", "commitment_sha256"):
        a = rebuilt.get(field)
        b = commitment.get(field)
        if not isinstance(a, str) or not isinstance(b, str):
            raise MraleError(f"missing commitment field: {field}")
        if not hmac.compare_digest(a, b):  # constant-time compare
            raise MraleError(f"{field} mismatch: verification failed")
    return True


def check_commitment_consistency(commitment: Dict[str, Any]) -> bool:
    """Fail-closed offline consistency check of an mral/v1 commitment record.

    Recomputes the commitment digest from the record's declared fields WITHOUT
    tuples, using the same root signature material as build_mral_root:
        sha256(mral/root/v1 || canonicalize({checkpoint_id, leaf_count,
        vocab_width}) || merkle_root_bytes)
    Every field is shape-checked first (kind pinned to mral/v1, non-empty
    checkpoint_id, positive ints, strict lowercase hex); the digests are then
    compared constant-time via hmac.compare_digest.

    Honesty limit: this proves the commitment record is internally consistent
    (the declared root, parameters, and commitment digest agree). It does NOT
    prove the Merkle root came from real logits; recomputing the root itself
    requires the (sample_hash, logit_vector) tuples (see verify_mral_root).

    Returns True only when the record is internally consistent.
    Raises MraleError otherwise. Fail-closed: no lenient path.
    """
    if not isinstance(commitment, dict) or commitment.get("kind") != "mral/v1":
        raise MraleError("not an mral/v1 commitment: reject")
    checkpoint_id = commitment.get("checkpoint_id")
    if not isinstance(checkpoint_id, str) or not checkpoint_id:
        raise MraleError("checkpoint_id required")
    leaf_count = commitment.get("leaf_count")
    if not isinstance(leaf_count, int) or isinstance(leaf_count, bool) or leaf_count <= 0:
        raise MraleError("leaf_count must be a positive int")
    vocab_width = commitment.get("vocab_width")
    if not isinstance(vocab_width, int) or isinstance(vocab_width, bool) or vocab_width <= 0:
        raise MraleError("vocab_width must be a positive int")
    root_hex = commitment.get("merkle_root_hex")
    if not isinstance(root_hex, str) or _HEX64_STRICT.fullmatch(root_hex) is None:
        raise MraleError("merkle_root_hex must be 64 lowercase hex characters")
    claimed = commitment.get("commitment_sha256")
    if not isinstance(claimed, str) or _HEX64_STRICT.fullmatch(claimed) is None:
        raise MraleError("commitment_sha256 must be 64 lowercase hex characters")
    root_sig_material = (
        _MRAL_ROOT_TAG
        + canonicalize(
            {
                "checkpoint_id": checkpoint_id,
                "leaf_count": leaf_count,
                "vocab_width": vocab_width,
            }
        )
        + bytes.fromhex(root_hex)
    )
    recomputed = hashlib.sha256(root_sig_material).hexdigest()
    if not hmac.compare_digest(recomputed, claimed):  # constant-time compare
        raise MraleError("commitment_sha256 mismatch: verification failed")
    return True
