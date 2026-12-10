# MRAL: Merkle-Rooted Attestation Logits

Design provenance: OUROBOROS multi-model meditation, 2026-12-09. Proposed by
nemotron-3-ultra (round 1), cross-signed by kimi-estate-ops (round 2:
"MRAL absorbable into governed-receipt-spec: yes"), evaluated ABSORB_NOW by
nemotron-3-ultra with the orchestrating CTO seat implementing. The module is
`mral_attest.py`; tests are `tests/test_mral_attest.py`.

## What MRAL is for

At a training checkpoint, the trainer computes a Merkle root over
(sample_hash, logit_vector) tuples for the gate set and commits the root to
the estate ledger. At verification time anyone holding the tuples recomputes
the root and compares against the committed value. Any drift in the logit
trajectory, the sample set, or the checkpoint identity fails closed. This
binds "what the model actually computed" to the same receipt discipline as
"what was decided", closing the gap the chueayen draft leaves open for
inference-time evidence.

## Design decisions (and why they differ from the proposal)

- Pure stdlib, no numpy. governed-receipt-spec keeps its offline,
  dependency-free verifier culture; logit vectors are sequences of floats.
- Canonicalisation reuses `ietf_receipts.canonicalize()` (literal UTF-8,
  RFC 8259 required escapes only, 12-significant-digit number rule, sorted
  keys, no whitespace). This is the draft-chueayen insight applied twice:
  the same canonicalisation covers payloads, request bodies, and now logit
  leaves, so every digest is reproducible byte-for-byte.
- Domain separation: leaf, node, and root material each carry its own tag
  (mral/leaf/v1, mral/node/v1, mral/root/v1). No untagged concatenations.
- Merkle tree: standard binary tree, odd node promoted (duplicated) at each
  level, documented here as the v1 rule.
- Fail-closed checks: non-float, NaN, or Infinity logits rejected; declared
  vocab_width enforced at build and rebuild; leaf count enforced; unknown
  commitment kind rejected; root and commitment compared constant-time via
  hmac.compare_digest.
- The commitment binds checkpoint_id, leaf_count, vocab_width, the Merkle
  root, and a final commitment digest over all of them, so a commitment
  cannot be replayed against a different checkpoint identity.

## What this is not

- Not zero-knowledge: the verifier holds the tuples. Receipt-tier trust:
  honest, replayable, not private.
- Not a signature scheme: Ed25519 signing of the commitment stays an
  injectable hook at the receipt layer (see ietf_receipts.py), not baked in.
- Not gate evidence by itself: a green MRAL verification says the logits are
  the committed logits; it says nothing about model quality.

## Out of scope this lap

- Wiring mral commitments into verify.py's receipt chain (next lap).
- Any change to the locked eval gates or the szl.canon/v1 / szl.lambda/v1
  conformance profiles (untouched).
