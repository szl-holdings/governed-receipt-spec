# IETF chueayen attestation-receipts alignment

Alignment map between this repo's governed receipt spec and
draft-chueayen-attestation-receipts-02 ("Enforcement Attestation Receipts for
AI Inference Decisions", IETF Internet-Draft, Aug 2026).
Source: https://datatracker.ietf.org/doc/html/draft-chueayen-attestation-receipts-02

Status: ALIGNED on canonicalisation and verification doctrine. This document
plus the module `ietf_receipts.py` and its tests are the concrete absorb.

## Doctrine map

| Draft rule | Estate rule | Status |
| --- | --- | --- |
| `v` names the complete cryptographic suite; verifier MUST select algorithm from `v`, MUST reject unknown suites | governed receipts already fail-closed on unknown version; now suite-named, not layout-named | aligned, tests added |
| `request_hash` = SHA-256 of request body canonicalised with the same algorithm as payload, incl. number rule | implemented here: `canonicalize()` + `request_hash()` | aligned |
| Strings literal UTF-8; \\uXXXX escapes MUST NOT be used (only RFC 8259 required escapes) | implemented: `ensure_ascii=False`, JSON-required escapes only | aligned |
| Numbers in exponential range SHOULD be rounded before hashing | implemented: `round_floats()` with 12-significant-digit rule | aligned |
| Signature suite v1 = Ed25519 (RFC 8032) over canonical payload, base64url no padding | delegated to injectable verifier; fail-closed when absent | aligned (verify hook) |
| Verification offline; no issuer contact | estate invariant since v0; unchanged | aligned |
| Required-field MUST-checks (request_hash 64 lowercase hex, typed fields) | `validate_receipt()` implements the MUST-list | aligned |

## What this adds to the estate

1. A single canonicalisation function reused for BOTH payload and request
   bodies (the draft's key insight: same algorithm, different input).
2. Suite-named versioning: `v` selects the whole crypto suite, and a verifier
   that does not implement the suite rejects rather than guesses. This
   hardens estate receipts against cross-suite confusion attacks.
3. Explicit test vectors and fail-closed tests: wrong hash, unknown suite,
   missing fields, unicode-escape poison (a payload re-serialised with
   \\uXXXX must NOT verify against a literal-UTF-8 signature).

## Out of scope this lap

- Ed25519 signature verification is wired as an injectable hook. The estate
  does not add a hard crypto dependency to governed-receipt-spec in this lap;
  when the crypto lane lands, the hook already points at it.
- PyPI publish of the version bump: owner-gated, credentials not in seat.
