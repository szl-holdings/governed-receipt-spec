# SZL Governed Receipt v1 Conformance Profile

- **Identifier:** `szl-governed-receipt-profile/v1`
- **Status:** PROPOSE-ONLY draft. No runtime, schema, or verifier behavior is changed by this document.
- **Provenance:** designed through the OUROBOROS lane-C program (advisory design nonce DPASSC1-DESIGN-7a4e19, reconciliation nonce DPASSC2R-RECONCILE-4d9f2a; receipts in SZLHOLDINGS/wave-logs mesh/2026-12-04/ouroboros/lane-c-{launch,pass2}/).
- **License:** Apache-2.0 (same as repository). © 2026 SZL Holdings.

## 0. Honest tier

This profile stays inside the repository's existing trust tier: a receipt is an
honest, replayable audit record of what a governed runtime decided. It is NOT a
zero-knowledge proof, NOT hardware attestation, and NOT a claim that a signer
is trustworthy. Nothing in this profile upgrades that tier.

## 1. Scope: a profile, not a new format

This document does NOT define a competing receipt wire format. It defines a
**conformance profile** over the existing governed receipt artifacts:

- base decision object: `schema/governed-receipt.schema.json`
- governed-action predicate: `schema/governed-action.v1.schema.json`
- offline verifier: `verify.py` (pinned `in-toto-attestation==0.9.3`, `cryptography==50.0.1`)

A receipt conforms to `szl-governed-receipt-profile/v1` when it validates
under the repository's pinned offline verifier, carries the mandatory
inherited commitments (§3), and labels any optional profile extensions (§9)
honestly. Emitters that do not implement the extensions still emit valid
governed receipts; the profile qualifies, it does not replace.

## 2. Normative references

1. `schema/governed-receipt.schema.json` — decision object shape.
2. `schema/governed-action.v1.schema.json` — GovernedAction/v1 predicate.
3. `verify.py` — sole authoritative verifier for qualification (§10).
4. in-toto-attestation 0.9.3 (ITE-6 Statement/predicate minimums).
5. cryptography 50.0.1 (ECDSA P-256 over DSSE PAE).

Qualification is always against pinned revisions of these artifacts, recorded
in the qualification record (§10). Informational pages, demos, and browser
paths are never conformance authorities.

## 3. Inherited commitments (mandatory)

The profile inherits, without redefinition:

- **DSSE receipts:** `sha256(PAE)` equals `envelope._pae_sha256` (receipt_uid).
- **Readiness receipts:** `sha256(payload bytes)` equals `payloadSha256`.
- **Chain relations:** `prev == previous.digest`; genesis prev is 64 zeros;
  `seq` increments by exactly one per append.
- **Strict JSON:** duplicate keys rejected, integer limits enforced,
  malformed input fails closed.

The runtime's internal `digest` serialization is internal to the emitting
runtime and is NOT re-derived or redefined by this profile; the verifier
checks the relations an outside party can reproduce.

## 4. Digest algorithm policy

- **SHA-256 is the algorithm for all inherited commitments** in this profile.
- **SHA3-256 is deferred** to a future algorithm-tagged profile (e.g.
  `szl-governed-receipt-profile/v1-alg-sha3-256`) which must define
  canonicalization and ship vectors before any claim.
- A verifier or adapter MUST NOT infer the algorithm from digest length, and
  MUST NOT silently rehash legacy bytes into another algorithm. Migration, if
  ever, is an explicit receipted event.

## 5. Signature outcomes

Qualification distinguishes exactly two outcomes, plus one honest skip:

- **integrity-only** — no key supplied; hashes and chain verified.
- **signature-verified** — public key supplied; ECDSA P-256 SHA-256 over the
  DSSE PAE of the decoded payload verified.
- **SKIP** — signature check not performed (no key). SKIP is never reported as
  a pass, and integrity-only is never worded as authenticated. A signature is
  never implied by digest validity.

## 6. Decision, Lambda, and energy semantics (unchanged)

- `decision` allow/deny/block/review/abstain and the honest-blocked posture
  are inherited unchanged.
- Lambda (L) values are ADVISORY ONLY; never green, never a theorem.
- Energy is MEASURED (NVML) or UNAVAILABLE; joules are never synthesized.

## 7. GovernedAction separation

GovernedAction/v1 validation (PASS/INCOMPLETE/FAIL/UNSIGNED, stdlib-only,
fail-closed laws) remains a separate validator. This profile permits an
explicit predicate reference from a receipt to a GovernedAction verdict but
does NOT import its verdict semantics. Merging the two validators is
non-conforming.

## 8. Payload variants

The profile does not impose a JSON interpretation on every payload. Existing
variants are profiled as-is: signed khipu/lake statements, readiness
`payloadSha256` bindings, and opaque non-JSON payloads verified for DSSE
integrity only.

## 9. Optional profile extensions (labeled, additive)

Emitters MAY add the following labeled extension blocks. Their absence is
conforming; their presence must be honest. The pinned verifier is not
required to check them until a future revision adds checks; therefore each
extension block MUST carry its own recomputable evidence.

### 9.1 evidence classes

`evidence`: array of items with `class`, `name`, `value`, `source`,
`artifact_sha256`. Classes: `MEASURED` (directly observed by the named
producer), `REPORTED` (identified external reporter, not recomputed),
`CALLER_DECLARED` (caller-supplied, no producer endorsement), `DERIVED`
(deterministic from hashed inputs, algorithm/version recorded), `UNAVAILABLE`
(absent with explicit reason; never zero-filled or fabricated).

### 9.2 freshness binding

`freshness`: `revision` (monotonic), `source_tip` (exact source commit),
`artifact_sha256` (recomputed from resolved bytes, not trusted as a string),
`observed_at`, `valid_until`. A missing, stale, or mismatched binding
yields STALE or UNAVAILABLE, never FRESH.

### 9.3 state pin

`state`: `state_schema`, integer `state_version`, `state_sha256` (SHA-256
of the canonical state dump). Restore accepts supported versions only;
migrations are explicit, deterministic, and receipted old-to-new links; unknown
versions fail closed. A declared no-state receipt carries an explicit marker,
never a null hash ambiguity.

### 9.4 receipt-format invariants inherited from the estate audit

- Non-finite floats (NaN/Infinity) are rejected at emission, ingestion,
  migration, and verification; absence is expressed as null plus an
  `UNAVAILABLE` reason, never a sentinel number.
- Storage key order is non-semantic; any future canonicalization ships with
  vectors before enforcement.

## 10. Qualification record

Every claimed qualification MUST record: verifier source revision, schema
revision, bench/fixture revision, key mode (integrity-only vs
signature-verified), and the executed checks. A qualification is only against
the pinned offline verifier replayed on fixtures; partial subsets are
rejected.

## 11. Chain-repo adapter boundaries (propose-only)

Adapters for estate receipt chains are PROPOSE-ONLY designs; none claims a
deployment witness. Emitters keep runtime digest ownership and produce
externally verifiable commitments: kernels (DSSE bindings via adapter),
ledger (store without canonicalizing away signed bytes or chain fields),
invariants (verifier-backed policy gates), block-kv (payload references
without new hash semantics), pin (pinned verifier artifacts). Each adapter PR
must state its non-goals explicitly.

## 12. Conformance fixture matrix

See `conformance/szl-receipt-v1/README.md`. Minimum matrix: mixed
signed/unsigned input, duplicate keys, malformed chains (bad prev, bad seq,
reordered), filtered-subset rejection, non-finite-float rejection, and
unknown-schema-label handling. All vectors pin expected PASS/FAIL/SKIP.

## 13. Non-goals

No new wire format; no zero-knowledge claims; no runtime digest re-derivation;
no browser-path conformance; no silent rehash; no trust upgrade of unsigned
receipts; no merger with GovernedAction validation.
