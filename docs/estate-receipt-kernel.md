# Estate Receipt Kernel profile (experimental, estate-only)

This repository now hosts a byte-imported copy of the
[estate-receipt-kernel](https://github.com/szl-holdings/estate-receipt-kernel)
(ERK) as an experimental, separately scoped estate profile. This document is
the normative spec for that profile inside governed-receipt-spec (GRS).

Status: experimental. This is NOT a GRS receipt format and NOT part of the
governed-receipt verifier's conformance surface.

## What was imported

- `estate_kernel.py` is byte-identical to ERK `kernel.py` at commit
  `9b28a0453184792c4b2605721c0aebaae44bb983` (git blob
  `b6c2fcca514f6dca092c67c62018ffc76d7f42b1`). Provenance, hashes, and the
  decision trail are recorded in
  `conformance/estate-kernel-source.json`.
- `tests/test_estate_kernel.py` is the ERK test suite adapted to this repo.
  The only behavioral adaptation: the original `test_length_checked`
  allocated a 4 GiB payload to trigger the PAE length check; the ported
  version tests the `_le32` encoder boundary directly, with identical
  semantics and no multi-gigabyte allocation.
- `estate_boundary.py` and `verify_estate.py` are GRS-local additions
  (not from ERK): a bounded input parser and a CLI entry point.

## Profile definition (estate-dsse-v1)

- Canonical JSON: `json.dumps(obj, sort_keys=True, separators=(",", ":"),
  ensure_ascii=False)` encoded as UTF-8.
- PAE (pre-authentication encoding): `b"DSSEv1" || le32(len(payload)) ||
  payload || le32(0)`. The signature slot carries an explicit empty
  placeholder at signing time (this profile's resolution of the DSSE
  signature-slot circularity). Golden vector:
  `signing_pae(b"hi") == b"DSSEv1" + b"\x02\x00\x00\x00" + b"hi" +
  b"\x00\x00\x00\x00"`.
- Statement type `estate-statement/v1` requires a nonempty subject list,
  named subjects with sha256 digests (lowercase hex, 64 chars), an object
  predicate, and a predicateType in the allowlist: `estate/event/v1`,
  `estate/attestation/v1`, `estate/witness/v1`, `estate/deny/v1`.
  Unknown predicate semantics fail closed.
- Envelope schema: exactly the keys `payloadType`, `payload`,
  `signatures`; base64 with validation; signature entries exactly
  `{keyid, sig}`.
- Chain: ESTATEv1 hash chain,
  `h_i = H("ESTATEv1" || h_{i-1} || canonical(event_i))`, genesis
  `sha256(b"ESTATEv1-genesis")`, recomputable and verified by
  `EstateChain.verify`.

## Bounded input boundary (GRS-local)

`estate_boundary.parse_estate_envelope_bytes` enforces before the kernel
sees anything: strict UTF-8, a 1 MiB hard size cap, duplicate-member
rejection, non-finite-number rejection, strict JSON syntax, a hard
nesting-depth cap of 64 (stdlib recursion failures are mapped to a typed
Deny, and a post-parse iterative walk enforces the cap), and typed
`ESTATE_BOUNDARY_*` Deny reasons for every violation.

## CLI label (distinct from GRS vocabulary)

`verify_estate.py` prints on success exactly:

    VERIFIED (estate-dsse-v1; HMAC-SHA256; record integrity only)

and exits 0; every Deny prints `DENY <reason>` on stderr and exits 2.
No GRS tooling consumes this label. GRS real-receipt verification output
(PASS/FAIL report lines from `verify.py`) is unrelated and unchanged.

## Isolation contract

- Estate modules (`estate_kernel.py`, `estate_boundary.py`,
  `verify_estate.py`) must never be imported or referenced by GRS core
  (`verify.py`, `governed_action.py`, `ietf_receipts.py`,
  `mral_attest.py`, `quant_binding.py`), and estate verification must
  never be routed through GRS real-receipt verification.
- Estate modules must not import GRS core modules.
- The pluggable verification callback is estate-internal only and must
  never be used in a GRS ECDSA/DSSE verification path.
- GRS core has no receipt-type registry; the estate profile name does not
  appear in any GRS core module (asserted by
  `tests/test_estate_isolation.py`, which runs in CI).

## Honest limits (fail-closed doctrine)

- HMAC-SHA256 is a MAC, not an asymmetric signature. Every holder of the
  verification secret can forge envelopes. No public offline verification,
  no signer identity, no non-repudiation, no authorization.
- `estate-dsse-v1` has NO byte-level interoperability with
  securesystemslib DSSE, cosign, in-toto, IETF enforcement receipts, or
  GRS receipts. The name is DSSE-inspired only.
- The kernel establishes record integrity only: not predicate truth, not
  correct model execution, not deployment readiness, not energy
  measurement, not Lambda status, not MRAL satisfaction.
- Subject validation checks digest syntax only; `bind_subject` is a
  construction helper and does not make verification rehash content.
- The chain head is recomputable but not self-anchoring: without external
  anchoring, an attacker with the secret can rewrite events and recompute
  the head. `verify_envelope` does not cross-check an attestation's head
  digest against a supplied chain.

## Qualification evidence

- Source provenance and the decision trail (worker-seat study, adversarial
  review, owner approval) live in
  `conformance/estate-kernel-source.json`.
- A separate qualification record binding executed commands, the runner,
  and file hashes is stored at
  `conformance/estate-kernel-qualification.json` (schema defined there;
  it is NOT part of GRS qualification manifests such as
  `conformance/current-verifier-qualification.json`, which remain
  byte-for-byte unchanged).
- The estate profile does not enter the GRS pinned benchmark corpus.
