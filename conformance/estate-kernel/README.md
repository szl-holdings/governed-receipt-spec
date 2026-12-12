# Estate kernel conformance corpus

Synthetic, deterministic conformance corpus for the estate receipt kernel
profile (estate-dsse-v1) hosted in this repository. 27 fixtures: golden PAE
bytes, valid envelopes across the full predicate allowlist, the typed
denial taxonomy of the imported kernel (tampering, wrong key, unknown
keyid, predicate outside the allowlist, bad digest, non-canonical
payload, schema violations, malformed base64, signature entry defects),
chain recomputation (valid and tampered), chain attestation, and the
GRS-local boundary denials (duplicate members, non-finite numbers,
invalid UTF-8, size cap, depth cap, malformed JSON).

## Authorship and review

The corpus was authored by the kimi worker seat (manual labor), reviewed
adversarially by the nemotron seat (REJECT with 6 defects), and
adjudicated by the implementing seat: 4 defects accepted and fixed
(audited deny-reason constants, replay imports the kernel's own
canonicalization instead of re-implementing it, the size-cap generator
embeds and is checked against the boundary constant, README scoped
positively), 2 rejected with evidence (the golden PAE vector matches the
profile's pinned definition, which deliberately deviates from
securesystemslib DSSE and claims no interop; the non-canonical-payload
code path was verified against the kernel source, where the
canonicality check precedes MAC verification).

## Replay

    python scripts/replay_estate_kernel_conformance.py

Stdlib only, deterministic, no network, clock, or randomness. Prints one
line per fixture and the summary line

    ESTATE-CONFORMANCE <passed>/<total>

and exits nonzero on any failure, schema violation, unknown deny reason,
or constant disagreement. tests/test_estate_conformance.py replays the
corpus in CI.

## Scope

This corpus qualifies the estate profile's behavior on the declared
fixtures. The estate profile establishes record integrity only, via
HMAC-SHA256, a MAC rather than an asymmetric signature. Fixtures use
obviously non-secret synthetic key material.
