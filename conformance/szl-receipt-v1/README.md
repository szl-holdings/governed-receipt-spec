# szl-governed-receipt-profile/v1 conformance vectors

Executable fixture set for the profile in `docs/szl-receipt-v1-profile.md`.
Authoritative executor: the pinned offline verifier (`verify.py`) replayed
as a CLI from the repository root, asserted by `tests/test_profile_vectors.py`.
Offline, deterministic, standard library only; no vector depends on network
access. `build_vectors.py` regenerates the fixtures (including a test-only
P-256 keypair whose private half is generated, used once, and never persisted).

| Vector | File | Verdict | Why |
| --- | --- | --- | --- |
| mixed-signing | valid/mixed-signing.json | integrity PASS, signature SKIP | signed DSSE + unsigned lake receipt; no key means SKIP, never a pass |
| signature-verified | valid/signature-verified.json | PASS (signatures verified) | ECDSA P-256 SHA-256 over DSSE PAE with the pinned test-only key |
| opaque-payload | valid/opaque-payload.json | integrity-only PASS | opaque DSSE bytes verified for integrity; no JSON interpretation imposed |
| reordered | valid/reordered.json | PASS (chain restored by seq sort) | verify.py sorts chainable receipts by seq before chain checks; disclosed honest behavior |
| bad-prev | invalid/bad-prev.json | FAIL | second prev != first digest |
| bad-seq | invalid/bad-seq.json | FAIL | seq skips a position (0, 1, 3) |
| filtered-subset | invalid/filtered-subset.json | FAIL | chain tail without genesis and without --allow-partial |
| duplicate-keys | invalid/duplicate-keys.json | FAIL | strict JSON rejects duplicate keys (raw-text fixture) |
| non-finite | invalid/non-finite.json | FAIL | strict finite JSON rejects NaN (raw-text fixture) |
| unknown-label | gated/unknown-label.json | integrity PASS, profile gate REJECT | verify.py is permissive (additionalProperties); the profile qualification gate fails closed on the unknown label |

Every verdict above is the verifier's actual replayed behavior, pinned in
`manifest.json` with anchors, key modes, and profile-gate expectations, plus
qualification metadata per profile §10: verifier revision
126a16e370447cd43828c424cfc51f011f4f38a0, pinned dependencies
(in-toto-attestation 0.9.3, cryptography 50.0.1), and network_access: none.

This directory does not duplicate `scripts/replay_bench.py` (the governed
receipts bench corpus replay); it covers the profile fixture matrix only.
