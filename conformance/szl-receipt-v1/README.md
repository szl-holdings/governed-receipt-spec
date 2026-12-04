# szl-governed-receipt-profile/v1 conformance vectors

Planned executable fixture set for the profile in `docs/szl-receipt-v1-profile.md`.
Vectors are added as data files with pinned expected verdicts (PASS / FAIL /
SKIP); the authoritative executor is the repository's pinned offline verifier
plus `scripts/replay_bench.py` (planned). No vector may depend on network
access.

| Vector | Input | Expected |
| --- | --- | --- |
| mixed-signing | signed + unsigned receipts in one list | integrity PASS, signature SKIP where no key |
| duplicate-keys | JSON object with duplicate keys | FAIL (strict JSON) |
| bad-prev | chain where prev != previous.digest | FAIL |
| bad-seq | seq skips or repeats | FAIL |
| reordered | receipts given out of chain order | FAIL (unless list replay restores order) |
| filtered-subset | qualification attempted on a subset | FAIL / reject |
| non-finite | NaN or Infinity in payload | FAIL (strict finite JSON) |
| unknown-label | receipt claiming an unknown profile id | FAIL closed |
| opaque-payload | non-JSON DSSE payload | integrity-only PASS |

Every replay result must record: verifier revision, schema revision, fixture
revision, key mode, executed checks (profile §10).
