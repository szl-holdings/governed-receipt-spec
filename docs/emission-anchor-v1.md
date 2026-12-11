# Emission Anchor Extension v1 (propose-only, OPS22-EXEC)

Extends governed-receipt-spec with a claim-anchored execution contract, absorbing arXiv 2610.00327v2 (Actions with Receipts) into estate math: every receipt that carries a user-visible claim gains an emission anchor, and receipt chains verify into the khipu daily braid.

## Fields added to receipt (all required when emission_anchor present)
- emission_anchor.claim_sha256: sha256 of the exact claim string.
- emission_anchor.answer_sha256: sha256 of the committed answer artifact.
- emission_anchor.claim_span: [start, end) character offsets of the claim inside the committed answer; the substring MUST hash to claim_sha256.
- source: list of {source_id, version, access_state, span_start, span_end, sha256, quote}.
- execution_prefix: ordered list of prior receipt sha256s in the same run; the receipt's execution commitment = sha256 over the newline-joined prefix list (domain-separated: b"szl-exec-prefix-v1").
- braid: {strand, day, knot_index, prev_knot_sha256, knot_sha256} binding the receipt into the khipu daily braid; knot_sha256 = sha256(prev_knot_sha256 || receipt_sha256).

## Integrity verifier mode (deterministic, offline, before any semantic scoring)
verify_emission_anchor(receipt, answer_bytes) checks, in order:
P1 claim-emission binding: answer bytes at claim_span hash to claim_sha256.
P2 source binding: each source quote is a substring of source artifact at [span_start, span_end) and the artifact hashes to source.sha256.
P3 ordered-execution binding: recomputed execution commitment equals the recorded one.
P4 oracle separation: integrity result is emitted independently of and before any support/semantic verdict; verifier never reads support fields.
P5 persisted-object replay: verifying the same persisted receipt + answer bytes yields an identical verdict.
P6 execution-rerun consistency: a rerun of the recorded execution prefix reproduces the same prefix commitment.
P7 version/access binding: source version and access state recorded at emission time equal the states recorded in the receipt.
P8 braid continuity: knot chain links to the strand's prior knot; any broken link fails closed.

Integrity is a necessary, never sufficient, condition for support. A receipt may be structurally valid and unsupported; the two planes are reported separately.
