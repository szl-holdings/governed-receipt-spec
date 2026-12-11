# Governance Composition Spec v1 (propose-only, OPS22-EXEC)

Formalizes the estate merge equation as conservative three-authority composition, absorbing AgentBound (arXiv 2606.30970) into estate practice. This document changes nothing by itself; it records what the estate already does and adds the standing-delegation manifest schema for armed watchers.

## Authorities
A1 Delegated authorization (owner GO): the owner's explicit named-yes on a specific action. Never inferred from repetition, rewording, or silence. Per the 11-24 amendment precedent, the owner may waive A3 by explicit tap-menu selection, recorded per-PR, web seat, one-time.
A2 Owner-signed behavioral constitution (PURIQ + repo rulesets): signed rules in force at the target ref; includes do-not-merge markers, excluded classes, signature policy.
A3 Site action contracts (governing Kimi GO): fresh, per-decision, nonce-echoed adjudication by the governing model under the ratified council pattern (council_one.py fanout, governing kimi-k3.1-pro:cloud).

## Conservative composition
For any action a: verdict(a) = PERMIT only if A1(a) = GO and A2(a) = allows and A3(a) = GO with nonce echo.
- Any authority DENY => DENY (fail-closed).
- Any authority REVIEW/HOLD => HOLD (fail-closed; no default-allow).
- Missing evidence of an authority's state => HOLD, never PERMIT.
- A3 nonces are single-decision; reuse of a nonce for a different decision class is invalid.

## Receipt requirement
Every PERMIT mints a governance receipt binding: action id, head-pin (expected_head_sha), A1 evidence pointer, A2 ruleset refs + hashes, A3 nonce + council output sha. Receipts verify offline and chain into the khipu braid (emission-anchor extension).

## Standing delegation (armed watchers)
Long-running estate watchers (fire-watch, autowatch, abort_watch class) operate under a standing-delegation manifest (schemas/standing-delegation-v1.json): bounded authority, expiry, revocation by owner tap, and mandatory receipt per fired action. A watcher without a manifest, or with an expired/revoked one, must refuse to act (fail-closed).
