"""Emission-anchor integrity verifier (propose-only, OPS22-EXEC).

Deterministic, dependency-free. Implements P1-P8 of docs/emission-anchor-v1.md.
Runs BEFORE any semantic/support scoring (P4 oracle separation).
"""
import hashlib

DOMAIN = b"szl-exec-prefix-v1"

def h(b):
    if isinstance(b, str):
        b = b.encode("utf-8")
    return hashlib.sha256(b).hexdigest()

def exec_commitment(prefix):
    return h(hashlib.sha256(DOMAIN + b"\n".join(p.encode() for p in prefix)).hexdigest().encode())

def knot(prev_knot, receipt_sha):
    return h((prev_knot or "") + receipt_sha)

def verify_emission_anchor(receipt, answer_bytes, sources=None, rerun_prefix=None):
    """Returns (ok: bool, failures: list[str]). Deterministic; fail-closed."""
    failures = []
    ea = receipt.get("emission_anchor")
    if not ea:
        return False, ["missing emission_anchor"]
    ans = answer_bytes.encode() if isinstance(answer_bytes, str) else answer_bytes
    # P1 claim-emission binding
    span = ea.get("claim_span")
    if (
        not isinstance(span, (list, tuple))
        or len(span) != 2
        or any(type(i) is not int for i in span)
        or not 0 <= span[0] < span[1] <= len(ans)
        or h(ans) != ea.get("answer_sha256")
        or h(ans[span[0]:span[1]]) != ea.get("claim_sha256")
    ):
        failures.append("P1 claim-emission binding")
    # P2 source binding
    for src in receipt.get("source", []):
        art = (sources or {}).get(src["source_id"])
        if art is None or h(art[src["span_start"]:src["span_end"]]) != src["sha256"] or art[src["span_start"]:src["span_end"]].decode("utf-8", "replace") != src["quote"]:
            failures.append("P2 source binding:" + src["source_id"]); break
    # P3 ordered-execution binding
    if exec_commitment(ea["execution_prefix"]) != ea["execution_commitment"]:
        failures.append("P3 ordered-execution binding")
    # P4 oracle separation: this function reads no support/semantic fields.
    # P5 persisted-object replay: pure function of (receipt, bytes, sources) => identical verdicts.
    # P6 execution-rerun consistency
    if rerun_prefix is not None and exec_commitment(rerun_prefix) != ea["execution_commitment"]:
        failures.append("P6 execution-rerun consistency")
    # P7 version/access binding
    for src in receipt.get("source", []):
        if src.get("version") is None or src.get("access_state") is None:
            failures.append("P7 version/access binding"); break
    # P8 braid continuity
    br = ea.get("braid")
    if not br or knot(br.get("prev_knot_sha256"), receipt["receipt_sha256"]) != br.get("knot_sha256"):
        failures.append("P8 braid continuity")
    return len(failures) == 0, failures
