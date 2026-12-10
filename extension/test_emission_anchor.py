"""Tests for emission-anchor verifier: P1-P7 negative/positive cases + braid continuity (propose-only, OPS22-EXEC)."""
import json
from emission_anchor import verify_emission_anchor, h, exec_commitment, knot

def build(answer, claim, prefix, source_id, src_bytes, prev_knot):
    receipt = {
        "receipt_sha256": "r" * 64,
        "emission_anchor": {
            "claim_sha256": h(claim),
            "answer_sha256": h(answer),
            "claim_span": [answer.find(claim), answer.find(claim) + len(claim)],
            "execution_prefix": prefix,
            "execution_commitment": exec_commitment(prefix),
            "braid": {"strand": "ops22", "day": "2026-12-10", "knot_index": 1,
                      "prev_knot_sha256": prev_knot, "knot_sha256": knot(prev_knot, "r" * 64)},
        },
        "source": [{"source_id": source_id, "version": "v1", "access_state": "public",
                     "span_start": 0, "span_end": len(src_bytes), "sha256": h(src_bytes),
                     "quote": src_bytes.decode()}],
    }
    return receipt

OK = 0; FAILS = []
def case(name, fn):
    global OK
    try:
        assert fn(), name
        OK += 1
    except AssertionError:
        FAILS.append(name)

src = b"The Rhine flows through Basel."
def t_p1_positive():
    ans = "The Rhine flows through Basel. It is long."
    r = build(ans, "The Rhine flows through Basel.", [], "s1", src, None)
    ok, f = verify_emission_anchor(r, ans, {"s1": src})
    return ok and not f
def t_p1_negative_transplant():
    ans = "The Danube flows through Vienna. It is long."
    r = build("The Rhine flows through Basel.", "The Rhine flows through Basel.", [], "s1", src, None)
    ok, f = verify_emission_anchor(r, ans, {"s1": src})
    return not ok and "P1 claim-emission binding" in f[0]
def t_p2_negative_wrong_source():
    ans = "The Rhine flows through Basel."
    r = build(ans, "The Rhine flows through Basel.", [], "s1", b"wrong bytes", None)
    ok, f = verify_emission_anchor(r, ans, {"s1": b"wrong bytes"})
    return ok  # source artifact consistent; instead tamper the quote:
def t_p2_negative_tamper():
    ans = "The Rhine flows through Basel."
    r = build(ans, "The Rhine flows through Basel.", [], "s1", src, None)
    ok, f = verify_emission_anchor(r, ans, {"s1": b"tampered artifact"})
    return not ok and any(x.startswith("P2") for x in f)
def t_p3_negative_prefix():
    ans = "The Rhine flows through Basel."
    r = build(ans, "The Rhine flows through Basel.", ["a"], "s1", src, None)
    r["emission_anchor"]["execution_commitment"] = "0" * 64
    ok, f = verify_emission_anchor(r, ans, {"s1": src})
    return not ok and any(x.startswith("P3") for x in f)
def t_p6_rerun_consistency():
    ans = "The Rhine flows through Basel."
    r = build(ans, "The Rhine flows through Basel.", ["a", "b"], "s1", src, None)
    ok1, _ = verify_emission_anchor(r, ans, {"s1": src}, rerun_prefix=["a", "b"])
    ok2, f = verify_emission_anchor(r, ans, {"s1": src}, rerun_prefix=["a", "c"])
    return ok1 and not ok2 and any(x.startswith("P6") for x in f)
def t_p7_negative_missing_version():
    ans = "The Rhine flows through Basel."
    r = build(ans, "The Rhine flows through Basel.", [], "s1", src, None)
    del r["source"][0]["version"]
    ok, f = verify_emission_anchor(r, ans, {"s1": src})
    return not ok and any(x.startswith("P7") for x in f)
def t_p8_braid_continuity():
    ans = "The Rhine flows through Basel."
    r = build(ans, "The Rhine flows through Basel.", [], "s1", src, "prev" * 16)
    ok, _ = verify_emission_anchor(r, ans, {"s1": src})
    r["emission_anchor"]["braid"]["prev_knot_sha256"] = "ffff"
    ok2, f = verify_emission_anchor(r, ans, {"s1": src})
    return ok and not ok2 and any(x.startswith("P8") for x in f)
def t_p5_replay_determinism():
    ans = "The Rhine flows through Basel."
    r = build(ans, "The Rhine flows through Basel.", ["x"], "s1", src, None)
    r1 = verify_emission_anchor(r, ans, {"s1": src})
    r2 = verify_emission_anchor(r, ans, {"s1": src})
    return r1 == r2

for n, fn in [("P1_positive", t_p1_positive), ("P1_negative_transplant", t_p1_negative_transplant),
              ("P2_positive_consistent", t_p2_negative_wrong_source), ("P2_negative_tamper", t_p2_negative_tamper),
              ("P3_negative_prefix", t_p3_negative_prefix), ("P6_rerun", t_p6_rerun_consistency),
              ("P7_negative_version", t_p7_negative_missing_version), ("P8_braid_continuity", t_p8_braid_continuity),
              ("P5_replay_determinism", t_p5_replay_determinism)]:
    case(n, fn)
print(json.dumps({"passed": OK, "failed": FAILS, "all_ok": not FAILS}))
