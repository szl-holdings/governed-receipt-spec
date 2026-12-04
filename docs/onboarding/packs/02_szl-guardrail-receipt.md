# Onboarding pack — szl-guardrail-receipt 0.1.3

Offering: PyPI `szl-guardrail-receipt==0.1.3`. This package wraps a guardrail verdict and emits a hash-chained DSSE decision receipt. Default output is **UNSIGNED-honest**.

Status of the documented quickstart: **VERIFIED** (2026-12-03 7:13–7:16 AM ET, Python 3.13.5, clean venv).

Docs PR [szl-guardrail-receipt#31](https://github.com/szl-holdings/szl-guardrail-receipt/pull/31) (README now says the default demo is UNSIGNED) was **merged** 2026-11-27 3:24 AM ET (merge `b011e8cf`, by `stephenlutar2-hash`).

## 1. What you can do today

- Install with `pip install szl-guardrail-receipt==0.1.3` and run `python -m szl_guardrail_receipt demo`.
- The default demo prints `signed  : False`, verifies as STRUCTURAL-ONLY / NOT authenticated, and exits 0.
- Running `verify` on a written unsigned receipt exits 0 with `OVERALL: PASS (structural-only: integrity verified, NOT authenticated)`.
- Running `verify --require-authenticated` on that same unsigned receipt exits **3** (`OVERALL: FAIL (unauthenticated: ...)`). This is expected behavior, not a product defect.

What you do **not** get:

- A signed receipt from a default `pip install`. The core wheel does not require a signing extra for the demo; tonight's demo was UNSIGNED.
- Authenticated assurance without cryptography, a key, and `--require-authenticated` / `--pubkey`.

## 2. Quickstart (as tested tonight)

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install szl-guardrail-receipt==0.1.3
python -m szl_guardrail_receipt demo
# signed  : False
# OVERALL: PASS
# exit 0
```

Programmatic emit + verify (also tested):

```bash
# write two unsigned receipts, then:
python -m szl_guardrail_receipt verify receipt.json
# OVERALL: PASS (structural-only: integrity verified, NOT authenticated)  exit 0

python -m szl_guardrail_receipt verify --require-authenticated receipt.json
# OVERALL: FAIL (unauthenticated: authenticated assurance required but not established)  exit 3
```

Logs: `evidence/journeys/guardrail-receipt.log`.

## 3. Support

Support is best-effort via GitHub Issues on `szl-holdings/szl-guardrail-receipt`. No SLA.
