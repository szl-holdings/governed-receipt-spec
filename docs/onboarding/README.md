# Rimay onboarding packs

This document contains customer-delivery drafts for packages you can install and run today. The packs were rebuilt on 2026-12-03 after a workspace reset, then given a wording pass. This pull request places them under `docs/onboarding/`. They are not merged or published until this PR is approved and merged.

These results were observed between **2026-12-03 7:13–7:16 AM ET** (America/New_York) using Python 3.13.5 in clean virtual environments.

`szl-khipu` is on PyPI, but it was **not** given a customer pack. Our standing order is not to promote Khipu.

## Packs

| # | Offering | Install today | Status | Pack |
|---|---|---|---|---|
| 1 (first offering) | Offline governed-receipt verifier | PyPI `governed-receipt-verifier==0.1.1` (example receipts from the public git repo; not in the wheel) | **VERIFIED** | [packs/01_governed-receipt-verifier.md](packs/01_governed-receipt-verifier.md) |
| 2 | `szl-guardrail-receipt` 0.1.3 | PyPI | **VERIFIED** | [packs/02_szl-guardrail-receipt.md](packs/02_szl-guardrail-receipt.md) |
| 3 | `szl-openshell-receipts` 0.3.2 | PyPI (examples from git tag `v0.3.2`) | **VERIFIED** | [packs/03_szl-openshell-receipts.md](packs/03_szl-openshell-receipts.md) |
| 4 | `szl-crosscheck` 0.4.0 | PyPI | **VERIFIED** | [packs/04_szl-crosscheck.md](packs/04_szl-crosscheck.md) |
| 5 | `szl-energy-attest` 0.3.4 | PyPI | **VERIFIED** | [packs/05_szl-energy-attest.md](packs/05_szl-energy-attest.md) |

## Support

For general questions, email [hello@szlholdings.com](mailto:hello@szlholdings.com). Package-specific bugs go to GitHub Issues on the repository named in each pack. Support is best-effort and has no SLA. For security issues, use GitHub private vulnerability reporting on the relevant repository.

## Acceptance tests

A local pytest suite wrapping the same commands was re-run during the 2026-12-03 rebuild:

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install pytest cryptography
python -m pytest tests --override-ini addopts= --tb=short
# 24 passed in 1.34s
```

Those test files and journey logs from the rebuild are not included in this tree. Path references such as `evidence/journeys/` in the packs point at that local rebuild, not at files in this repository.

These results were observed internally. They do not constitute customer-witnessed acceptance and are not a receipt, audit, or approval.

## Rules honoured

These files contain no secrets, keys, tokens, or wallet pay-to addresses. No service load tests were performed (only three named unpaid inference probes, once each). Khipu was not promoted, and no results were invented. `szl-guardrail-receipt` 0.1.3 remains labelled **UNSIGNED** by default.
