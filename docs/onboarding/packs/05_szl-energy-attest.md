# Onboarding pack — szl-energy-attest 0.3.4

What you get: PyPI `szl-energy-attest==0.3.4`. It creates and checks energy attestation receipts. On a CPU computer without NVML, energy is honestly **UNAVAILABLE**, receipts are labelled **SAMPLE**, and signatures are **UNSIGNED**.

Quickstart status: **VERIFIED** (2026-12-03 7:13–7:14 AM ET).

Do not publish measured or signed energy figures from this CPU demo. The tool labels the output itself.

## 1. Quickstart (as tested tonight)

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install szl-energy-attest==0.3.4
python -m szl_energy_attest.cli emit
# exit 0; disclaimer includes "SAMPLE / illustrative receipts"
# label=UNAVAILABLE; joules null; "no GPU on this box"

python -m szl_energy_attest.cli verify
# VERIFY PASS — every receipt re-hashes and the chain links cleanly.
# signature: label=UNSIGNED (signed=False, valid=True) — HONEST-BUT-UNSIGNED
# exit 0
```

Programmatic use (also tested): `measure_joules` returned `None, UNAVAILABLE`; `verify_chain` returned `ok=True`.

Logs: `evidence/journeys/energy-attest.log`.

## 2. Support

Support is best-effort through GitHub Issues. No SLA. This demo is not a signed energy claim.
