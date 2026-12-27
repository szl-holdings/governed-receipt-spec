# Rimay onboarding packs

Each guide lists a tested package version, the inputs you need and the expected result. Use a separate virtual environment for each guide so optional dependencies from one example cannot change another demo.

```bash
python3 -m venv .venv
. .venv/bin/activate
```

Packs 1–4 were checked with Python 3.14.4 on Linux on 2026-12-26 and 2026-12-27 UTC. Pack 5 retains its earlier 2026-12-03 result. These examples cover local package behavior. Production deployment and independent customer acceptance require separate evidence.

## Packs

| # | Offering | Install today | Status | Pack |
|---|---|---|---|---|
| 1 (first offering) | Offline governed-receipt verifier | PyPI `governed-receipt-verifier==0.1.5` with public example files | **VERIFIED** | [packs/01_governed-receipt-verifier.md](packs/01_governed-receipt-verifier.md) |
| 2 | `szl-guardrail-receipt` 0.1.4 | PyPI | **VERIFIED** | [packs/02_szl-guardrail-receipt.md](packs/02_szl-guardrail-receipt.md) |
| 3 | `szl-openshell-receipts` 0.3.3 | PyPI with inline synthetic inputs | **VERIFIED** | [packs/03_szl-openshell-receipts.md](packs/03_szl-openshell-receipts.md) |
| 4 | `szl-crosscheck` 0.4.1 | PyPI | **VERIFIED** | [packs/04_szl-crosscheck.md](packs/04_szl-crosscheck.md) |
| 5 | `szl-energy-attest` 0.3.4 | PyPI | **VERIFIED** | [packs/05_szl-energy-attest.md](packs/05_szl-energy-attest.md) |

## Support

See each pack for its support channel. Support is best effort with no SLA. Use private vulnerability reporting for security issues. Historical test logs referenced in earlier examples were kept separately from this repository.

The first four guides use public examples or synthetic inputs. Khipu appears only as a receipt fixture in the verifier guide.

[Earlier results and historical test notes](https://github.com/szl-holdings/governed-receipt-spec/tree/74cd57182d21f6675eefc2bcbcfd35f0f7a37e34/docs/onboarding) remain available for comparison.
