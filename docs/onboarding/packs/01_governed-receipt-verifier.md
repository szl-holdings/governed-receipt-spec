# Onboarding pack — Offline governed-receipt verifier

This offering is the PyPI package **`governed-receipt-verifier` 0.1.4** (Apache-2.0). Its source code and example receipts are in the public repo `szl-holdings/governed-receipt-spec`.

**First offering** (Stephen, 2026-11-19 10:50 ET, decision D9). This pack is a free, self-serve, best-effort path. It is not a paid Team/Pilot/Enterprise product and creates no contract, SLA, or commercial commitment.

Published to PyPI on 2026-11-26 10:56:34 PM ET (`2026-11-27T03:56:34.873642Z`). The release includes a wheel and sdist for 0.1.1 only and is not yanked. Verified live on 2026-12-03 7:11 AM ET: https://pypi.org/project/governed-receipt-verifier/0.1.1/

Packaging/docs PR [governed-receipt-spec#60](https://github.com/szl-holdings/governed-receipt-spec/pull/60) (version 0.1.1, `[test]` extra, console script) was **merged** 2026-11-27 3:23 AM ET (merge `3bba27ec`, by `stephenlutar2-hash`). The examples tonight use current public `main` HEAD `849d31dc5c51a626582b923e33c7603341af6217`, which includes #60 and later docs/CI.

Status of the documented quickstart: **VERIFIED** (originally 2026-12-03 on 0.1.1; re-run 2026-12-14 ~7:40 PM ET on 0.1.4, see below).

**Refresh for 0.1.4 (2026-12-14).** `governed-receipt-verifier` 0.1.4 was uploaded to PyPI 2026-12-14 4:10 AM ET (wheel + sdist, not yanked). In a clean Python 3.13.5 venv it pulls the same runtime deps (`in-toto-attestation==0.9.3`, `cryptography==50.0.1`). Against public `main` @ `b48e9984c3e94b0a61ef38fae5bd0e372c3aeada`, every command in section 3 and every row of the failure table in section 4 gave the same result and exit code as on 0.1.1, including the N4 and N5 limitations (still undetected). The CLI flags are unchanged. The wheel still does not ship `examples/` or the test key. The 0.1.1 publication facts and the 2026-12-03 run notes below are kept as history.

The wheel does **not** include `examples/` or the vendored test key. If you only `pip install` the package, you still need the public repo or another receipt file to run a verification.

## 1. What a customer can do today

- Run `pip install governed-receipt-verifier==0.1.4`, then use the `governed-receipt-verifier` command. No SZL account, token, or login is required. After installation, verification does not need a network once the receipt files are local.
- Perform schema validation, content-hash checks, prev-hash chain check, DSSE structure check, and, with a public key, ECDSA P-256 signature verification.
- Runtime dependencies installed from PyPI tonight: `in-toto-attestation==0.9.3`, `cryptography==50.0.1` (plus their deps). Optional extra: `pytest>=8` via `governed-receipt-verifier[test]`.

What you do **not** get (tested tonight):

1. **Signer trust is not established.** `--verify-key tests/fixtures/cosign.pub` proves “signed by the holder of this key,” not who that is. The key is vendored in the same repo as the examples. There is no independent trust root, validity window, or revocation.
2. **This pack verifies the published example corpus**, not live `a-11-oy.com` runtime output. Live receipts were **NOT_RUN** tonight (no live fetch).
3. **Tail truncation is not detected.** Deleting the last receipt of `examples/a11oy-khipu-chain.json` still returns `OVERALL: PASS` (exit 0). There is no signed head/count. Same limitation as 2026-11-19 (N5).
4. **Unsealed wrapper `id` is not verified.** Changing one hex character of the top-level `id` still returns PASS (exit 0). Same limitation as 2026-11-19 (N4).
5. Integrity is not truth: a PASS does not mean the recorded decision was correct.
6. `examples/daily-activity-receipt.json` and `examples/readiness-audit-receipt.json` verified tonight (integrity-only, exit 0). The daily-activity example has been described as drawn from a private dataset; you cannot re-derive it from source.
7. `examples/governed-action-v1-statement.json` is not a verifier input: `OVERALL: FAIL`, exit 1 (unsupported record).
8. `examples/lake-inference-receipt.json` FAILs as documented (`OVERALL: FAIL`, exit 1).
9. The former `SZLHOLDINGS/governed-receipt-verifier` Space is **not** a working verifier. Use the offline commands below.
10. The example file is named `a11oy-khipu-chain.json`. It is a receipt fixture, not a promotion of the Khipu model.

## 2. Prerequisites

You need Python ≥ 3.11 (tested 3.13.5), git (for examples), ~50 MB disk, and network access only for pip + optional clone.

## 3. Quickstart (exact commands, as tested 2026-12-03 7:13–7:14 AM ET)

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install governed-receipt-verifier==0.1.4
# CLI is on PATH as governed-receipt-verifier

git clone https://github.com/szl-holdings/governed-receipt-spec.git
cd governed-receipt-spec
# examples tested against main @ 849d31dc5c51a626582b923e33c7603341af6217

governed-receipt-verifier examples/a11oy-khipu-chain.json
# OVERALL: PASS (integrity-only; signatures not authenticated)   exit 0

governed-receipt-verifier --verify-key tests/fixtures/cosign.pub examples/a11oy-khipu-chain.json
# OVERALL: PASS (signatures verified with supplied key; trust/authorization not assessed)   exit 0
```

`SKIP` on `sig:` means no key was supplied, not a pass. Any FAIL is a non-zero exit.

## 4. Failure cases tested tonight

| Case | Result | Expected |
|---|---|---|
| `governed-receipt-verifier examples/lake-inference-receipt.json` | FAIL; exit 1 | documented FAIL |
| `governed-receipt-verifier examples/governed-action-v1-statement.json` | FAIL; exit 1 | documented, not a verifier input |
| Change first `"asset": "receipt"` to `"receiptX"` | FAIL; exit 1 | detect |
| Wrong public key | FAIL; exit 1 | detect |
| Delete middle receipt | FAIL; exit 1 | detect |
| N4: one-char change to wrapper `id` | PASS (exit 0) | **limitation** |
| N5: delete last receipt | PASS (exit 0) | **limitation** |

Full logs: `evidence/journeys/verifier.log`.

## 5. Support and offboarding (honest)

- For bugs, use GitHub Issues on `szl-holdings/governed-receipt-spec` (best effort, no SLA).
- For security issues, use GitHub private vulnerability reporting.
- No phone, chat, named engineer, or response-time guarantee is provided.
- To offboard, run `deactivate && pip uninstall governed-receipt-verifier && rm -rf governed-receipt-spec` — there is no SZL account to close.

## 6. Acceptance tests (this pack)

See `tests/test_at_verifier.py`. The tests were re-run 2026-12-03 7:16 AM ET as part of `24 passed in 1.34s`. Known limitations N4 and N5 remain documented and are asserted as still undetected.
