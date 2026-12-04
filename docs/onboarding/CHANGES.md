# Kimi wording pass — onboarding packs

Date: 2026-12-03 (America/New_York).
Model: `kimi-k3.1-pro:cloud` via a local Ollama generate API (`stream:false`, `think:false`) on the laptop used for the wording pass.
Inputs: only `README.md` and `packs/01-05` from the local 2026-12-03 onboarding rebuild. Working trees, evidence logs, virtual environments, and tests were not sent to the model.
Output of the wording pass: a sibling local folder. The rebuild source tree was not modified during that pass.

## Redactions (before Kimi)

**Total: 1.** One email address in `README.md` was masked to `[REDACTED-EMAIL]` before the prompt was written. The placeholder was left unchanged in the model output and was not expanded. No tokens, keys, passwords, connection strings, `.env` values, or other customer personal data were present in the six files.

## Publication prep (this pull request)

For this PR, `[REDACTED-EMAIL]` in `README.md` was replaced with the published general-inquiries address `hello@szlholdings.com`, taken from estate `SUPPORT.md` / `CITATION.cff` files (for example the platform support doc). The original masked address was not a public support contact and was not restored. A Support section was added. Internal workspace paths, and an internal standing-order name, were removed from the customer-facing README so they are not published. No secrets, keys, tokens, private customer records, or wallet pay-to addresses were found in the packs. Guardrail 0.1.3 remains **UNSIGNED** by default. Khipu stays excluded / not promoted.

## Tokens and latency

All times below are America/New_York. Prompt/eval counts are Ollama `prompt_eval_count` / `eval_count`. Latency is wall-clock time on the laptop.

| File | Prompt | Eval | Latency | Notes |
|---|---:|---:|---:|---|
| `05_szl-energy-attest.md` (attempt 1, discarded) | 735 | 28 | 1.005 s | Returned only a preamble ("I'll rewrite…"). Not used. |
| `05_szl-energy-attest.md` (attempt 2, used) | 754 | 340 | 3.777 s | Started ~7:36:33 AM ET |
| `04_szl-crosscheck.md` | 1027 | 639 | 6.259 s | Started ~7:37:45 AM ET |
| `03_szl-openshell-receipts.md` | 1007 | 631 | 5.783 s | Started ~7:38:36 AM ET |
| `02_szl-guardrail-receipt.md` | 1017 | 609 | 5.654 s | Started ~7:39:26 AM ET |
| `README.md` | 1149 | 758 | 7.316 s | Started ~7:40:17 AM ET |
| `01_governed-receipt-verifier.md` | 2022 | 3689 | 40.564 s | Finished ~7:42 AM ET. Response included a long hidden-reasoning preamble; only the markdown document was kept. |

- **Successful / used calls:** prompt **6,976** / eval **6,666** / latency **69.353 s**
- **All API calls (including discarded attempt 1):** prompt **7,711** / eval **6,694** / latency **70.358 s**

## Fact check (after edits)

For every file, URLs, hashes, version pins, version strings, status-label counts, and fenced command blocks match the scrubbed source. No status was upgraded. Guardrail 0.1.3 remains **UNSIGNED** by default (`UNSIGNED-honest`, `signed  : False`, `NOT authenticated`). Khipu stays excluded / not promoted.

## Per-file wording and reverts

### README.md

Main wording: turned the opening into second-person customer language ("packages you can install and run today"); kept the rebuild notice, the observed window, Python 3.13.5, the packs table (all versions, **VERIFIED** labels, and links), the pytest block (`24 passed in 1.34s`), the internal-not-customer-witnessed caveat, and the rules block (no secrets, three unpaid inference probes only, results not invented). For this PR the Support section uses `hello@szlholdings.com`, and internal paths were dropped.

Reverted from Kimi: "`szl-khipu` is available on PyPI" back to "`szl-khipu` is on PyPI", so the line does not sound promotional. The rest of the exclusion is unchanged: it was **not** given a customer pack; standing order is not to promote Khipu; "Khipu was not promoted".

Accuracy: high. Table, commands, and numbers were exact. One promotional adjective was reverted.

### packs/01_governed-receipt-verifier.md

Main wording: "This offering is the PyPI package…"; "The release includes a wheel and sdist for 0.1.1 only and is not yanked"; "If you only `pip install`…"; "What you do **not** get"; support bullets rephrased as "For bugs / For security / To offboard". All 10 limitations, N4/N5, **NOT_RUN**, the khipu-chain filename caveat ("receipt fixture, not a promotion of the Khipu model"), hashes, dates, dependency pins, the quickstart block, and the failure table are intact.

Reverted from Kimi: none in the document itself. Kimi prepended a long chain-of-thought / planning preamble before the heading; that preamble was stripped and is not in the output.

Accuracy: high on the extracted document. The model ignored "output only the markdown" until after reasoning at length (`eval_count` 3689). After the preamble was removed, facts and commands checked clean.

### packs/02_szl-guardrail-receipt.md

Main wording: light cleanup ("This package wraps…", "What you can do today", "This is expected behavior", "Support is best-effort via GitHub Issues"). Default output remains **UNSIGNED-honest**. Demo still prints `signed  : False`, STRUCTURAL-ONLY / NOT authenticated. `--require-authenticated` still exits **3**. "tonight's demo was UNSIGNED" is kept. Command blocks are unchanged.

Reverted from Kimi: none.

Accuracy: high. This was the cleanest file; UNSIGNED-by-default labelling is complete.

### packs/03_szl-openshell-receipts.md

Main wording: "What you get" / "Quickstart status" / "Important" labels; CLI described as the command-line tool; private-repo caveat kept (wheel-only customers still need a readable checkout for examples). Commands, tag `v0.3.2`, hash `89714bc0f5a6918330de93faa9f7a10e4a5465d9`, merge `edf1a03f`, and "0 matching files" are unchanged.

Reverted from Kimi: heading `## 2. Quickstart (verified tonight)` restored to `## 2. Quickstart (as tested tonight)`. "Verified" here would have upgraded the source's "as tested" wording.

Accuracy: high after the heading revert.

### packs/04_szl-crosscheck.md

Main wording: spelled out the four verdicts; "Please note that" on the stale tag README; "If you only read the tag or README…"; "Support is provided on a best-effort basis". **PARTIAL** for the shipped tag README is kept. Verdict `DIVERGENT`, `max_rel_delta 0.039720364617546355`, **302 passed in 0.46s**, tag hash `87daf04022e436b744e7db94690bd6e1df818acf`, merge `28d64b6a`, and both evidence filenames / code blocks are unchanged.

Reverted from Kimi: none.

Accuracy: high.

### packs/05_szl-energy-attest.md

Main wording: "What you get" / "It creates and checks" / "CPU computer without NVML" / "Quickstart status" / "Programmatic use" / "Support is best-effort through GitHub Issues". **UNAVAILABLE**, **SAMPLE**, and **UNSIGNED** (including `signed=False, valid=True` — HONEST-BUT-UNSIGNED) are unchanged, as are the commands and the "do not publish measured or signed energy figures" warning.

Reverted from Kimi: none on the used output. Attempt 1 was discarded because it was only a one-sentence preamble.

Accuracy: high on attempt 2.

## Laptop cleanup

- After each file, temporary wording-pass prompt and response files were deleted.
- Final check: **0** of those temporary files remain.
- No push, publish, or send was performed during the wording pass itself.
