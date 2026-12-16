# Onboarding pack — szl-openshell-receipts 0.3.2

**What you get:** The PyPI package `szl-openshell-receipts==0.3.2` provides governed receipts and a reach-delta witness for sandboxed agent runtimes.

**Quickstart status:** **VERIFIED** as of 2026-12-03 7:13–7:14 AM ET. All examples come from git tag `v0.3.2` (commit `89714bc0f5a6918330de93faa9f7a10e4a5465d9`).

**Important:** The PyPI wheel does **not** include the `examples/` or `governance/` folders (0 matching files in the 0.3.2 distribution). The documentation update in PR szl-openshell-receipts#33 (`szl-holdings/szl-openshell-receipts/pull/33`, private repository; link removed) — which the README references — was **merged** on 2026-11-27 3:24 AM ET (merge commit `edf1a03f` by `stephenlutar2-hash`).

## 1. What you can do today

- Install with `pip install szl-openshell-receipts==0.3.2` and use the `szl-openshell-receipts` command-line tool.
- To run the Usage examples shown in the documentation, clone tag `v0.3.2` and run the commands from that checkout.

## 2. Quickstart (as tested tonight)

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install szl-openshell-receipts==0.3.2

# szl-holdings/szl-openshell-receipts is now a private repository; this public clone step no longer works.
cd szl-openshell-receipts

szl-openshell-receipts ingest-log examples/openshell.sample.log --policy examples/policy.readonly-audit.yaml --commit 0000000000000000000000000000000000000000 --out r.jsonl
# ingest exit=0
szl-openshell-receipts verify r.jsonl
# verify exit=0
szl-openshell-receipts delta examples/policy.before.json examples/policy.after.json --prover-findings capability_expansion
# delta exit=0
szl-openshell-receipts controls governance/controls.json
# controls exit=0
```

Execution logs are available at `evidence/journeys/openshell-receipts.log`.

## 3. Support

Support is best-effort via GitHub Issues on `szl-holdings/szl-openshell-receipts`. There is no SLA. Please note that the repository is private: if you only have the wheel, you will still need access to a readable checkout to obtain the example files, otherwise the Usage commands will not have their required input files.
