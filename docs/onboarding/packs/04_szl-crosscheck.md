# Onboarding pack — szl-crosscheck 0.4.0

The offering is the PyPI package `szl-crosscheck==0.4.0`. It takes two independent harness receipt chains as input and returns one of these verdicts: `CONSISTENT`, `DIVERGENT`, `INCOMPARABLE`, or `INVALID`.

The package API and the published 2026-09-05 evidence pair are **VERIFIED** (2026-12-03 7:16 AM ET). The `v0.4.0` tag is `87daf04022e436b744e7db94690bd6e1df818acf`.

Please note that the **v0.4.0 README** still refers to `stdlib-chain.json` and `plane-chain.json`, which are **not in that tree**. This makes the tag README as shipped PARTIAL. Docs PR [szl-crosscheck#41](https://github.com/szl-holdings/szl-crosscheck/pull/41) was **merged** on 2026-11-27 3:24 AM ET (merge `28d64b6a`, by `stephenlutar2-hash`). The live `main` README now points to:

- `evidence/2026-09-05/crosscheck-stdlib-chain-20260905.json`
- `evidence/2026-09-05/crosscheck-fastapi-chain-20260905.json`

No new PyPI release has been cut since 0.4.0. If you only read the tag or README that shipped with 0.4.0, you will still see the old filenames.

## 1. Quickstart (as tested tonight)

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install szl-crosscheck==0.4.0

git clone --depth 1 --branch v0.4.0 https://github.com/szl-holdings/szl-crosscheck.git
cd szl-crosscheck
```

```python
import json
from szl_crosscheck import crosscheck
a = json.loads(open("evidence/2026-09-05/crosscheck-stdlib-chain-20260905.json").read())
b = json.loads(open("evidence/2026-09-05/crosscheck-fastapi-chain-20260905.json").read())
r = crosscheck(a, b)
print(r["verdict"])
# DIVERGENT
# lane bm25, worst_metric ndcg@10, max_rel_delta 0.039720364617546355
```

Package tests at the v0.4.0 tag: **302 passed in 0.46s**.

Logs are available at `evidence/journeys/crosscheck.log` and `evidence/journeys/crosscheck-api.log`.

## 2. Support

Support is provided on a best-effort basis through GitHub Issues on `szl-holdings/szl-crosscheck`. No SLA is offered.
