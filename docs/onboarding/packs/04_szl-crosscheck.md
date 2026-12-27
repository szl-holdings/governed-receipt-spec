# Crosscheck 0.4.1

[szl-crosscheck](https://pypi.org/project/szl-crosscheck/0.4.1/) compares two harness receipt chains. It returns `CONSISTENT`, `DIVERGENT`, `INCOMPARABLE` or `INVALID` for the supplied measurements.

## Compare two published chains

Start in a fresh Python 3.11+ environment with Git installed. The package comes from PyPI. The public repository provides the two evidence files.

```bash
python -m pip install szl-crosscheck==0.4.1
git clone --depth 1 --branch v0.4.1 https://github.com/szl-holdings/szl-crosscheck.git evidence-source
```

Run this Python example from the directory containing `evidence-source`. It uses the installed package and reads the checked-out evidence as data.

```python
import json
from pathlib import Path
from szl_crosscheck import crosscheck

root = Path("evidence-source/evidence/2026-09-05")
a = json.loads((root / "crosscheck-stdlib-chain-20260905.json").read_bytes())
b = json.loads((root / "crosscheck-fastapi-chain-20260905.json").read_bytes())
print(crosscheck(a, b, rel_tol=0.01)["verdict"])
```

The expected verdict is **DIVERGENT**. The measurements differ beyond the 1% relative tolerance. This command compares saved evidence without rerunning either harness.

On 2026-12-27 UTC, both files at `v0.4.1` matched the published pair used for this check. The [filename correction](https://github.com/szl-holdings/szl-crosscheck/pull/41) identifies the same inputs. Older instructions referring to `stdlib-chain.json` or `plane-chain.json` predate the correction.

## Support

Use GitHub Issues on `szl-holdings/szl-crosscheck` for best-effort support.
