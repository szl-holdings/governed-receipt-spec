#!/usr/bin/env python3
"""Verify imports from a real installed wheel, outside the source tree.

Accept a PEP 420 namespace root only when its search paths are all inside the
isolated venv. Individual modules must be loaded from installed module files.
"""
from __future__ import annotations
import importlib
import json
import pathlib
import sys

MODULES = (
    "governed_receipt_verifier",
    "governed_receipt_verifier.estate_boundary",
    "governed_receipt_verifier.estate_kernel",
    "governed_receipt_verifier.verify_estate",
    "governed_receipt_verifier.ietf_receipts",
    "governed_receipt_verifier.mral_attest",
    "governed_receipt_verifier.verify",
)

def main() -> int:
    venv = pathlib.Path(sys.prefix).resolve()
    if sys.prefix == sys.base_prefix:
        raise RuntimeError("ISOLATED_VENV_REQUIRED")
    validated = []
    for name in MODULES:
        module = importlib.import_module(name)
        origin = getattr(module, "__file__", None)
        if origin is None:
            # The installed distribution may deliberately use a namespace root.
            paths = [pathlib.Path(p).resolve() for p in getattr(module, "__path__", ())]
            if not paths or any(not p.is_relative_to(venv) for p in paths):
                raise RuntimeError(f"INSTALLED_NAMESPACE_PATH_REQUIRED:{name}")
        else:
            path = pathlib.Path(origin).resolve()
            if not path.is_relative_to(venv):
                raise RuntimeError(f"SOURCE_TREE_IMPORT_FORBIDDEN:{name}")
        validated.append(name)
    print(json.dumps({"status":"PASS","installed_imports":validated}))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
