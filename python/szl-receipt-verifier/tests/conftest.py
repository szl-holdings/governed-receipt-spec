"""Make the src-layout package importable when pytest runs from the repo root.

The estate-wide base-python-ci gate installs only the repository root package
(if one exists) and then runs ``pytest -q`` from the repository root. This
subproject uses a src layout, so without this hook the import in
``test_verify.py`` fails during collection (pytest exit code 2). Inserting
``src`` at the front of ``sys.path`` keeps the tests import-true regardless
of whether the package has been installed.
"""

import pathlib
import sys

_SRC = pathlib.Path(__file__).resolve().parents[1] / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))
