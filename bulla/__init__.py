"""Deprecated alias for the `huddlekey` package (this project was called BULLA).

`import bulla` and `import bulla.<module>` keep working for one release and
raise a DeprecationWarning. Import `huddlekey` instead."""
import importlib
import pkgutil
import sys
import warnings

import huddlekey
from huddlekey import *  # noqa: F401,F403
from huddlekey import __version__  # noqa: F401

warnings.warn("the 'bulla' package was renamed to 'huddlekey'; import huddlekey instead. "
              "The old name will be removed in the next release.", DeprecationWarning, stacklevel=2)

# Make `import bulla.core` and friends resolve to the huddlekey modules. Modules that need
# optional extras (for example the KMS SDKs) are bound lazily on first import.
_SKIP = {"__main__"}
for _m in pkgutil.iter_modules(huddlekey.__path__):
    if _m.name in _SKIP:
        continue
    try:
        _mod = importlib.import_module(f"huddlekey.{_m.name}")
    except ImportError:
        continue
    sys.modules[f"{__name__}.{_m.name}"] = _mod
    globals()[_m.name] = _mod

DEPRECATION_NOTICE = ("bulla: this command was renamed to 'huddlekey'. 'bulla' still works for this "
                      "release and will be removed in the next one.")


def main(argv=None) -> int:
    """Entry point for the old `bulla` command."""
    print(DEPRECATION_NOTICE, file=sys.stderr)
    from huddlekey.cli import main as _main
    return _main(argv)
