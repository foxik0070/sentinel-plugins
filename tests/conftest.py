"""The detectors need Sentinel, so the tests cannot run without it.

Sentinel is looked up in SENTINEL_SRC, then as a sibling of this repository
(the layout of the Sentinel-complete monorepo) and finally in /opt/Sentinel.
When it is nowhere, the tests are skipped instead of failing at collection.

The detectors are imported as `sentinel.plugins.<name>` because that is how
the plugin manager registers them, which makes relative imports work. The
files live here, not in Sentinel, so this directory is added to the path of
the `sentinel.plugins` package.
"""
import os
import sys

import pytest

_HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _find_sentinel():
    for cand in (os.environ.get("SENTINEL_SRC"),
                 os.path.join(os.path.dirname(_HERE), "Sentinel"),
                 "/opt/Sentinel"):
        if cand and os.path.isdir(os.path.join(cand, "sentinel")):
            return cand
    return None


_ROOT = _find_sentinel()
if _ROOT is None:
    pytest.skip("Sentinel not found (set SENTINEL_SRC)", allow_module_level=True)

if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

import sentinel.plugins  # noqa: E402

# The detectors of this repository pose as part of sentinel.plugins.
if _HERE not in sentinel.plugins.__path__:
    sentinel.plugins.__path__.append(_HERE)
