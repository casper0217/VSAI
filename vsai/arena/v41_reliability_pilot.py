"""Backward-compatible shim for `vsai.arena.experiments.v41_reliability_pilot`."""
from __future__ import annotations

import runpy
import sys

if __name__ == "__main__":
    runpy.run_module("vsai.arena.experiments.v41_reliability_pilot", run_name="__main__")
else:
    from vsai.arena.experiments import v41_reliability_pilot as _impl

    sys.modules[__name__] = _impl
