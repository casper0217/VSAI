"""호환성 래퍼(Legacy Import/CLI/Monkeypatch Shim) — 실제 구현은 vsai.arena.experiments.v317_acceptance_supplement입니다."""
from __future__ import annotations

import runpy
import sys

if __name__ == "__main__":
    runpy.run_module("vsai.arena.experiments.v317_acceptance_supplement", run_name="__main__")
else:
    from vsai.arena.experiments import v317_acceptance_supplement as _impl

    # 동일 모듈 객체 바인딩으로 monkeypatch/mock.patch/내부 참조 호환성 100% 보장
    sys.modules[__name__] = _impl
