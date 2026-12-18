from __future__ import annotations

import importlib
from pathlib import Path

import pytest

pytestmark = pytest.mark.fast

FACADE_PACKAGES: tuple[str, ...] = (
    "vsai.web",
    "vsai.knowledge",
    "vsai.evidence",
    "vsai.reasoning",
    "vsai.defense",
    "vsai.reporting",
    "vsai.learning",
    "vsai.learning.policies",
    "vsai.learning.replay",
    "vsai.arena.environments",
    "vsai.arena.generators",
    "vsai.arena.setters",
    "vsai.arena.validators",
    "vsai.arena.solvers",
    "vsai.arena.graders",
    "vsai.arena.experiments",
    "vsai.research.benchmarks",
)

VERSIONED_ARENA_RUNNERS: tuple[str, ...] = (
    "cycle_runner",
    "llm_pilot_runner",
    "prompt_ablation_runner",
    "turn_chain_rescorer",
    "pre_v316_acceptance",
    "v316_setter_e2e_runner",
    "v316_controls_verifier",
    "v316_polish_verifier",
    "sim_policy_learning_exp",
    "v317_acceptance_supplement",
    "v317_reacceptance_runner",
    "v318_pilot_runner",
    "v319_pilot_runner",
    "v41_reliability_pilot",
)


def test_domain_facade_packages_import_and_expose_symbols() -> None:
    """리팩터링된 제품·Arena·학습·연구 도메인 Facade 패키지가 모두 정상 로드되고 공개 심볼을 노출한다."""
    for pkg_name in FACADE_PACKAGES:
        mod = importlib.import_module(pkg_name)
        assert mod is not None
        if pkg_name != "vsai.arena.experiments":
            exported = getattr(mod, "__all__", [])
            assert len(exported) >= 1, f"{pkg_name} has empty __all__"


def test_versioned_arena_runners_moved_and_legacy_shims_compatible() -> None:
    """14개 버전별 Arena 실험 실행기가 vsai/arena/experiments/로 이동되고 기존 경로와 동일 모듈 객체로 호환된다."""
    exp_dir = Path("vsai/arena/experiments")
    for name in VERSIONED_ARENA_RUNNERS:
        assert (exp_dir / f"{name}.py").is_file(), f"Missing moved runner: {name}"
        m_new = importlib.import_module(f"vsai.arena.experiments.{name}")
        m_old = importlib.import_module(f"vsai.arena.{name}")
        assert m_new is not None and m_old is not None
        assert m_old is m_new, f"Legacy shim for {name} must bind identical module object for monkeypatch compat"

    # 기존 내부 심볼 참조 호환성 검증
    from vsai.arena.v316_setter_e2e_runner import _derive_grounded_cwe
    from vsai.arena.v318_pilot_runner import _collect_legacy_prior_metadata

    assert callable(_derive_grounded_cwe)
    assert callable(_collect_legacy_prior_metadata)


def test_no_empty_directories_under_vsai() -> None:
    """불필요한 빈 폴더가 vsai/ 하위에 존재하지 않음을 검증한다."""
    vsai_root = Path("vsai")
    empty_dirs = [
        str(d)
        for d in vsai_root.rglob("*")
        if d.is_dir()
        and d.name != "__pycache__"
        and "node_modules" not in d.parts
        and not any(d.iterdir())
    ]
    assert empty_dirs == [], f"Unexpected empty directories under vsai/: {empty_dirs}"
