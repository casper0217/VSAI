"""Arena 구조화 정책 세계 생성기 (시드·조합형·반사실·메타모픽·Shrinking)."""
from __future__ import annotations

from vsai.arena.combinatorial_world_generator import (
    CombinatorialDynamicPolicyGenerator,
    CombinatorialPolicyFactors,
    compile_combinatorial_spec_to_proposal,
    compute_combinatorial_logic_signature,
    shrink_failing_combinatorial_world,
    shrink_failing_world_with_real_solver,
    verify_single_factor_counterfactual_family,
)
from vsai.arena.dynamic_world_generator import (
    SeededDynamicPolicyGenerator,
    compile_structured_spec_to_proposal,
    compute_policy_logic_signature,
)

__all__ = [
    "CombinatorialDynamicPolicyGenerator",
    "CombinatorialPolicyFactors",
    "SeededDynamicPolicyGenerator",
    "compile_combinatorial_spec_to_proposal",
    "compile_structured_spec_to_proposal",
    "compute_combinatorial_logic_signature",
    "compute_policy_logic_signature",
    "shrink_failing_combinatorial_world",
    "shrink_failing_world_with_real_solver",
    "verify_single_factor_counterfactual_family",
]
