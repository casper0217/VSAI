"""VSAI 제품·연구 공통 — 독립 방어 효과 평가·디지털 트윈·퍼플팀·재점검 계층."""
from __future__ import annotations

from vsai.acip.digital_twin import DigitalTwinGraph, TwinAsset, TwinEdge
from vsai.acip.purple_team import HITLReviewStore, RoEManifest, build_purple_team_brief
from vsai.acip.remediation_pilot import (
    BlueTeamLogRecord,
    DetectionAssessment,
    RemediationClosureResult,
    assess_detection,
    verify_and_close_access_finding,
)
from vsai.acip.simulator import DefenseSimulationEnv, SyntheticAssetSpec
from vsai.arena.defense_evaluator import (
    BUILTIN_ALERT_VS_SOC_BOUNDARY_NOTE,
    COMMON_MODE_RISK_ANALYSIS_NOTE,
    IndependentDefenseOracle,
    evaluate_defense_suite_strict,
    run_defense_fault_injection_controls,
)

__all__ = [
    "BUILTIN_ALERT_VS_SOC_BOUNDARY_NOTE",
    "BlueTeamLogRecord",
    "COMMON_MODE_RISK_ANALYSIS_NOTE",
    "DefenseSimulationEnv",
    "DetectionAssessment",
    "DigitalTwinGraph",
    "HITLReviewStore",
    "IndependentDefenseOracle",
    "RemediationClosureResult",
    "RoEManifest",
    "SyntheticAssetSpec",
    "TwinAsset",
    "TwinEdge",
    "assess_detection",
    "build_purple_team_brief",
    "evaluate_defense_suite_strict",
    "run_defense_fault_injection_controls",
    "verify_and_close_access_finding",
]
