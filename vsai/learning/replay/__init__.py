"""SIMULATION 전용 오프라인 재생 환경 및 계약 인터페이스."""
from __future__ import annotations

from vsai.arena.solver_and_grader import OfflineArenaReplayEnv
from vsai.research.replay_contract import (
    OfflineReplayContractProtocol,
    OfflineReplayEnvContract,
    ReplayEnvObservation,
    verify_contract_equivalence,
)
from vsai.research.replay_harness import (
    EvaluatorTruthRecord,
    MultiPolicyAuthzApp,
    MultiResourceSpec,
    ObservableResponse,
    PolicyConfigSpec,
    PublicCandidate,
    RecordedAppSnapshot,
)

__all__ = [
    "EvaluatorTruthRecord",
    "MultiPolicyAuthzApp",
    "MultiResourceSpec",
    "ObservableResponse",
    "OfflineArenaReplayEnv",
    "OfflineReplayContractProtocol",
    "OfflineReplayEnvContract",
    "PolicyConfigSpec",
    "PublicCandidate",
    "RecordedAppSnapshot",
    "ReplayEnvObservation",
    "verify_contract_equivalence",
]
