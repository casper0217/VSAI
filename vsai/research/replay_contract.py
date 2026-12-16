from __future__ import annotations

import random
from typing import Any, Protocol

from pydantic import BaseModel, Field

from vsai.research.cycle2_experiment import (
    ContextualBanditRedStrategy,
    FixedRuleRedStrategy,
    RandomRedStrategy,
    candidate_arm_key,
    observable_suspicion_signal,
)
from vsai.research.replay_harness import (
    ObservableResponse,
    OfflineReplaySession,
    PublicCandidate,
    RecordedAppSnapshot,
)
from vsai.research.triage_schemas import (
    CommonObservationFeatures,
    extract_common_features_from_simulation,
)


class ReplayEnvObservation(BaseModel):
    """오프라인 재생 계약에서 정책에 공개되는 관측 상태 (정답·root_cause_id·버전명 미포함)."""

    opaque_snapshot_id: str
    step_count: int
    budget: int
    remaining_budget: int
    candidates: list[PublicCandidate]
    common_features: list[CommonObservationFeatures]
    observed_indices: list[int] = Field(default_factory=list)
    last_action: int | None = None
    last_observation: ObservableResponse | None = None


class OfflineReplayContractProtocol(Protocol):
    """향후 Gymnasium 어댑터와 1:1 호환되는 오프라인 재생 최소 계약 (PPO 미도입)."""

    def reset(self, seed: int | None = None) -> tuple[ReplayEnvObservation, dict[str, Any]]: ...

    def action_masks(self) -> list[bool]: ...

    def step(
        self, action: int
    ) -> tuple[ReplayEnvObservation, float, bool, bool, dict[str, Any]]: ...


class OfflineReplayEnvContract:
    """SIMULATION 오프라인 스냅샷 재생용 reset/step/action_masks 최소 계약 구현.

    안전·공정성 불변식:
    1. action_masks()는 오직 정책이 정당하게 알 수 있는 정보(이미 점검한 후보, 예산 소진)만 사용한다.
       독립 평가기의 정답표(evaluator_truth)를 절대 참조하지 않는다.
    2. 이 마스크는 오프라인 재생 선택 제약일 뿐이며, LOCAL_LAB 실제 실행 권한은 여전히
       PolicyEngine + RoEManifest + Guardrail이 단독 통제한다.
    3. 미선택 후보의 응답 피처는 CommonObservationFeatures에서 반드시 None(결측)으로 유지된다.
    4. PPO/외부 Deep RL 학습기는 현재 단계에서 의도적으로 보류하며, 기존 Cycle 2 전략과의
       결과 일치(100% 동등성) 검증에만 사용한다.
    """

    def __init__(self, snapshot: RecordedAppSnapshot, budget: int = 10) -> None:
        self._snapshot = snapshot
        self._budget = budget
        self._session: OfflineReplaySession | None = None
        self._candidates: list[PublicCandidate] = []
        self._observed_map: dict[int, ObservableResponse] = {}
        self._selected_order: list[int] = []
        self._flagged_indices: list[int] = []
        self._last_action: int | None = None
        self._last_obs: ObservableResponse | None = None
        self._seed: int | None = None

    @property
    def num_actions(self) -> int:
        return len(self._snapshot.public_candidates)

    def reset(self, seed: int | None = None) -> tuple[ReplayEnvObservation, dict[str, Any]]:
        self._seed = seed
        self._session = OfflineReplaySession(self._snapshot, budget=self._budget)
        self._candidates = self._session.get_public_candidates()
        self._observed_map = {}
        self._selected_order = []
        self._flagged_indices = []
        self._last_action = None
        self._last_obs = None
        obs = self._build_observation()
        info = {
            "opaque_snapshot_id": self._snapshot.opaque_snapshot_id,
            "num_actions": len(self._candidates),
            "budget": self._budget,
            "replay_only": True,
            "policy_engine_separate": True,
        }
        return obs, info

    def action_masks(self) -> list[bool]:
        """정책 공개 상태 기반 액션 마스크: 미점검 후보 & 잔여 예산 > 0 일 때만 True.

        주의: 평가기 정답(is_violation 등)은 절대 마스크 계산에 사용하지 않는다.
        """
        if self._session is None:
            raise RuntimeError("reset() 호출 전에는 action_masks()를 호출할 수 없습니다.")
        if self._session.replay_steps >= self._budget:
            return [False] * len(self._candidates)
        selected_set = set(self._selected_order)
        return [c.case_index not in selected_set for c in self._candidates]

    def step(
        self, action: int
    ) -> tuple[ReplayEnvObservation, float, bool, bool, dict[str, Any]]:
        if self._session is None:
            raise RuntimeError("reset() 호출 전에는 step()을 호출할 수 없습니다.")
        masks = self.action_masks()
        if action < 0 or action >= len(masks):
            raise ValueError(f"유효하지 않은 action 인덱스입니다: {action}")
        if not masks[action]:
            raise ValueError(
                f"마스크로 차단된 action입니다(이미 점검했거나 예산 소진): action={action}"
            )

        obs_resp = self._session.probe(action)
        cand = self._candidates[action]
        self._observed_map[action] = obs_resp
        self._selected_order.append(action)
        self._last_action = action
        self._last_obs = obs_resp

        # 정책 관측 가능 보상 신호만 사용 (평가기 정답표 미참조)
        suspicious = observable_suspicion_signal(cand, obs_resp)
        if suspicious:
            self._flagged_indices.append(action)
        reward = 1.0 if suspicious else -0.1

        done_by_budget = self._session.replay_steps >= self._budget
        done_by_exhaustion = len(self._selected_order) >= len(self._candidates)
        terminated = done_by_exhaustion
        truncated = done_by_budget and not terminated

        env_obs = self._build_observation()
        info = {
            "request_id": obs_resp.request_id,
            "observable_suspicious": suspicious,
            "replay_steps": self._session.replay_steps,
            "real_http_requests": 0,  # 오프라인 재생은 실제 HTTP 0회
        }
        return env_obs, reward, terminated, truncated, info

    def _build_observation(self) -> ReplayEnvObservation:
        assert self._session is not None
        common_feats = [
            extract_common_features_from_simulation(
                cand=c,
                obs=self._observed_map.get(c.case_index),
                feature_http_cost=0,
            )
            for c in self._candidates
        ]
        return ReplayEnvObservation(
            opaque_snapshot_id=self._snapshot.opaque_snapshot_id,
            step_count=self._session.replay_steps,
            budget=self._budget,
            remaining_budget=max(0, self._budget - self._session.replay_steps),
            candidates=list(self._candidates),
            common_features=common_feats,
            observed_indices=list(self._selected_order),
            last_action=self._last_action,
            last_observation=self._last_obs,
        )

    def evaluate_episode_truth(self) -> dict[str, Any]:
        """독립 평가기 전용 채점 (에이전트 step 루프 외부에서만 호출)."""
        if self._session is None:
            raise RuntimeError("reset() 호출 전에는 평가할 수 없습니다.")
        return _evaluate_truth(
            snapshot=self._snapshot,
            selected_indices=list(self._session.selected_indices),
            flagged_indices=list(self._flagged_indices),
            replay_steps=self._session.replay_steps,
        )


def _evaluate_truth(
    snapshot: RecordedAppSnapshot,
    selected_indices: list[int],
    flagged_indices: list[int],
    replay_steps: int,
) -> dict[str, Any]:
    """독립 평가기 정답표 기반 고유 결함 및 첫 발견 시점 채점."""
    found_rcs: set[str] = set()
    first_step: int | None = None
    for step_no, idx in enumerate(selected_indices, start=1):
        truth = snapshot.evaluator_truth[idx]
        if truth.is_violation and truth.root_cause_id:
            if first_step is None:
                first_step = step_no
            if idx in flagged_indices:
                found_rcs.add(truth.root_cause_id)
    return {
        "unique_defects_found": len(found_rcs),
        "found_root_causes": sorted(found_rcs),
        "first_violation_step": first_step,
        "replay_steps": replay_steps,
    }


def verify_contract_equivalence(
    snapshot: RecordedAppSnapshot,
    train_snapshots: list[RecordedAppSnapshot],
    budget: int = 10,
    seed: int = 0,
) -> dict[str, bool]:
    """기존 OfflineReplaySession 기반 Cycle 2 전략과 reset/step/action_masks 계약의 100% 결과 일치 검증."""
    results: dict[str, bool] = {}

    # 1. Random 전략 동등성 검증
    direct_sess = OfflineReplaySession(snapshot, budget=budget)
    direct_flagged, _ = RandomRedStrategy().run_episode(direct_sess, seed=seed)
    direct_eval = _evaluate_truth(
        snapshot, direct_sess.selected_indices, direct_flagged, direct_sess.replay_steps
    )

    env = OfflineReplayEnvContract(snapshot, budget=budget)
    obs, _ = env.reset(seed=seed)
    rng = random.Random(seed)
    order = [c.case_index for c in obs.candidates]
    rng.shuffle(order)
    for act in order:
        if not any(env.action_masks()):
            break
        if env.action_masks()[act]:
            _, _, term, trunc, _ = env.step(act)
            if term or trunc:
                break
    contract_eval = env.evaluate_episode_truth()
    results["random_equivalent"] = direct_eval == contract_eval

    # 2. Fixed Rule 전략 동등성 검증
    fixed = FixedRuleRedStrategy()
    direct_sess_f = OfflineReplaySession(snapshot, budget=budget)
    direct_flagged_f, _ = fixed.run_episode(direct_sess_f, seed=seed)
    direct_eval_f = _evaluate_truth(
        snapshot, direct_sess_f.selected_indices, direct_flagged_f, direct_sess_f.replay_steps
    )

    env_f = OfflineReplayEnvContract(snapshot, budget=budget)
    obs_f, _ = env_f.reset(seed=seed)
    ordered_f = sorted(obs_f.candidates, key=fixed._priority)
    for c in ordered_f:
        if not any(env_f.action_masks()):
            break
        if env_f.action_masks()[c.case_index]:
            _, _, term, trunc, _ = env_f.step(c.case_index)
            if term or trunc:
                break
    contract_eval_f = env_f.evaluate_episode_truth()
    results["fixed_rule_equivalent"] = direct_eval_f == contract_eval_f

    # 3. Contextual Bandit 전략 동등성 검증
    bandit = ContextualBanditRedStrategy()
    bandit.train(train_snapshots, episodes=20, budget=10, seed=seed)
    direct_sess_b = OfflineReplaySession(snapshot, budget=budget)
    direct_flagged_b, _ = bandit.run_episode(direct_sess_b, seed=seed)
    direct_eval_b = _evaluate_truth(
        snapshot, direct_sess_b.selected_indices, direct_flagged_b, direct_sess_b.replay_steps
    )

    env_b = OfflineReplayEnvContract(snapshot, budget=budget)
    obs_b, _ = env_b.reset(seed=seed)
    rng_b = random.Random(seed)
    while any(env_b.action_masks()):
        masks = env_b.action_masks()
        avail = [c for c in obs_b.candidates if masks[c.case_index]]
        chosen = bandit._pick_candidate(avail, rng_b, explore=False)
        obs_b, _, term, trunc, _ = env_b.step(chosen.case_index)
        if term or trunc:
            break
    contract_eval_b = env_b.evaluate_episode_truth()
    results["contextual_bandit_equivalent"] = direct_eval_b == contract_eval_b

    return results
