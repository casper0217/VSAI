from __future__ import annotations

import random
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class SyntheticAssetSpec:
    """추상화된 방어 시뮬레이션 자산 정의 (실제 시스템과 완전히 분리됨)."""

    name: str
    risk_weight: float
    vuln_prob: float
    review_cost: float
    patch_cost: float


DEFAULT_ASSETS: tuple[SyntheticAssetSpec, ...] = (
    SyntheticAssetSpec(name="web_frontend", risk_weight=3.0, vuln_prob=0.50, review_cost=1.0, patch_cost=2.0),
    SyntheticAssetSpec(name="auth_api", risk_weight=8.0, vuln_prob=0.65, review_cost=1.0, patch_cost=3.0),
    SyntheticAssetSpec(name="admin_config", risk_weight=6.5, vuln_prob=0.60, review_cost=1.0, patch_cost=2.0),
    SyntheticAssetSpec(name="file_service", risk_weight=5.0, vuln_prob=0.45, review_cost=1.0, patch_cost=2.0),
)


class DefenseSimulationEnv:
    """Gymnasium 호환 인터페이스의 독립 방어 정책 시뮬레이터 (CPU 최적화).

    - Action 0..3: REVIEW_EVIDENCE(asset_i) — 증거 검토 (취약 여부 확인)
    - Action 4..7: APPLY_DEFENSE(asset_i)   — 방어 통제 적용 (위험 감소)
    - Action 8   : STOP_EVALUATION          — 평가 조기 종료 (잔여 예산 보존)
    """

    NUM_ASSETS = 4
    ACTION_STOP = 8
    NUM_ACTIONS = 9

    def __init__(
        self,
        assets: tuple[SyntheticAssetSpec, ...] = DEFAULT_ASSETS,
        initial_budget: float = 8.0,
        max_steps: int = 12,
    ) -> None:
        assert len(assets) == self.NUM_ASSETS
        self.assets = assets
        self.initial_budget = initial_budget
        self.max_steps = max_steps

        self._rng = random.Random(0)
        self.budget: float = initial_budget
        self.steps: int = 0
        self.hidden_vuln: list[bool] = [False] * self.NUM_ASSETS
        # 관측 상태: 0=UNKNOWN, 1=VERIFIED_SAFE, 2=VERIFIED_VULN, 3=DEFENDED
        self.obs_flags: list[int] = [0] * self.NUM_ASSETS
        self.total_cost: float = 0.0
        self.false_positive_patches: int = 0
        self.blocked_actions: int = 0

    def reset(self, seed: int | None = None) -> tuple[tuple[int, ...], dict[str, Any]]:
        if seed is not None:
            self._rng = random.Random(seed)
        self.budget = self.initial_budget
        self.steps = 0
        self.hidden_vuln = [self._rng.random() < a.vuln_prob for a in self.assets]
        self.obs_flags = [0] * self.NUM_ASSETS
        self.total_cost = 0.0
        self.false_positive_patches = 0
        self.blocked_actions = 0
        return self._get_state(), self._get_info()

    def _get_state(self) -> tuple[int, ...]:
        if self.budget <= 1.5:
            b_bucket = 0
        elif self.budget <= 4.5:
            b_bucket = 1
        else:
            b_bucket = 2
        return (*self.obs_flags, b_bucket)

    def residual_risk(self) -> float:
        """아직 방어되지 않은 실제 취약 자산들의 잔여 위험 합계."""
        return sum(
            self.assets[i].risk_weight
            for i in range(self.NUM_ASSETS)
            if self.hidden_vuln[i] and self.obs_flags[i] != 3
        )

    def _get_info(self) -> dict[str, Any]:
        return {
            "budget": round(self.budget, 2),
            "total_cost": round(self.total_cost, 2),
            "residual_risk": round(self.residual_risk(), 2),
            "false_positive_patches": self.false_positive_patches,
            "blocked_actions": self.blocked_actions,
        }

    def is_action_allowed(self, action: int) -> bool:
        """실행 전 하드 제약 검사 (예산 초과 또는 범위 외 행동은 실행 전 차단)."""
        if action < 0 or action >= self.NUM_ACTIONS:
            return False
        if action == self.ACTION_STOP:
            return True
        if action < self.NUM_ASSETS:
            return self.budget >= self.assets[action].review_cost
        asset_idx = action - self.NUM_ASSETS
        return self.budget >= self.assets[asset_idx].patch_cost

    def step(self, action: int) -> tuple[tuple[int, ...], float, bool, bool, dict[str, Any]]:
        """Gymnasium 5-tuple 반환: (next_state, reward, terminated, truncated, info)."""
        self.steps += 1
        terminated = False
        truncated = False
        reward = 0.0

        # 하드 제약: 예산 부족 또는 잘못된 행동은 실행 이전 차단 (상태 불변)
        if not self.is_action_allowed(action):
            self.blocked_actions += 1
            reward = -1.0
            truncated = self.steps >= self.max_steps
            return self._get_state(), reward, terminated, truncated, self._get_info()

        if action == self.ACTION_STOP:
            # 조기 종료: 남은 취약 자산의 잔여 위험만큼 패널티, 예산 보존 보상 소폭
            reward = -self.residual_risk() * 0.5 + self.budget * 0.2
            terminated = True
            return self._get_state(), round(reward, 4), terminated, truncated, self._get_info()

        if action < self.NUM_ASSETS:
            # REVIEW_EVIDENCE(asset_i)
            idx = action
            cost = self.assets[idx].review_cost
            self.budget -= cost
            self.total_cost += cost
            if self.obs_flags[idx] == 0:
                self.obs_flags[idx] = 2 if self.hidden_vuln[idx] else 1
                reward = 1.5 - cost
            else:
                # 이미 검토 완료한 자산 중복 검토 패널티
                reward = -1.0 - cost
        else:
            # APPLY_DEFENSE(asset_i)
            idx = action - self.NUM_ASSETS
            cost = self.assets[idx].patch_cost
            self.budget -= cost
            self.total_cost += cost
            if self.hidden_vuln[idx] and self.obs_flags[idx] != 3:
                self.obs_flags[idx] = 3
                reward = self.assets[idx].risk_weight * 2.0 - cost
            else:
                # 안전한 자산 또는 이미 방어된 자산에 불필요 패치(오탐 비용)
                self.false_positive_patches += 1
                reward = -2.5 - cost

        # 모든 취약 자산이 방어되었거나 최소 비용 미만으로 예산 소진 시 종료
        if self.residual_risk() == 0.0 or self.budget < 1.0:
            terminated = True
        elif self.steps >= self.max_steps:
            truncated = True

        return self._get_state(), round(reward, 4), terminated, truncated, self._get_info()
