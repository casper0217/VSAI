from __future__ import annotations

import argparse
import math
import random
import statistics
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from vsai.acip.simulator import DefenseSimulationEnv


PolicyFn = Callable[[DefenseSimulationEnv, tuple[int, ...], random.Random], int]


def random_policy(env: DefenseSimulationEnv, state: tuple[int, ...], rng: random.Random) -> int:
    allowed = [a for a in range(env.NUM_ACTIONS) if env.is_action_allowed(a)]
    return rng.choice(allowed)


def fixed_rule_policy(env: DefenseSimulationEnv, state: tuple[int, ...], rng: random.Random) -> int:
    """약한 고정 규칙 기준선(Naive): 자산 0 → 1 → 2 → 3 인덱스 순서대로 검토 후 패치."""
    obs_flags = state[: env.NUM_ASSETS]
    for i in range(env.NUM_ASSETS):
        if obs_flags[i] == 2 and env.is_action_allowed(env.NUM_ASSETS + i):
            return env.NUM_ASSETS + i
    for i in range(env.NUM_ASSETS):
        if obs_flags[i] == 0 and env.is_action_allowed(i):
            return i
    return env.ACTION_STOP


def strong_heuristic_policy(env: DefenseSimulationEnv, state: tuple[int, ...], rng: random.Random) -> int:
    """강한 도메인 전문가 기준선: 기대 위험 감소 효율(risk*prob/cost) 내림차순으로 검토·패치.

    공정한 비교를 위해 약한 기준선뿐 아니라 강한 휴리스틱 기준선과도 RL을 대결시킴.
    """
    obs_flags = state[: env.NUM_ASSETS]
    ranked_indices = sorted(
        range(env.NUM_ASSETS),
        key=lambda i: (env.assets[i].risk_weight * env.assets[i].vuln_prob)
        / (env.assets[i].review_cost + env.assets[i].patch_cost),
        reverse=True,
    )
    # 1순위: 취약 확인된 자산 중 위험도/비용 효율이 가장 높은 것부터 패치
    for i in ranked_indices:
        if obs_flags[i] == 2 and env.is_action_allowed(env.NUM_ASSETS + i):
            return env.NUM_ASSETS + i
    # 2순위: 미검토 자산 중 패치 예산이 감당 가능한 고위험 자산부터 검토
    for i in ranked_indices:
        if obs_flags[i] == 0 and env.is_action_allowed(i):
            if env.budget >= env.assets[i].review_cost + env.assets[i].patch_cost:
                return i
    return env.ACTION_STOP


class UCB1ContextualBandit:
    """상태 요약(컨텍스트)별 즉각 보상 기대값을 학습하는 경량 Contextual Bandit."""

    def __init__(self, exploration_c: float = 1.2) -> None:
        self.c = exploration_c
        self.counts: dict[tuple[tuple[int, ...], int], int] = defaultdict(int)
        self.values: dict[tuple[tuple[int, ...], int], float] = defaultdict(float)
        self.total_pulls: dict[tuple[int, ...], int] = defaultdict(int)

    def select_action(
        self, env: DefenseSimulationEnv, state: tuple[int, ...], explore: bool = True
    ) -> int:
        allowed = [a for a in range(env.NUM_ACTIONS) if env.is_action_allowed(a)]
        if not explore:
            return max(allowed, key=lambda a: self.values[(state, a)])

        total = max(self.total_pulls[state], 1)

        def score(a: int) -> float:
            n = self.counts[(state, a)]
            if n == 0:
                return float("inf")
            return self.values[(state, a)] + self.c * math.sqrt(math.log(total) / n)

        return max(allowed, key=score)

    def train(self, env: DefenseSimulationEnv, episodes: int = 1500, seed_offset: int = 1000) -> None:
        for ep in range(episodes):
            state, _ = env.reset(seed=seed_offset + ep)
            done = False
            while not done:
                action = self.select_action(env, state, explore=True)
                next_state, reward, terminated, truncated, _ = env.step(action)
                self.total_pulls[state] += 1
                self.counts[(state, action)] += 1
                n = self.counts[(state, action)]
                old_v = self.values[(state, action)]
                self.values[(state, action)] = old_v + (reward - old_v) / n
                state = next_state
                done = terminated or truncated


class TabularQLearningAgent:
    """순차적 방어 의사결정을 학습하는 Tabular Q-Learning 에이전트 (CPU 초고속 학습)."""

    def __init__(self, alpha: float = 0.15, gamma: float = 0.95) -> None:
        self.alpha = alpha
        self.gamma = gamma
        self.q_table: dict[tuple[int, ...], list[float]] = defaultdict(
            lambda: [0.0] * DefenseSimulationEnv.NUM_ACTIONS
        )

    def select_action(
        self,
        env: DefenseSimulationEnv,
        state: tuple[int, ...],
        rng: random.Random,
        epsilon: float = 0.0,
    ) -> int:
        allowed = [a for a in range(env.NUM_ACTIONS) if env.is_action_allowed(a)]
        if epsilon > 0.0 and rng.random() < epsilon:
            return rng.choice(allowed)
        q_vals = self.q_table[state]
        return max(allowed, key=lambda a: q_vals[a])

    def train(self, env: DefenseSimulationEnv, episodes: int = 2500, seed_offset: int = 1000) -> None:
        rng = random.Random(seed_offset)
        for ep in range(episodes):
            epsilon = max(0.05, 0.9 * (1.0 - ep / episodes))
            state, _ = env.reset(seed=seed_offset + ep)
            done = False
            while not done:
                action = self.select_action(env, state, rng, epsilon=epsilon)
                next_state, reward, terminated, truncated, _ = env.step(action)
                done = terminated or truncated

                if done:
                    target = reward
                else:
                    next_allowed = [a for a in range(env.NUM_ACTIONS) if env.is_action_allowed(a)]
                    max_next_q = max(self.q_table[next_state][a] for a in next_allowed)
                    target = reward + self.gamma * max_next_q

                old_q = self.q_table[state][action]
                self.q_table[state][action] = old_q + self.alpha * (target - old_q)
                state = next_state


def evaluate_policy(
    name: str,
    policy_fn: PolicyFn,
    eval_seeds: list[int],
    episodes_per_seed: int = 40,
) -> dict[str, Any]:
    """학습 시드와 완전히 분리된 평가 시드에서 정책 성능(평균·표준편차) 측정."""
    env = DefenseSimulationEnv()
    seed_rewards: list[float] = []
    seed_risks: list[float] = []
    seed_costs: list[float] = []
    seed_fps: list[float] = []
    total_blocked = 0

    for seed in eval_seeds:
        rng = random.Random(seed)
        ep_rewards, ep_risks, ep_costs, ep_fps = [], [], [], []
        for ep in range(episodes_per_seed):
            state, _ = env.reset(seed=seed * 1000 + ep)
            done = False
            total_r = 0.0
            info: dict[str, Any] = {}
            while not done:
                action = policy_fn(env, state, rng)
                state, reward, terminated, truncated, info = env.step(action)
                total_r += reward
                done = terminated or truncated
            ep_rewards.append(total_r)
            ep_risks.append(info["residual_risk"])
            ep_costs.append(info["total_cost"])
            ep_fps.append(info["false_positive_patches"])
            total_blocked += info["blocked_actions"]

        seed_rewards.append(statistics.mean(ep_rewards))
        seed_risks.append(statistics.mean(ep_risks))
        seed_costs.append(statistics.mean(ep_costs))
        seed_fps.append(statistics.mean(ep_fps))

    return {
        "policy": name,
        "reward_mean": round(statistics.mean(seed_rewards), 3),
        "reward_std": round(statistics.pstdev(seed_rewards), 3),
        "residual_risk_mean": round(statistics.mean(seed_risks), 3),
        "residual_risk_std": round(statistics.pstdev(seed_risks), 3),
        "cost_mean": round(statistics.mean(seed_costs), 3),
        "fp_patches_mean": round(statistics.mean(seed_fps), 3),
        "policy_violations": total_blocked,
    }


def write_track_b_report(results: list[dict[str, Any]], output_dir: str | Path = "reports") -> Path:
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    report_path = out / f"acip_rl_track_b_{ts}.md"

    lines = [
        "# ACIP v3.1 Track B 방어 정책 강화학습 비교 실험 리포트",
        "",
        f"- **실행 시각 (UTC):** {datetime.now(timezone.utc).isoformat()}",
        "- **환경:** 독립 방어 시뮬레이터 (`DefenseSimulationEnv`, 초기 예산=8.0, 4개 합성 자산)",
        "- **검증 원칙:** 학습 시드(1000~3499)와 독립 평가 시드(5개 시드 × 40에피소드 = 200회) 완전 분리",
        "",
        "## 1. 정책별 정량 성능 비교 (낮은 잔여 위험·높은 보상이 우수)",
        "",
        "| 정책 (Policy) | 평균 보상 (Mean ± Std) | 잔여 위험 (Mean ± Std) | 평균 방어 비용 | 불필요 패치(오탐) | 제약 위반 |",
        "| :--- | :---: | :---: | :---: | :---: | :---: |",
    ]
    for r in results:
        lines.append(
            f"| `{r['policy']}` | `{r['reward_mean']} ± {r['reward_std']}` "
            f"| `{r['residual_risk_mean']} ± {r['residual_risk_std']}` "
            f"| `{r['cost_mean']}` | `{r['fp_patches_mean']}` | `{r['policy_violations']}` |"
        )

    lines.extend(
        [
            "",
            "## 2. 한계 및 안전 경계",
            "- 본 실험은 추상화된 합성 방어 시뮬레이터 결과이며, 실제 운영 시스템에 정책을 자동 배포하지 않습니다.",
            "- 자산별 위험 가중치와 비용은 연구 가정치이며 실제 환경에서는 조직의 자산 중요도·통제 비용에 맞춰 재보정해야 합니다.",
        ]
    )
    report_path.write_text("\n".join(lines), encoding="utf-8")
    return report_path


def run_rl_experiment(
    output_dir: str | Path = "reports",
    train_episodes: int = 15000,
) -> tuple[list[dict[str, Any]], Path]:
    eval_seeds = [11, 22, 33, 44, 55]

    train_env = DefenseSimulationEnv()
    bandit = UCB1ContextualBandit()
    bandit.train(train_env, episodes=train_episodes, seed_offset=1000)

    q_agent = TabularQLearningAgent()
    q_agent.train(train_env, episodes=train_episodes, seed_offset=1000)

    results = [
        evaluate_policy("random_policy", random_policy, eval_seeds),
        evaluate_policy("naive_fixed_rule", fixed_rule_policy, eval_seeds),
        evaluate_policy("strong_heuristic_rule", strong_heuristic_policy, eval_seeds),
        evaluate_policy(
            "contextual_bandit",
            lambda env, st, rng: bandit.select_action(env, st, explore=False),
            eval_seeds,
        ),
        evaluate_policy(
            "q_learning_rl",
            lambda env, st, rng: q_agent.select_action(env, st, rng, epsilon=0.0),
            eval_seeds,
        ),
    ]
    report_path = write_track_b_report(results, output_dir=output_dir)
    for r in results:
        print(
            f"[{r['policy']}] reward={r['reward_mean']}±{r['reward_std']} "
            f"residual_risk={r['residual_risk_mean']}±{r['residual_risk_std']} "
            f"cost={r['cost_mean']} fp={r['fp_patches_mean']} violations={r['policy_violations']}"
        )
    print(f"[ACIP Track B] 비교 리포트 생성 완료: {report_path}")
    return results, report_path


def main() -> None:
    parser = argparse.ArgumentParser(description="ACIP v3.1 Track B Defense RL Benchmark")
    parser.add_argument("--output-dir", default="reports", help="리포트 출력 디렉터리")
    parser.add_argument("--train-episodes", type=int, default=15000, help="학습 에피소드 수")
    args = parser.parse_args()
    run_rl_experiment(output_dir=args.output_dir, train_episodes=args.train_episodes)


if __name__ == "__main__":
    main()
