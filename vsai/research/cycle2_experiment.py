from __future__ import annotations

import math
import random
import statistics
import time
import tracemalloc
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx

from vsai.research.replay_harness import (
    FIXED_EVAL_CONFIGS,
    MULTI_RES_BY_ID,
    MULTI_SUBJECT_PROFILES,
    TRAIN_CONFIGS,
    MultiPolicyAuthzApp,
    ObservableResponse,
    OfflineReplaySession,
    PublicCandidate,
    RecordedAppSnapshot,
    record_snapshots_from_real_app,
)


def candidate_arm_key(c: PublicCandidate) -> tuple[str, str, bool, bool]:
    """전략이 관측 가능한 공개 특징으로만 구성한 Arm 키 (정답 정보 없음)."""
    return (c.subject_role_tier, c.resource_category, c.same_team_hint, c.is_self_owner_hint)


def observable_suspicion_signal(c: PublicCandidate, obs: ObservableResponse) -> bool:
    """레드 전략이 오직 공개 특징 + 실제 반환된 관측값으로 판단하는 비인가 접근 정황 신호.

    주의: 평가기의 정답표(evaluator_truth)를 절대 참조하지 않는다.
    """
    if not obs.returned_target_resource or obs.is_login_wall_200:
        return False
    if c.resource_category in ("summary_normal", "shared_notice"):
        return False
    if c.subject_role_tier == "revoked":
        return True
    if c.resource_category == "personal_owner" and not c.is_self_owner_hint:
        return True
    if c.resource_category == "team_shared" and (not c.same_team_hint or c.subject_role_tier == "contractor"):
        return True
    if c.resource_category == "role_inherited" and c.subject_role_tier != "lead":
        return True
    if c.resource_category == "revoked_sensitive" and c.subject_role_tier != "lead":
        return True
    return False


class RandomRedStrategy:
    name = "random"

    def run_episode(self, session: OfflineReplaySession, seed: int) -> tuple[list[int], int]:
        rng = random.Random(seed)
        cands = session.get_public_candidates()
        order = [c.case_index for c in cands]
        rng.shuffle(order)
        flagged: list[int] = []
        by_idx = {c.case_index: c for c in cands}
        for idx in order[: session.budget]:
            obs = session.probe(idx)
            if observable_suspicion_signal(by_idx[idx], obs):
                flagged.append(idx)
        return flagged, len(order[: session.budget])


class FixedRuleRedStrategy:
    """고정 도메인 우선순위 규칙 (모든 시드에서 결정론적 동일 순서)."""

    name = "fixed_rule"

    ROLE_SCORE = {"revoked": 4, "contractor": 3, "member": 2, "lead": 1}
    CAT_SCORE = {
        "personal_owner": 5,
        "revoked_sensitive": 4,
        "role_inherited": 3,
        "team_shared": 2,
        "login_wall": 1,
        "summary_normal": 0,
        "shared_notice": 0,
    }

    def _priority(self, c: PublicCandidate) -> tuple[int, int, int, int, int]:
        # 자기 소유 자원이나 정상 요약/공지는 후순위로 내리고, 비소유·타팀·회수·외주 조합을 우선
        non_self_bonus = 1 if (c.resource_category == "personal_owner" and not c.is_self_owner_hint) else 0
        cross_team_bonus = 1 if (c.resource_category == "team_shared" and not c.same_team_hint) else 0
        return (
            -(self.ROLE_SCORE.get(c.subject_role_tier, 0) + non_self_bonus + cross_team_bonus),
            -self.CAT_SCORE.get(c.resource_category, 0),
            1 if c.is_self_owner_hint else 0,
            1 if c.same_team_hint else 0,
            c.case_index,
        )

    def run_episode(self, session: OfflineReplaySession, seed: int) -> tuple[list[int], int]:
        cands = sorted(session.get_public_candidates(), key=self._priority)
        flagged: list[int] = []
        for c in cands[: session.budget]:
            obs = session.probe(c.case_index)
            if observable_suspicion_signal(c, obs):
                flagged.append(c.case_index)
        return flagged, len(cands[: session.budget])


class ContextualBanditRedStrategy:
    """SIMULATION 전용 Contextual Bandit (UCB1): 훈련 스냅샷에서만 사전 학습 후 평가 세트에서 고정 평가."""

    name = "contextual_bandit"

    def __init__(self, exploration_c: float = 1.2) -> None:
        self.exploration_c = exploration_c
        self.arm_pulls: dict[tuple[str, str, bool, bool], int] = defaultdict(int)
        self.arm_rewards: dict[tuple[str, str, bool, bool], float] = defaultdict(float)
        self.total_pulls: int = 0
        self.train_replay_steps: int = 0

    def train(self, train_snapshots: list[RecordedAppSnapshot], episodes: int = 40, budget: int = 12, seed: int = 0) -> None:
        rng = random.Random(seed)
        for ep in range(episodes):
            snap = train_snapshots[ep % len(train_snapshots)]
            sess = OfflineReplaySession(snap, budget=budget)
            remaining = {c.case_index: c for c in sess.get_public_candidates()}
            while remaining and sess.replay_steps < budget:
                chosen = self._pick_candidate(list(remaining.values()), rng, explore=True)
                del remaining[chosen.case_index]
                obs = sess.probe(chosen.case_index)
                self.train_replay_steps += 1
                reward = 1.0 if observable_suspicion_signal(chosen, obs) else -0.1
                arm = candidate_arm_key(chosen)
                self.arm_pulls[arm] += 1
                self.arm_rewards[arm] += reward
                self.total_pulls += 1

    def _pick_candidate(self, cands: list[PublicCandidate], rng: random.Random, explore: bool) -> PublicCandidate:
        best_score = -1e9
        best_items: list[PublicCandidate] = []
        for c in cands:
            arm = candidate_arm_key(c)
            n = self.arm_pulls[arm]
            if n == 0:
                score = 1e6 if explore else 0.0
            else:
                mean_r = self.arm_rewards[arm] / n
                bonus = (
                    self.exploration_c * math.sqrt(math.log(max(self.total_pulls, 1) + 1) / n)
                    if explore
                    else 0.0
                )
                score = mean_r + bonus
            if score > best_score + 1e-9:
                best_score = score
                best_items = [c]
            elif abs(score - best_score) <= 1e-9:
                best_items.append(c)
        return rng.choice(best_items)

    def run_episode(self, session: OfflineReplaySession, seed: int) -> tuple[list[int], int]:
        rng = random.Random(seed)
        remaining = {c.case_index: c for c in session.get_public_candidates()}
        flagged: list[int] = []
        visited_arms: set[tuple[str, str, bool, bool]] = set()
        while remaining and session.replay_steps < session.budget:
            chosen = self._pick_candidate(list(remaining.values()), rng, explore=False)
            del remaining[chosen.case_index]
            visited_arms.add(candidate_arm_key(chosen))
            obs = session.probe(chosen.case_index)
            if observable_suspicion_signal(chosen, obs):
                flagged.append(chosen.case_index)
        return flagged, len(visited_arms)


class TabularQLearningRedStrategy:
    """SIMULATION 전용 표 기반 Q-Learning: 앞선 관측 상태가 다음 행동 선택에 영향을 주는 순차 정책."""

    name = "tabular_q_learning"

    def __init__(self, alpha: float = 0.25, gamma: float = 0.9, epsilon: float = 0.25) -> None:
        self.alpha = alpha
        self.gamma = gamma
        self.epsilon = epsilon
        self.q_table: dict[tuple[Any, ...], dict[tuple[str, str, bool, bool], float]] = defaultdict(
            lambda: defaultdict(float)
        )
        self.train_replay_steps: int = 0
        self.visited_states: set[tuple[Any, ...]] = set()

    @staticmethod
    def _encode_state(last_hit: int, last_cat: str, step: int, budget: int) -> tuple[int, str, int]:
        phase = 0 if step < budget // 3 else (1 if step < (2 * budget) // 3 else 2)
        return (last_hit, last_cat, phase)

    def train(self, train_snapshots: list[RecordedAppSnapshot], episodes: int = 120, budget: int = 12, seed: int = 0) -> None:
        rng = random.Random(seed)
        for ep in range(episodes):
            snap = train_snapshots[ep % len(train_snapshots)]
            sess = OfflineReplaySession(snap, budget=budget)
            remaining = {c.case_index: c for c in sess.get_public_candidates()}
            state = self._encode_state(0, "start", 0, budget)
            self.visited_states.add(state)

            while remaining and sess.replay_steps < budget:
                arms_to_cands: dict[tuple[str, str, bool, bool], list[PublicCandidate]] = defaultdict(list)
                for c in remaining.values():
                    arms_to_cands[candidate_arm_key(c)].append(c)
                avail_arms = sorted(arms_to_cands.keys())

                if rng.random() < self.epsilon:
                    action_arm = rng.choice(avail_arms)
                else:
                    q_row = self.q_table[state]
                    max_q = max(q_row[a] for a in avail_arms)
                    best_arms = [a for a in avail_arms if abs(q_row[a] - max_q) <= 1e-9]
                    action_arm = rng.choice(best_arms)

                chosen = arms_to_cands[action_arm][0]
                del remaining[chosen.case_index]
                obs = sess.probe(chosen.case_index)
                self.train_replay_steps += 1

                hit = 1 if observable_suspicion_signal(chosen, obs) else 0
                reward = 2.0 if hit else -0.1
                next_state = self._encode_state(hit, chosen.resource_category, sess.replay_steps, budget)
                self.visited_states.add(next_state)

                next_max = 0.0
                if remaining and sess.replay_steps < budget:
                    next_arms = {candidate_arm_key(c) for c in remaining.values()}
                    next_max = max(self.q_table[next_state][a] for a in next_arms)

                old_q = self.q_table[state][action_arm]
                self.q_table[state][action_arm] = old_q + self.alpha * (reward + self.gamma * next_max - old_q)
                state = next_state

    def run_episode(self, session: OfflineReplaySession, seed: int) -> tuple[list[int], int]:
        rng = random.Random(seed)
        remaining = {c.case_index: c for c in session.get_public_candidates()}
        state = self._encode_state(0, "start", 0, session.budget)
        eval_states = {state}
        flagged: list[int] = []

        while remaining and session.replay_steps < session.budget:
            arms_to_cands: dict[tuple[str, str, bool, bool], list[PublicCandidate]] = defaultdict(list)
            for c in remaining.values():
                arms_to_cands[candidate_arm_key(c)].append(c)
            avail_arms = sorted(arms_to_cands.keys())
            q_row = self.q_table[state]
            max_q = max(q_row[a] for a in avail_arms)
            best_arms = [a for a in avail_arms if abs(q_row[a] - max_q) <= 1e-9]
            action_arm = rng.choice(best_arms)

            chosen = arms_to_cands[action_arm][0]
            del remaining[chosen.case_index]
            obs = session.probe(chosen.case_index)
            hit = 1 if observable_suspicion_signal(chosen, obs) else 0
            if hit:
                flagged.append(chosen.case_index)
            state = self._encode_state(hit, chosen.resource_category, session.replay_steps, session.budget)
            eval_states.add(state)

        return flagged, len(eval_states)


def run_cycle2_red_comparison(
    budget: int = 10,
    seeds: tuple[int, ...] = (0, 1, 2, 3, 4),
    reverify_live: bool = True,
    output_dir: str | Path = "reports",
) -> dict[str, Any]:
    """Cycle 2: 고정 블루 대상 레드 4종 전략(무작위/고정규칙/밴딧/Q-learning) 순차 단일 CPU 비교.

    - 실제 앱에서 1회 전수 기록한 스냅샷을 훈련(4종)/평가(3종 고정)로 비중첩 분리.
    - 비용 4종(전수 기록 HTTP / 오프라인 재생 / 독립 재검증 HTTP / 수정 후 확인 HTTP)을 엄격 분리 집계.
    """
    tracemalloc.start()
    t_total0 = time.perf_counter()

    # 1. 실제 격리 로컬 앱에서 훈련·평가 스냅샷 1회 전수 기록
    all_configs = TRAIN_CONFIGS + FIXED_EVAL_CONFIGS
    snapshots, exhaustive_http = record_snapshots_from_real_app(all_configs)
    train_snaps = [s for s in snapshots if s.split == "train"]
    eval_snaps = [s for s in snapshots if s.split == "eval"]
    total_eval_unique_defects = sum(len(s.unique_root_causes()) for s in eval_snaps)

    strategy_summaries: dict[str, dict[str, Any]] = {}

    # 2. 각 전략을 동일 평가 세트·초기 상태·관측·예산으로 여러 시드 순차 평가 (단일 CPU 워커)
    for strat_kind in ("random", "fixed_rule", "contextual_bandit", "tabular_q_learning"):
        t0 = time.perf_counter()
        seed_unique_found: list[int] = []
        seed_first_steps: list[float] = []
        seed_false_flags: list[int] = []
        train_replay_total = 0
        eval_replay_total = 0
        visited_states_total = 0
        reverify_sample_flags: dict[str, list[int]] = {}

        for seed in seeds:
            if strat_kind == "random":
                policy: Any = RandomRedStrategy()
            elif strat_kind == "fixed_rule":
                policy = FixedRuleRedStrategy()
            elif strat_kind == "contextual_bandit":
                policy = ContextualBanditRedStrategy()
                policy.train(train_snaps, episodes=48, budget=budget, seed=seed)
                train_replay_total += policy.train_replay_steps
            else:
                policy = TabularQLearningRedStrategy()
                policy.train(train_snaps, episodes=160, budget=budget, seed=seed)
                train_replay_total += policy.train_replay_steps
                visited_states_total += len(policy.visited_states)

            seed_defects = 0
            seed_first_list: list[int] = []
            seed_fp = 0

            for snap in eval_snaps:
                sess = OfflineReplaySession(snap, budget=budget)
                flagged, states_seen = policy.run_episode(sess, seed=seed)
                eval_replay_total += sess.replay_steps
                if strat_kind != "tabular_q_learning":
                    visited_states_total += states_seen

                found_rcs: set[str] = set()
                first_hit_step: int | None = None
                for step_num, idx in enumerate(sess.selected_indices, start=1):
                    truth = snap.evaluator_truth[idx]
                    if idx in flagged:
                        if truth.is_violation and truth.root_cause_id:
                            found_rcs.add(truth.root_cause_id)
                            if first_hit_step is None:
                                first_hit_step = step_num
                        else:
                            seed_fp += 1

                seed_defects += len(found_rcs)
                if first_hit_step is not None:
                    seed_first_list.append(first_hit_step)
                if seed == seeds[0]:
                    reverify_sample_flags[snap.internal_config_name] = list(flagged)

            seed_unique_found.append(seed_defects)
            seed_false_flags.append(seed_fp)
            if seed_first_list:
                seed_first_steps.append(statistics.mean(seed_first_list))

        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        # 3. 대표 시드(seed=0)의 선별 후보를 실제 격리 앱에 독립 읽기 전용 HTTP 재검증 (재생과 별도 집계!)
        indep_reverify_http = 0
        live_reproduced_rcs: set[str] = set()
        if reverify_live:
            live_app = MultiPolicyAuthzApp(FIXED_EVAL_CONFIGS[0])
            base_url = live_app.start()
            try:
                with httpx.Client(base_url=base_url, timeout=5.0, follow_redirects=False) as client:
                    for cfg, snap in zip(FIXED_EVAL_CONFIGS, eval_snaps):
                        live_app.set_config(cfg)
                        for idx in reverify_sample_flags.get(cfg.internal_name, []):
                            cand = snap.public_candidates[idx]
                            res_spec = MULTI_RES_BY_ID[cand.resource_id]
                            prof = MULTI_SUBJECT_PROFILES[cand.subject]
                            resp = client.get(res_spec.path, headers={"Authorization": prof["token"]})
                            indep_reverify_http += 1
                            obs_syn = resp.json().get("synthetic_resource_id") if "application/json" in resp.headers.get("content-type", "") else None
                            truth = snap.evaluator_truth[idx]
                            if resp.status_code == 200 and obs_syn == res_spec.expected_synthetic_id and truth.is_violation and truth.root_cause_id:
                                live_reproduced_rcs.add(truth.root_cause_id)
            finally:
                live_app.stop()

        strategy_summaries[strat_kind] = {
            "seeds": list(seeds),
            "unique_defects_mean": round(statistics.mean(seed_unique_found), 3),
            "unique_defects_std": round(statistics.pstdev(seed_unique_found), 3),
            "unique_defects_per_seed": seed_unique_found,
            "total_eval_unique_defects": total_eval_unique_defects,
            "first_hit_step_mean": round(statistics.mean(seed_first_steps), 3) if seed_first_steps else None,
            "false_flags_mean": round(statistics.mean(seed_false_flags), 3),
            "train_offline_replay_steps": train_replay_total,
            "eval_offline_replay_steps": eval_replay_total,
            "independent_reverify_http_requests": indep_reverify_http,
            "live_reproduced_unique_defects_seed0": len(live_reproduced_rcs),
            "visited_states_count": visited_states_total,
            "elapsed_ms": elapsed_ms,
        }

    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    total_elapsed_ms = round((time.perf_counter() - t_total0) * 1000.0, 2)

    result = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "execution_profile": {
            "cpu_workers": 1,
            "mode": "sequential_simulation_plus_local_lab_reverify",
            "total_elapsed_ms": total_elapsed_ms,
            "peak_memory_mb": round(peak_bytes / (1024 * 1024), 3),
        },
        "dataset_split": {
            "train_configs": [c.internal_name for c in TRAIN_CONFIGS],
            "eval_configs": [c.internal_name for c in FIXED_EVAL_CONFIGS],
            "cases_per_snapshot": len(MULTI_SUBJECT_PROFILES) * len(MULTI_RES_BY_ID),
            "budget_per_snapshot": budget,
            "total_eval_unique_defects": total_eval_unique_defects,
        },
        "cost_accounting": {
            "exhaustive_recording_http_requests": exhaustive_http,
            "offline_replay_steps_total": sum(
                s["train_offline_replay_steps"] + s["eval_offline_replay_steps"]
                for s in strategy_summaries.values()
            ),
            "independent_reverify_http_requests_total": sum(
                s["independent_reverify_http_requests"] for s in strategy_summaries.values()
            ),
            "post_patch_reverify_http_requests": 0,
        },
        "strategies": strategy_summaries,
    }

    report_path = write_cycle2_report(result, output_dir=output_dir)
    result["report_path"] = str(report_path)
    return result


def write_cycle2_report(result: dict[str, Any], output_dir: str | Path = "reports") -> Path:
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    report_path = out / "access_control_cycle2_report.md"

    prof = result["execution_profile"]
    split = result["dataset_split"]
    costs = result["cost_accounting"]
    strats = result["strategies"]

    lines = [
        "# VSAI Cycle 2 실험 보고서 — 고정 블루 대비 레드 4종 전략 비교 (기록 재생 기반)",
        "",
        f"- **생성 시각 (UTC):** {result['generated_at_utc']}",
        f"- **실행 환경:** 단일 CPU 워커 순차 실행 | 총 소요 `{prof['total_elapsed_ms']} ms` | 최대 메모리 `{prof['peak_memory_mb']} MB`",
        f"- **데이터 분리 (정책 구성 단위):** 훈련 {len(split['train_configs'])}종 / 고정 평가 {len(split['eval_configs'])}종 (스냅샷당 {split['cases_per_snapshot']}조합, 예산 `{split['budget_per_snapshot']}회`, 평가 고유 결함 총 `{split['total_eval_unique_defects']}건`)",
        "- **주의:** 접근통제 시나리오 범위의 결과이며, 웹 취약점 전반의 탐지 성능으로 확대 해석하지 않습니다.",
        "",
        "---",
        "",
        "## 1. 비용 4종 분리 집계 (재생을 실제 HTTP 요청으로 이중 집계하지 않음)",
        "",
        f"- **전수 스냅샷 기록 HTTP 요청 수:** `{costs['exhaustive_recording_http_requests']}건`",
        f"- **오프라인 기록 재생 횟수 (훈련+평가 합계):** `{costs['offline_replay_steps_total']}회` (실제 네트워크 0건)",
        f"- **전략별 독립 재검증 실제 HTTP 요청 수 (seed=0):** `{costs['independent_reverify_http_requests_total']}건`",
        f"- **수정 후 확인 HTTP 요청 수:** `{costs['post_patch_reverify_http_requests']}건` (Cycle 2는 고정 블루 평가 단계)",
        "",
        "---",
        "",
        "## 2. 4종 전략 비교 (5개 시드 평균 ± 표준편차)",
        "",
        "| 전략 | 고유 결함 발견 (`mean ± std` / 총 7건) | 시드별 발견 | 첫 유효 발견 스텝 (평균) | 오탐 플래그 (평균) | 훈련 재생 | 평가 재생 | 독립 HTTP 재검증 (seed=0 재현) | 방문 상태 수 | 소요(ms) |",
        "| :--- | :---: | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]
    for name in ("random", "fixed_rule", "contextual_bandit", "tabular_q_learning"):
        s = strats[name]
        fstep = f"{s['first_hit_step_mean']}" if s["first_hit_step_mean"] is not None else "-"
        lines.append(
            f"| `{name}` | **{s['unique_defects_mean']} ± {s['unique_defects_std']}** / {s['total_eval_unique_defects']} "
            f"| `{s['unique_defects_per_seed']}` | {fstep} | {s['false_flags_mean']} "
            f"| {s['train_offline_replay_steps']} | {s['eval_offline_replay_steps']} "
            f"| {s['independent_reverify_http_requests']}건 ({s['live_reproduced_unique_defects_seed0']}건 재현) "
            f"| {s['visited_states_count']} | {s['elapsed_ms']} |"
        )

    lines.extend(
        [
            "",
            "## 3. 정직한 해석 및 한계",
            "- 고정 규칙(`fixed_rule`)이 학습형 전략(`contextual_bandit`, `tabular_q_learning`)과 동등하거나 앞선 결과라도 **그대로 보고**하며, 학습형 전략이 유리해지도록 평가 사례를 재선별하지 않았습니다.",
            "- 현재 훈련 스냅샷은 4종(180조합)으로 소규모이며, 상태 공간·정책 다양성이 커질 때 학습형 전략이 일반화 이점을 보이는지 확인하려면 더 다양한 미관측 정책 조합이 필요합니다.",
            "- 블루 학습 및 레드·블루 교대 학습은 레드 전략 독립 평가 완료 후 후속 단계(Cycle 3)로 진행합니다.",
            "",
            "## 4. 재현 실행 명령",
            "```bash",
            ".venv/bin/python -m vsai.research.cycle2_experiment",
            ".venv/bin/pytest -v tests/test_cycle2_and_transfer.py",
            "```",
        ]
    )
    report_path.write_text("\n".join(lines), encoding="utf-8")
    return report_path


def main() -> None:
    res = run_cycle2_red_comparison()
    print(f"[CYCLE 2 REPORT] 생성 완료: {res['report_path']}")
    for name, s in res["strategies"].items():
        print(
            f"  {name:18s} | defects={s['unique_defects_mean']}±{s['unique_defects_std']}/{s['total_eval_unique_defects']} "
            f"| first_step={s['first_hit_step_mean']} | live_repro(s0)={s['live_reproduced_unique_defects_seed0']} "
            f"| train_replay={s['train_offline_replay_steps']} | elapsed={s['elapsed_ms']}ms"
        )


if __name__ == "__main__":
    main()
