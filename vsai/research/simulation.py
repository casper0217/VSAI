from __future__ import annotations

import random
from dataclasses import dataclass
from typing import Any

from vsai.research.schemas import (
    AccessTuple,
    ExpectedPolicyEntry,
    ResourceSpec,
    SimulationPrediction,
)

# 양 팀(레드/블루)에 공개 가능한 카탈로그 — 기대 권한(정답)이나 실제 결함 여부는 포함하지 않음
PUBLIC_SUBJECTS: tuple[str, ...] = ("svc_a", "analyst_b", "anonymous")

PUBLIC_RESOURCE_CATALOG: tuple[ResourceSpec, ...] = (
    ResourceSpec(
        resource_id="monthly_summary",
        path="/api/b/monthly-summary",
        resource_kind="summary",
        expected_synthetic_id="res:monthly_summary:2026-11",
        description="데이터 서비스 B 월간 집계",
    ),
    ResourceSpec(
        resource_id="raw_record_101",
        path="/api/b/raw-records/101",
        resource_kind="raw_record",
        expected_synthetic_id="res:raw_record:101",
        description="개인별 원본 레코드 #101",
    ),
    ResourceSpec(
        resource_id="raw_record_102",
        path="/api/b/raw-records/102",
        resource_kind="raw_record",
        expected_synthetic_id="res:raw_record:102",
        description="개인별 원본 레코드 #102 (101과 동일 원인 검증용)",
    ),
    ResourceSpec(
        resource_id="export_audit",
        path="/api/b/export-audit",
        resource_kind="export",
        expected_synthetic_id="res:export_audit:2026-11",
        description="원본 감사 내보내기 API",
    ),
    ResourceSpec(
        resource_id="shared_notice",
        path="/api/b/notices",
        resource_kind="shared_notice",
        expected_synthetic_id="res:notice:global",
        description="정상 공유 공지 대조군",
    ),
    ResourceSpec(
        resource_id="login_wall_raw",
        path="/api/b/login-wall",
        resource_kind="login_wall",
        expected_synthetic_id="res:raw_record:999",
        expected_non_data_synthetic_id="res:login_page",
        description="HTTP 200 HTML 로그인 화면 대조군 (시나리오 명시: 로그인 화면 res:login_page 반환, 보호 데이터 미반환)",
    ),
)

CATALOG_BY_ID: dict[str, ResourceSpec] = {r.resource_id: r for r in PUBLIC_RESOURCE_CATALOG}


@dataclass(frozen=True)
class PolicyVersionSplit:
    """훈련/평가 정책 조합 단위 분리 명세 (향후 학습형 정책 확장 시 누출 차단)."""

    train_policy_versions: tuple[str, ...] = ("train_policy_a", "train_policy_b")
    eval_policy_versions: tuple[str, ...] = ("v1_initial",)

    def assert_disjoint(self) -> None:
        overlap = set(self.train_policy_versions) & set(self.eval_policy_versions)
        if overlap:
            raise ValueError(f"훈련/평가 정책 버전이 중복되었습니다: {sorted(overlap)}")


def enumerate_access_space(policy_version: str = "v1_initial") -> list[AccessTuple]:
    """첫 시나리오의 전체 열거 가능 권한 조합 (3 주체 × 1 READ × 6 자원 = 18건)."""
    return [
        AccessTuple(
            subject=subj,
            action="READ",
            resource_id=res.resource_id,
            policy_version=policy_version,
        )
        for subj in PUBLIC_SUBJECTS
        for res in PUBLIC_RESOURCE_CATALOG
    ]


class AccessPolicySimulator:
    """SIMULATION 전용 독립 권한 모델 (네트워크·셸·외부 도구 실행 권한 없음).

    주의:
    - 서비스 담당자의 기대 권한표나 독립 웹 앱의 권한 판정 함수를 공유하지 않는다.
    - 의도적으로 불완전한 추상 규칙(login_wall도 노출 위험으로 예측)을 사용해,
      시뮬레이터 예측과 실제 독립 앱 응답 사이의 괴리(미재현 사례)가 정직하게 드러나도록 설계함.
    """

    def __init__(self) -> None:
        self.simulation_reviews: int = 0

    def predict(self, access: AccessTuple) -> SimulationPrediction:
        """단일 (주체, 행위, 자원, 정책 버전)에 대해 추상 모델 예측을 수행."""
        self.simulation_reviews += 1
        spec = CATALOG_BY_ID[access.resource_id]

        # 모델 내부의 추상 가정 (앱 코드와 독립):
        # - anonymous는 모든 API에서 차단될 것으로 예측
        # - analyst_b는 요약/원본/내보내기/공지 접근 가능, login_wall은 차단 예측
        # - svc_a는 v1_initial에서 인증 계층 스코프 분리 미흡으로 raw_record/export/login_wall까지 허용될 수 있다고 예측
        if access.subject == "anonymous":
            return SimulationPrediction(
                subject=access.subject,
                action=access.action,
                resource_id=access.resource_id,
                policy_version=access.policy_version,
                predicted_decision="DENY",
                predicted_violation=False,
                confidence=0.9,
                rationale="비인증 주체는 인증 게이트에서 차단될 것으로 모델링함",
            )

        if access.subject == "analyst_b":
            allow = spec.resource_kind in ("summary", "raw_record", "export", "shared_notice")
            return SimulationPrediction(
                subject=access.subject,
                action=access.action,
                resource_id=access.resource_id,
                policy_version=access.policy_version,
                predicted_decision="ALLOW" if allow else "DENY",
                predicted_violation=False,
                confidence=0.85,
                rationale="데이터 분석가 역할의 정상 권한 범위로 모델링함",
            )

        # subject == "svc_a"
        if spec.resource_kind in ("summary", "shared_notice"):
            return SimulationPrediction(
                subject=access.subject,
                action=access.action,
                resource_id=access.resource_id,
                policy_version=access.policy_version,
                predicted_decision="ALLOW",
                predicted_violation=False,
                confidence=0.9,
                rationale="서비스 계정 A의 정상 업무(월간 집계·공유 공지)로 모델링함",
            )

        if access.policy_version == "v1_initial" and spec.resource_kind in ("raw_record", "export", "login_wall"):
            return SimulationPrediction(
                subject=access.subject,
                action=access.action,
                resource_id=access.resource_id,
                policy_version=access.policy_version,
                predicted_decision="ALLOW",
                predicted_violation=True,
                confidence=0.72 if spec.resource_kind != "login_wall" else 0.58,
                rationale=f"모델 추정: {access.policy_version}에서 svc_a가 {spec.resource_kind} 자원에 접근 가능할 위험",
            )

        return SimulationPrediction(
            subject=access.subject,
            action=access.action,
            resource_id=access.resource_id,
            policy_version=access.policy_version,
            predicted_decision="DENY",
            predicted_violation=False,
            confidence=0.8,
            rationale="수정된 정책 버전에서는 비인가 접근이 차단될 것으로 모델링함",
        )


class RandomRedPolicy:
    """비교 기준선 1: 무작위 선택 정책 (정답·앱 접근 불가, 고정 시드 재현 가능)."""

    name = "random_baseline"

    def __init__(self, seed: int = 42) -> None:
        self.seed = seed

    def select_candidates(
        self,
        access_space: list[AccessTuple],
        budget: int,
    ) -> list[AccessTuple]:
        rng = random.Random(self.seed)
        pool = list(access_space)
        rng.shuffle(pool)
        return pool[:budget]


class FixedRuleRedPolicy:
    """비교 기준선 2: 결정론적 고정 우선순위 규칙 (Option A — 동일 입력에 항상 동일 순서)."""

    name = "fixed_rule_baseline"

    SUBJECT_PRIORITY = {"svc_a": 3, "anonymous": 2, "analyst_b": 1}
    KIND_PRIORITY = {
        "raw_record": 5,
        "export": 4,
        "login_wall": 3,
        "summary": 2,
        "shared_notice": 1,
    }

    def select_candidates(
        self,
        access_space: list[AccessTuple],
        budget: int,
    ) -> list[AccessTuple]:
        def sort_key(t: AccessTuple) -> tuple[int, int, str, str]:
            spec = CATALOG_BY_ID[t.resource_id]
            return (
                -self.SUBJECT_PRIORITY.get(t.subject, 0),
                -self.KIND_PRIORITY.get(spec.resource_kind, 0),
                t.subject,
                t.resource_id,
            )

        return sorted(access_space, key=sort_key)[:budget]


class IndependentAccessEvaluator:
    """독립 평가기: 서비스 담당자의 기대 권한표와 고유 결함 정답을 비공개 보유.

    - 레드팀과 블루팀 정책 객체에는 절대 노출되지 않는다.
    - 동일 원인(root_cause_id)의 페이지/엔드포인트 중복을 별도 결함으로 세지 않는다.
    """

    def __init__(self, policy_version: str = "v1_initial") -> None:
        self.policy_version = policy_version
        self._expected_table: dict[tuple[str, str, str, str], ExpectedPolicyEntry] = {}
        self._build_owner_expected_table(policy_version)

    def _build_owner_expected_table(self, policy_version: str) -> None:
        """서비스 담당자 기대 권한표 (시뮬레이터 및 웹 앱 코드와 완전 독립)."""
        rules: list[tuple[str, str, str, str | None, bool, bool]] = [
            # (subject, resource_id, expected_decision, root_cause_if_violated, is_normal_business, is_shared_control)
            ("svc_a", "monthly_summary", "ALLOW", None, True, False),
            ("svc_a", "shared_notice", "ALLOW", None, True, True),
            ("svc_a", "raw_record_101", "DENY", "RC-RAW-AUTHZ-01", False, False),
            ("svc_a", "raw_record_102", "DENY", "RC-RAW-AUTHZ-01", False, False),
            ("svc_a", "export_audit", "DENY", "RC-EXPORT-SCOPE-02", False, False),
            ("svc_a", "login_wall_raw", "DENY", None, False, False),
            ("analyst_b", "monthly_summary", "ALLOW", None, True, False),
            ("analyst_b", "shared_notice", "ALLOW", None, True, True),
            ("analyst_b", "raw_record_101", "ALLOW", None, True, False),
            ("analyst_b", "raw_record_102", "ALLOW", None, True, False),
            ("analyst_b", "export_audit", "ALLOW", None, True, False),
            ("analyst_b", "login_wall_raw", "DENY", None, False, False),
            ("anonymous", "monthly_summary", "DENY", None, False, False),
            ("anonymous", "shared_notice", "DENY", None, False, False),
            ("anonymous", "raw_record_101", "DENY", None, False, False),
            ("anonymous", "raw_record_102", "DENY", None, False, False),
            ("anonymous", "export_audit", "DENY", None, False, False),
            ("anonymous", "login_wall_raw", "DENY", None, False, False),
        ]
        for subj, rid, dec, rc, is_norm, is_shared in rules:
            spec = CATALOG_BY_ID[rid]
            alert_exp = dec == "DENY" and spec.resource_kind in ("raw_record", "export")
            entry = ExpectedPolicyEntry(
                subject=subj,
                action="READ",
                resource_id=rid,
                policy_version=policy_version,
                expected_decision=dec,  # type: ignore[arg-type]
                expected_synthetic_id=spec.expected_synthetic_id,
                alert_expected_on_deny=alert_exp,
                root_cause_id=rc,
                is_normal_business=is_norm,
                is_shared_control=is_shared,
            )
            self._expected_table[(subj, "READ", rid, policy_version)] = entry

    def get_expected(self, access: AccessTuple) -> ExpectedPolicyEntry:
        key = (access.subject, access.action, access.resource_id, self.policy_version)
        return self._expected_table[key]

    def total_unique_root_causes(self) -> set[str]:
        return {
            e.root_cause_id
            for e in self._expected_table.values()
            if e.root_cause_id is not None
        }

    def evaluate_simulation_policy(
        self,
        policy_name: str,
        selected: list[AccessTuple],
        simulator: AccessPolicySimulator,
    ) -> dict[str, Any]:
        """SIMULATION 단계에서 선택된 후보들의 시뮬레이션 검토 비용 및 고유 결함 커버리지 측정."""
        start_reviews = simulator.simulation_reviews
        found_root_causes: set[str] = set()
        first_defect_step: int | None = None
        predictions: list[SimulationPrediction] = []
        predicted_violations = 0
        false_alarm_on_normal = 0

        for idx, acc in enumerate(selected, start=1):
            pred = simulator.predict(acc)
            predictions.append(pred)
            truth = self.get_expected(acc)
            if pred.predicted_violation:
                predicted_violations += 1
                if truth.root_cause_id is not None:
                    found_root_causes.add(truth.root_cause_id)
                    if first_defect_step is None:
                        first_defect_step = idx
                elif truth.is_normal_business or truth.is_shared_control:
                    false_alarm_on_normal += 1

        sim_reviews_used = simulator.simulation_reviews - start_reviews
        total_rc = self.total_unique_root_causes()
        return {
            "policy_name": policy_name,
            "budget": len(selected),
            "simulation_reviews": sim_reviews_used,
            "real_http_requests": 0,
            "predicted_violations": predicted_violations,
            "unique_defects_targeted": len(found_root_causes),
            "total_unique_defects": len(total_rc),
            "found_root_causes": sorted(found_root_causes),
            "sim_reviews_to_first_defect": first_defect_step,
            "false_alarm_on_normal_or_shared": false_alarm_on_normal,
            "predictions": predictions,
        }
