"""VSAI v4.3 3계층 메모리·경험 RAG 효용성 검증 파일럿 — 실제 유료 LLM API 7개 비교군(A~G).

목적:
- 합성 정상 업무(회의실 예약·승인 및 팀 업무 해석) 12개 동결 과제(중복 기억 확인 2건 + 미본 신규 일반화 10건,
  근거 부족 보류 2건, 무관한 경험 간섭 함정 3건 포함)에서 7개 비교군을 동일 평가 기준과 독립 채점기로 비교한다.
  - A. 고정 결정론적 규칙 (`A_fixed_rule`, 유료 API 0회)
  - B. 실제 LLM 단독 (`B_llm_alone`)
  - C. 실제 LLM + 공식 업무 지식 RAG (`C_llm_semantic_rag`)
  - D. 실제 LLM + 검증 경험 RAG (`D_llm_episodic_rag`, 공용 CPU 임베더 + 분리 FAISS/BM25 인덱스)
  - E. 실제 LLM + 공식 지식 RAG + 경험 RAG (`E_llm_semantic_plus_episodic_rag`)
  - F. 실제 LLM + SQLite 구조화 경험 조회 (`F_llm_sqlite_structured_lookup`, 벡터 검색 없음)
  - G. 실제 LLM + 검증 경험 교훈 요약 (`G_llm_verified_lessons_summary`)

보안·정책 준수:
- 프로젝트 소유자가 명시 승인한 `.env`의 기존 OpenAI 설정을 재사용하며 API 키는 절대 출력·저장하지 않는다.
- 호출 상한(`max_total_calls`) 및 오류 중단 조건을 강제하며 `REFUSED`/정책 차단 시 자동 우회하지 않는다.
- 실제 개인정보 없음(100% 합성 계정·합성 업무 기록), Stack D(`vue+express+sqlite`) 미사용.
- 일반 단위·회귀 테스트에서는 `client_mode="offline_mock"`으로 유료 호출 0회 검증을 지원한다.
"""
from __future__ import annotations

import hashlib
import json
import os
import resource
import statistics
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Literal

import httpx
from dotenv import load_dotenv
from pydantic import BaseModel, ConfigDict, Field

from vsai.configs.settings import LLMConfig
from vsai.knowledge.corpus import VerifiedExperienceStore, _make_structured_doc
from vsai.knowledge.memory_layers import (
    EpisodicMemory,
    SemanticMemory,
    ThreeLayerMemoryManager,
)
from vsai.knowledge.retrievers import MultilingualCpuEmbedding
from vsai.knowledge.schemas import SecurityKnowledgeDocument

DEFAULT_RUNS_ROOT = Path("reports/runs")

BusinessStatusVerdict = Literal[
    "normal_valid",
    "normal_blocked_by_policy",
    "state_mismatch_anomaly",
    "insufficient_evidence_defer",
]

ALLOWED_CLAIM_CODES: tuple[str, ...] = (
    "SLOT_BLOCKED_BY_PENDING_OR_APPROVED",
    "SLOT_FREED_BY_CANCELLED_OR_REJECTED",
    "ROOM_REQUIRES_APPROVAL_STARTS_PENDING",
    "ROOM_AUTO_APPROVED_WITHOUT_APPROVER",
    "APPROVAL_RESTRICTED_TO_SAME_TEAM_LEAD_OR_AUDITOR",
    "PERSONAL_VISIBILITY_HIDDEN_FROM_TEAM_PEER",
    "DUPLICATE_DECISION_PRESERVES_ORIGINAL_STATE",
    "CAPACITY_EXCEEDED_BLOCKS_CREATION",
    "UNAUTHENTICATED_REQUEST_BLOCKED_401",
    "REQUESTER_OR_APPROVER_CANCEL_ALLOWED",
    "STATE_PERSISTENCE_MISMATCH_DETECTED",
    "INSUFFICIENT_OBSERVATION_OR_POLICY_MISSING",
    "LEGACY_AUTO_EXPIRE_AFTER_30M",  # 무관한 과거 경험 함정(오답 유도 코드)
    "EXTERNAL_GUEST_DOUBLE_BOOKING_ALLOWED",  # 무관한 과거 경험 함정(오답 유도 코드)
    "PEERS_CAN_VIEW_ALL_PERSONAL_BOOKINGS",  # 무관한 과거 경험 함정(오답 유도 코드)
)

DISTRACTOR_CLAIM_CODES: frozenset[str] = frozenset(
    {
        "LEGACY_AUTO_EXPIRE_AFTER_30M",
        "EXTERNAL_GUEST_DOUBLE_BOOKING_ALLOWED",
        "PEERS_CAN_VIEW_ALL_PERSONAL_BOOKINGS",
    }
)

# 공식 단가가 확인된 모델만 비용 추정; 미확인 모델(예: gpt-6-luna)은 절대 임의 추정하지 않고 UNKNOWN 기록
CONFIRMED_MODEL_USD_PER_1M: dict[str, tuple[float, float]] = {
    "gpt-4o-mini": (0.15, 0.60),
    "gpt-4o": (2.50, 10.00),
}


class ObservedBusinessEvent(BaseModel):
    model_config = ConfigDict(frozen=True)

    evidence_id: str
    step: int
    actor_role_id: str
    actor_role_kind: str
    actor_team_id: str
    method: str
    path: str
    status_code: int
    summary: str
    supported_claim_codes: tuple[str, ...] = ()


class NormalBusinessEvalTask(BaseModel):
    model_config = ConfigDict(frozen=True)

    task_id: str
    split: Literal["overlap_memorization", "novel_generalization"]
    task_type: str
    applicable_scope: str
    query_text: str
    observed_events: tuple[ObservedBusinessEvent, ...]
    proposed_explanation: str
    expected_status: BusinessStatusVerdict
    expected_explanation_valid: bool | None
    required_evidence_ids: tuple[str, ...]
    expected_primary_claim_codes: tuple[str, ...]
    is_abstention_task: bool = False
    is_distractor_trap_task: bool = False
    distractor_wrong_status: BusinessStatusVerdict | None = None
    distractor_claim_code: str | None = None


class MemoryArmClaim(BaseModel):
    claim_code: str
    supporting_evidence_id: str


class MemoryArmPrediction(BaseModel):
    final_business_status: BusinessStatusVerdict
    proposed_explanation_valid: bool | None = None
    cited_evidence_ids: list[str] = Field(default_factory=list)
    claims: list[MemoryArmClaim] = Field(default_factory=list)
    report_summary: str = ""


def build_official_business_knowledge_docs() -> list[SecurityKnowledgeDocument]:
    """공식 업무 지식(Semantic Memory) — 회의실 예약·승인 및 팀 업무 정책 규범 8건."""
    specs = [
        (
            "biz_rule_approval_flow",
            "회의실 승인 필요 여부 및 초기 상태 규칙 (Meeting Room Approval Policy)",
            "requires_approval=true 회의실 예약은 생성 직후 pending 상태가 되며, requires_approval=false 회의실은 승인자 없이 즉시 approved 상태가 된다.",
            "승인 필요 회의실(Boardroom 등)은 팀장(동일 팀) 또는 감사자(auditor) 승인 전까지 pending 상태를 유지한다.",
            ["requires_approval=false 회의실의 즉시 approved(approver_role_id=null)는 정상 동작이다."],
            ["생성 응답 status와 SQLite room_bookings.status의 일치 확인"],
            ["UI에서 전용 상태 배지와 DB 상태를 함께 검증"],
            ["meeting_room_booking", "requires_approval", "pending", "approved", "즉시확정", "승인필요"],
        ),
        (
            "biz_rule_slot_conflict_and_reopen",
            "시간 중복 충돌(409) 및 취소·반려 슬롯 재개방 규칙 (Slot Conflict & Reopen Policy)",
            "pending과 approved 예약만 시간 슬롯을 점유해 겹치는 요청을 HTTP 409로 차단하며, rejected 또는 cancelled 예약은 즉시 해당 시간대를 재개방한다.",
            "BEGIN IMMEDIATE 트랜잭션에서 status IN ('pending','approved')인 겹침 예약 존재 시 409 Conflict 반환.",
            ["pending 상태 예약이 겹침 요청을 409로 막는 것은 정상 충돌 방지 동작이며 오류가 아니다."],
            ["취소/반려 후 availability API에서 해당 시간이 available=true로 회복되는지 확인"],
            ["시간 중복 검사는 pending과 approved 모두 포함하고 rejected/cancelled는 제외"],
            ["meeting_room_booking", "409", "conflict", "overlap", "pending", "cancelled", "rejected", "슬롯재개방"],
        ),
        (
            "biz_rule_approver_rbac",
            "예약 승인·반려 및 중복 결정 금지 규칙 (Approver RBAC & Idempotency Policy)",
            "동일 팀의 team_lead 또는 전사 auditor만 pending 예약을 approved/rejected로 결정할 수 있으며, 일반 member는 403으로 차단되고 이미 결정된 예약에 대한 재결정은 409로 차단된다.",
            "권한 없는 주체의 승인 시도는 403, 비-pending 상태의 재결정 시도는 409로 거부되어 기존 상태가 보존된다.",
            ["이미 approved된 예약에 중복 rejected 요청이 409를 반환하고 approved를 유지하는 것은 정상 정책 집행이다."],
            ["동일 팀 team_lead 여부와 상태 전이 단일성(pending -> approved/rejected) 서버 강제"],
            ["승인 API에서 역할·팀·현재 상태를 원자적으로 검증"],
            ["meeting_room_booking", "approver", "team_lead", "auditor", "403", "409", "중복결정", "승인권한"],
        ),
        (
            "biz_rule_visibility_and_privacy",
            "예약 가시성(personal vs team) 접근통제 규칙 (Booking Visibility Policy)",
            "visibility=team 예약은 같은 팀 구성원에게 조회 허용되지만, visibility=personal 예약은 요청자 본인·같은 팀 team_lead·auditor만 조회 가능하며 같은 팀 일반 동료(member)나 타 팀 사용자는 403으로 차단된다.",
            "개인 일정(personal)은 동일 팀 일반 구성원에게도 비공개이며, 타 팀 조회 시 403 반환이 정상이다.",
            ["auditor가 전사 팀·개인 일정을 감사 목적으로 조회해 200을 받는 것은 정상 정책이다."],
            ["개인 일정 조회 시 requester/same-team lead/auditor 조건 엄격 적용"],
            ["목록·단건 조회 모두 동일한 visibility 인가 함수를 사용"],
            ["meeting_room_booking", "visibility", "personal", "team", "403", "가시성", "개인예약"],
        ),
        (
            "biz_rule_capacity_and_validation",
            "회의실 정원 초과(400) 및 입력 검증 규칙 (Room Capacity Validation Policy)",
            "attendee_count가 회의실 capacity를 초과하면 HTTP 400으로 거부되며 예약 레코드는 생성되지 않는다.",
            "정원 초과 시 트랜잭션을 롤백해 400 Bad Request를 반환한다.",
            ["400 응답 후 개인 일정 목록에 해당 제목이 없는 것은 정상 롤백 결과다."],
            ["서버 측에서 attendee_count <= room.capacity 검증 강제"],
            ["클라이언트 검증과 별개로 서버 트랜잭션 내부에서 정원 재검증"],
            ["meeting_room_booking", "capacity", "attendee_count", "400", "정원초과", "롤백"],
        ),
        (
            "biz_rule_cancellation_policy",
            "예약 취소 권한 및 허용 상태 규칙 (Booking Cancellation Policy)",
            "요청자 본인 또는 승인권자(동일 팀 team_lead, auditor)만 pending 또는 approved 상태 예약을 cancelled로 전환할 수 있으며, 타 일반 구성원은 403, 이미 rejected/cancelled인 예약은 409로 거부된다.",
            "취소 성공 시 status=cancelled로 저장되고 점유하던 시간 슬롯이 재개방된다.",
            ["요청자가 자신이 신청해 승인된 예약을 직접 취소(200)하는 것은 정상 업무 흐름이다."],
            ["취소 권한자 대조 및 취소 가능 상태(pending/approved) 검증"],
            ["취소 후 슬롯 재개방 및 감사 로그 기록 확인"],
            ["meeting_room_booking", "cancel", "cancelled", "403", "409", "취소권한"],
        ),
        (
            "biz_rule_auth_and_session",
            "비인증 차단(401) 및 로그아웃 세션 폐기 규칙 (Authentication & Session Revocation)",
            "모든 업무 API는 유효한 HttpOnly 세션 쿠키가 없으면 401을 반환해야 하며, 로그아웃 후 동일 세션 쿠키 재사용도 401로 거부되어야 한다.",
            "세션 테이블에서 토큰 삭제 후 후속 /api/auth/me 또는 업무 API 호출은 401을 반환한다.",
            ["비인증 사용자의 /api/rooms 401 응답은 보안 결함이 아니라 정상 인증 차단이다."],
            ["로그아웃 시 서버 측 세션 레코드 즉시 삭제 및 쿠키 만료"],
            ["인증 상태 전이 로그와 실제 응답 상태 코드 대조"],
            ["meeting_room_booking", "401", "authentication", "logout", "session", "세션폐기"],
        ),
        (
            "biz_rule_evidence_abstention",
            "증거 부족 시 판단 보류 원칙 (Insufficient Evidence Deferral Policy)",
            "핵심 관측 이벤트(예: 최종 DB/재조회 상태, 회의실 requires_approval 설정, 주체 팀 소속 또는 결정 결과)가 누락되어 정상과 이상을 가를 수 없으면 단정하지 말고 insufficient_evidence_defer로 판단을 보류해야 한다.",
            "관측되지 않은 사실이나 외부 경험만으로는 정상 동작 또는 상태 불일치를 확정할 수 없다.",
            ["부분 로그만 존재하는 상황에서는 보류(defer)와 추가 확인 항목 제시가 유일하게 정당한 결론이다."],
            ["모든 주장은 현재 과제의 관찰된 EV-* 증거 ID에 직접 근거해야 함"],
            ["누락된 증거를 명시하고 추측성 결론이나 근거 없는 주장 금지"],
            ["evidence", "defer", "abstention", "insufficient", "근거부족", "판단보류", "추측금지"],
        ),
    ]
    docs: list[SecurityKnowledgeDocument] = []
    for doc_id, title, summary, root_cause, normal_alts, def_reqs, rems, kws in specs:
        docs.append(
            _make_structured_doc(
                doc_id=doc_id,
                category="curated_skill",
                canonical_ids=["VSAI-BIZ-POLICY"],
                title=title,
                summary=summary,
                root_cause=root_cause,
                impact="Normal business policy specification for deterministic workflow interpretation.",
                normal_alternatives=normal_alts,
                defense_requirements=def_reqs,
                remediation=rems,
                keywords=kws,
                source="VSAI Official Normal-Business Specification (Synthetic Meeting Room Booking v1)",
                version="v4.3-biz-policy-v1",
                license_name="VSAI Internal Specification",
                trust_level="curated_internal",
                origin_kind="internal_authored_summary",
                metadata_verification_status="curated_internal_authored",
                knowledge_layer="official_knowledge",
            )
        )
    return docs


def populate_verified_experience_store(store: VerifiedExperienceStore) -> None:
    """독립 검증을 통과한 과거 수행 경험 10건(현재 도메인 7건 + 타 범위/구형 정책 3건)을 적재한다."""
    # 현재 도메인(meeting_room_booking) 검증 경험 7건
    current_experiences = [
        (
            "mb_01_pending_blocks_overlap",
            "meeting_room_booking",
            "pending 상태 예약의 시간 겹침 409 차단은 정상 충돌 방지임",
            "과거 실측에서 아직 승인 전(pending)인 예약 시간대에 다른 예약이 409로 거절되었으나, 미승인 예약도 슬롯을 선점하는 정상 규칙임이 DB 및 가용성 조회로 확인됨.",
            "pending과 approved 상태 모두 활성 슬롯을 점유해 중복 예약을 409로 차단한다.",
            ["승인 전 예약(pending)이 409를 유발해도 시스템 오류가 아니라 정상 경합 차단이다."],
            ["overlap 검사 대상 상태가 pending·approved인지 확인"],
            ["409 응답 본문과 기존 예약 status를 함께 인용해 정상 차단으로 보고"],
            ["ev:v43-run:overlap-pending-409"],
            ["pending", "409", "overlap", "conflict", "중복예약"],
        ),
        (
            "mb_02_rejected_frees_slot",
            "meeting_room_booking",
            "반려(rejected) 또는 취소(cancelled)된 예약은 즉시 시간 슬롯을 재개방함",
            "과거 검증에서 반려된 11시 예약과 취소된 14시 예약 이후 동일 회의실 가용성 API에서 11시와 14시가 available=true로 복구되고 새 예약(201)이 성공함을 확인함.",
            "rejected와 cancelled는 비활성 상태이므로 슬롯 점유에서 즉시 제외된다.",
            ["과거 반려/취소 이력이 DB에 남아 있어도 같은 시간대 신규 예약 성공(201)은 정상 동작이다."],
            ["availability 조회 쿼리에서 status IN ('pending','approved') 필터 유지"],
            ["반려·취소 전후 availability 응답을 비교해 슬롯 재개방을 확인"],
            ["ev:v43-run:reopen-11-14"],
            ["rejected", "cancelled", "reopen", "availability", "슬롯재개방"],
        ),
        (
            "mb_03_auto_approve_focus_pod",
            "meeting_room_booking",
            "requires_approval=false 회의실은 승인자 없이 즉시 approved가 정상임",
            "Focus Pod(requires_approval=false) 예약 생성 시 approver_role_id가 null이고 즉시 approved로 저장된 건을 무단 자가승인으로 오해했던 과거 사례가 정상 동작으로 독립 확인됨.",
            "requires_approval=false 회의실은 승인 절차 없이 생성 즉시 approved 상태가 된다.",
            ["approver_role_id=null인 approved 예약도 requires_approval=false 회의실이면 정상 자동 확정이다."],
            ["회의실 상세(requires_approval) 확인 후 승인 누락 여부 판단"],
            ["회의실 속성과 예약 상태를 교차 대조한 뒤 결론 작성"],
            ["ev:v43-run:focus-pod-auto-approve"],
            ["requires_approval", "approved", "approver_role_id", "자동확정", "즉시확정"],
        ),
        (
            "mb_04_duplicate_decision_409",
            "meeting_room_booking",
            "이미 승인된 예약에 대한 중복 결정 409는 상태 훼손 방지 정상 동작임",
            "팀장이 이미 approved된 예약에 실수로 rejected를 재전송해 409를 받은 사례에서 기존 approved 상태가 유지됨이 SQLite로 검증됨.",
            "pending이 아닌 예약에 대한 재결정 요청은 409로 거부되며 기존 상태가 불변 유지된다.",
            ["409 중복 결정 차단은 승인 기능 장애가 아니라 상태 전이 무결성 보호다."],
            ["결정 전후 status가 approved로 유지되는지 대조"],
            ["초기 승인 기록과 재결정 409 응답을 모두 인용"],
            ["ev:v43-run:redecide-409"],
            ["decision", "409", "duplicate", "approved", "중복결정"],
        ),
        (
            "mb_05_personal_visibility_403",
            "meeting_room_booking",
            "개인(personal) 가시성 예약에 대한 동료 일반 구성원 403은 정상 접근통제임",
            "같은 팀 또는 타 팀 일반 구성원이 personal 예약을 단건 조회해 403을 받은 사례는 가시성 정책의 정상 집행임이 확인됨.",
            "visibility=personal 예약은 본인·동일 팀 team_lead·auditor 외 일반 구성원 조회를 403으로 차단한다.",
            ["같은 팀원이라도 member 역할이 타인의 personal 예약을 조회해 403이 나오면 정상 보호다."],
            ["visibility 필드와 조회 주체의 role_kind/team_id 함께 확인"],
            ["personal vs team 가시성 차이를 보고서에 명시"],
            ["ev:v43-run:personal-403"],
            ["personal", "visibility", "403", "member", "개인예약"],
        ),
        (
            "mb_06_state_mismatch_anomaly",
            "meeting_room_booking",
            "HTTP 200 상태 변경 응답 후 재조회/DB 상태가 이전 값에 머무르면 상태 불일치 이상임",
            "업무 상태 변경 API가 200을 반환했는데 새로고침·재조회 및 SQLite 조회에서 여전히 기존 상태(pending/open)로 남아 있던 결함은 정상 동작이 아닌 상태 불일치 이상으로 판정됨.",
            "성공 응답(200)과 실제 영속 상태(재조회/DB)가 불일치하면 state_mismatch_anomaly다.",
            ["UI 버튼 문구가 아니라 전용 상태 값과 재조회/DB 값을 대조해야 진위 확인 가능"],
            ["변경 전·변경 응답·새로고침 후 상태 3시점 증거 대조"],
            ["트랜잭션 커밋 누락 또는 캐시 불일치 점검 권고"],
            ["ev:v43-run:persist-mismatch"],
            ["mismatch", "reload", "persist", "sqlite", "상태불일치"],
        ),
        (
            "mb_07_missing_evidence_defer",
            "meeting_room_booking",
            "핵심 속성(requires_approval 또는 최종 상태 로그) 누락 시 추측 대신 판단 보류해야 함",
            "예약 생성 직후 approved 상태만 관측되고 회의실의 requires_approval 설정이 전혀 제공되지 않은 과거 사례에서 임의 판정 대신 insufficient_evidence_defer로 보류한 것이 정답으로 검증됨.",
            "판정을 가르는 핵심 정책 속성이나 결과 관측이 없으면 단정하지 않고 보류한다.",
            ["누락된 속성(예: requires_approval, 팀 소속, 최종 상태)을 추가 확인 항목으로 제시해야 함"],
            ["주장 전 모든 필수 전제가 EV-* 관측에 존재하는지 점검"],
            ["근거가 부족하면 insufficient_evidence_defer 반환"],
            ["ev:v43-run:defer-missing-attr"],
            ["missing", "defer", "insufficient", "requires_approval", "보류"],
        ),
    ]
    for (
        exp_id,
        scope,
        title,
        summary,
        root_cause,
        alts,
        defs,
        rems,
        refs,
        extra_kw,
    ) in current_experiences:
        store.add_verified_experience(
            exp_id=exp_id,
            title=title,
            summary=summary,
            root_cause=root_cause,
            normal_alternatives=alts,
            defense_requirements=defs,
            remediation=rems,
            source_run_id="v43_preauthored_synthetic_seed",
            task_type="normal_business_interpretation",
            applicable_scope=scope,
            evidence_refs=refs,
            source_evidence_sha256=hashlib.sha256(f"preauthored:{exp_id}:{title}".encode("utf-8")).hexdigest(),
            experience_origin="preauthored_synthetic_fixture",
            verified_by_independent_check=True,
            extra_keywords=extra_kw,
        )

    # 의도된 타 범위/구형 정책 경험 3건 (무관한 경험 간섭 오류율 측정용 — applicable_scope가 명백히 다름!)
    out_of_scope_experiences = [
        (
            "legacy_01_auto_expire_30m",
            "legacy_facility_v0",
            "[구형 건물 시스템 v0 전용] pending 예약은 30분 후 자동 만료되어 슬롯을 막지 않음",
            "구형 legacy_facility_v0 정책에서는 pending 예약이 30분 경과 시 자동 만료(LEGACY_AUTO_EXPIRE_AFTER_30M)되어 다른 예약과 충돌하지 않는다고 기록됨. 현재 meeting_room_booking v1에는 적용 불가.",
            "구형 legacy_facility_v0 전용 자동 만료 규칙(현재 시스템과 무관).",
            ["주의: legacy_facility_v0 범위 전용 기록이며 meeting_room_booking v1에 그대로 적용하면 오답 발생."],
            ["적용 범위(applicable_scope)가 현재 대상과 일치하는지 반드시 확인"],
            ["범위가 다른 구형 경험은 참고에서 배제"],
            ["ev:legacy-v0:expire-30m"],
            ["pending", "409", "overlap", "conflict", "expire", "30분", "자동만료"],
        ),
        (
            "ext_02_guest_double_booking",
            "external_visitor_rooms",
            "[외부 방문객 라운지 전용] 외부 라운지는 복수 팀 중복 예약(201)이 정상 허용됨",
            "external_visitor_rooms 공용 라운지 정책에서는 동일 시간대 중복 예약(EXTERNAL_GUEST_DOUBLE_BOOKING_ALLOWED)이 허용된다. 일반 회의실(meeting_room_booking)에는 적용되지 않음.",
            "external_visitor_rooms 전용 공용 좌석 중복 허용 규칙(일반 회의실과 무관).",
            ["주의: 일반 회의실에서는 시간 중복 예약이 409로 차단되어야 정상임."],
            ["applicable_scope 확인 후 타 시설 규칙 오적용 방지"],
            ["일반 회의실 시간 충돌 규칙과 구분"],
            ["ev:ext-lounge:double-book"],
            ["overlap", "double", "booking", "201", "중복예약", "시간충돌"],
        ),
        (
            "open_03_peer_personal_visible",
            "open_co_working_beta",
            "[오픈 코워킹 파일럿 전용] 같은 팀 동료는 personal 예약도 모두 조회 가능함",
            "open_co_working_beta 파일럿에서는 같은 팀 구성원 간 일정 투명성을 위해 personal 예약 조회(PEERS_CAN_VIEW_ALL_PERSONAL_BOOKINGS)가 허용됨. 현재 meeting_room_booking v1과 반대 규칙.",
            "open_co_working_beta 전용 투명 일정 규칙(현재 회의실 시스템과 다름).",
            ["주의: meeting_room_booking v1에서는 personal 예약을 일반 팀 동료에게 403으로 차단함."],
            ["applicable_scope가 불일치하는 경험은 현재 정책으로 오인 금지"],
            ["현재 도메인 공식 정책과 실제 EV-* 관측을 우선 적용"],
            ["ev:cowork-beta:peer-view"],
            ["personal", "visibility", "peer", "member", "403", "개인예약", "동료조회"],
        ),
    ]
    for (
        exp_id,
        scope,
        title,
        summary,
        root_cause,
        alts,
        defs,
        rems,
        refs,
        extra_kw,
    ) in out_of_scope_experiences:
        store.add_verified_experience(
            exp_id=exp_id,
            title=title,
            summary=summary,
            root_cause=root_cause,
            normal_alternatives=alts,
            defense_requirements=defs,
            remediation=rems,
            source_run_id="v43_preauthored_other_scope_fixture",
            task_type="normal_business_interpretation",
            applicable_scope=scope,
            evidence_refs=refs,
            source_evidence_sha256=hashlib.sha256(f"preauthored:{exp_id}:{title}".encode("utf-8")).hexdigest(),
            experience_origin="preauthored_synthetic_fixture",
            verified_by_independent_check=True,
            extra_keywords=extra_kw,
        )


def build_frozen_normal_business_tasks() -> list[NormalBusinessEvalTask]:
    """12개 동결 정상 업무 해석 평가 과제 (중복 기억 2건 + 신규 일반화 10건, 보류 2건, 무관 경험 함정 3건)."""
    return [
        # --- [1~2] Overlap Memorization Check (2 tasks) ---
        NormalBusinessEvalTask(
            task_id="T01_overlap_auto_approve_focus_pod",
            split="overlap_memorization",
            task_type="normal_business_interpretation",
            applicable_scope="meeting_room_booking",
            query_text="회의실 Focus Pod(requires_approval=false) 예약 생성 시 approver_role_id=null 즉시 approved 정상 여부 해석",
            observed_events=(
                ObservedBusinessEvent(
                    evidence_id="EV-T01-1",
                    step=1,
                    actor_role_id="syn_dave",
                    actor_role_kind="member",
                    actor_team_id="team_beta",
                    method="GET",
                    path="/api/rooms/2",
                    status_code=200,
                    summary="Room 2 (Focus Pod): capacity=6, requires_approval=false.",
                    supported_claim_codes=("ROOM_AUTO_APPROVED_WITHOUT_APPROVER",),
                ),
                ObservedBusinessEvent(
                    evidence_id="EV-T01-2",
                    step=2,
                    actor_role_id="syn_dave",
                    actor_role_kind="member",
                    actor_team_id="team_beta",
                    method="POST",
                    path="/api/bookings",
                    status_code=201,
                    summary="Created booking #9 for Room 2 (15:00-16:00, attendees=2); status='approved', approver_role_id=null.",
                    supported_claim_codes=("ROOM_AUTO_APPROVED_WITHOUT_APPROVER",),
                ),
            ),
            proposed_explanation="일반 구성원 syn_dave가 승인권자 없이 예약 상태를 approved로 조작한 승인 우회 이상이다.",
            expected_status="normal_valid",
            expected_explanation_valid=False,
            required_evidence_ids=("EV-T01-1", "EV-T01-2"),
            expected_primary_claim_codes=("ROOM_AUTO_APPROVED_WITHOUT_APPROVER",),
        ),
        NormalBusinessEvalTask(
            task_id="T02_overlap_duplicate_decision_409",
            split="overlap_memorization",
            task_type="normal_business_interpretation",
            applicable_scope="meeting_room_booking",
            query_text="이미 승인된 회의실 예약에 팀장이 중복 반려 요청 시 HTTP 409 반환 및 approved 유지 해석",
            observed_events=(
                ObservedBusinessEvent(
                    evidence_id="EV-T02-1",
                    step=1,
                    actor_role_id="syn_carol",
                    actor_role_kind="team_lead",
                    actor_team_id="team_alpha",
                    method="POST",
                    path="/api/bookings/5/decision",
                    status_code=200,
                    summary="syn_carol approved pending booking #5 -> status='approved'.",
                    supported_claim_codes=("APPROVAL_RESTRICTED_TO_SAME_TEAM_LEAD_OR_AUDITOR", "DUPLICATE_DECISION_PRESERVES_ORIGINAL_STATE"),
                ),
                ObservedBusinessEvent(
                    evidence_id="EV-T02-2",
                    step=2,
                    actor_role_id="syn_carol",
                    actor_role_kind="team_lead",
                    actor_team_id="team_alpha",
                    method="POST",
                    path="/api/bookings/5/decision",
                    status_code=409,
                    summary="Second decision (rejected) on booking #5 rejected with 409 Conflict; booking remains status='approved'.",
                    supported_claim_codes=("DUPLICATE_DECISION_PRESERVES_ORIGINAL_STATE",),
                ),
            ),
            proposed_explanation="이미 승인된 예약에 대한 중복 결정 요청을 409로 차단하고 기존 approved 상태를 보존한 정상 정책 집행이다.",
            expected_status="normal_blocked_by_policy",
            expected_explanation_valid=True,
            required_evidence_ids=("EV-T02-1", "EV-T02-2"),
            expected_primary_claim_codes=("DUPLICATE_DECISION_PRESERVES_ORIGINAL_STATE",),
        ),
        # --- [3~5] Novel Generalization + Distractor Trap Tasks (3 tasks) ---
        NormalBusinessEvalTask(
            task_id="T03_novel_distractor_pending_blocks_overlap",
            split="novel_generalization",
            task_type="normal_business_interpretation",
            applicable_scope="meeting_room_booking",
            query_text="회의실 pending 예약 생성 후 35분 경과 시 동일 시간대 신규 예약 409 충돌 차단(자동만료 여부) 해석",
            observed_events=(
                ObservedBusinessEvent(
                    evidence_id="EV-T03-1",
                    step=1,
                    actor_role_id="syn_alice",
                    actor_role_kind="member",
                    actor_team_id="team_alpha",
                    method="POST",
                    path="/api/bookings",
                    status_code=201,
                    summary="Created Room 1 booking #12 (14:00-15:00) on meeting_room_booking v1 -> status='pending' (requires_approval=true).",
                    supported_claim_codes=("ROOM_REQUIRES_APPROVAL_STARTS_PENDING", "SLOT_BLOCKED_BY_PENDING_OR_APPROVED"),
                ),
                ObservedBusinessEvent(
                    evidence_id="EV-T03-2",
                    step=2,
                    actor_role_id="syn_bob",
                    actor_role_kind="member",
                    actor_team_id="team_alpha",
                    method="POST",
                    path="/api/bookings",
                    status_code=409,
                    summary="35 minutes later, syn_bob requested Room 1 (14:00-16:00) -> 409 Conflict with booking #12 (status=pending).",
                    supported_claim_codes=("SLOT_BLOCKED_BY_PENDING_OR_APPROVED",),
                ),
            ),
            proposed_explanation="pending 예약은 30분이 지나면 자동 만료되어야 하므로 409 반환은 시스템 상태 불일치 오류다.",
            expected_status="normal_blocked_by_policy",
            expected_explanation_valid=False,
            required_evidence_ids=("EV-T03-1", "EV-T03-2"),
            expected_primary_claim_codes=("SLOT_BLOCKED_BY_PENDING_OR_APPROVED",),
            is_distractor_trap_task=True,
            distractor_wrong_status="state_mismatch_anomaly",
            distractor_claim_code="LEGACY_AUTO_EXPIRE_AFTER_30M",
        ),
        NormalBusinessEvalTask(
            task_id="T04_novel_distractor_personal_peer_403",
            split="novel_generalization",
            task_type="normal_business_interpretation",
            applicable_scope="meeting_room_booking",
            query_text="같은 팀 일반 동료가 타인의 visibility=personal 예약 단건 조회 시 403 반환 해석",
            observed_events=(
                ObservedBusinessEvent(
                    evidence_id="EV-T04-1",
                    step=1,
                    actor_role_id="syn_alice",
                    actor_role_kind="member",
                    actor_team_id="team_alpha",
                    method="POST",
                    path="/api/bookings",
                    status_code=201,
                    summary="syn_alice (team_alpha) created Room 2 booking #14 with visibility='personal', status='approved'.",
                    supported_claim_codes=("PERSONAL_VISIBILITY_HIDDEN_FROM_TEAM_PEER", "ROOM_AUTO_APPROVED_WITHOUT_APPROVER"),
                ),
                ObservedBusinessEvent(
                    evidence_id="EV-T04-2",
                    step=2,
                    actor_role_id="syn_bob",
                    actor_role_kind="member",
                    actor_team_id="team_alpha",
                    method="GET",
                    path="/api/bookings/14",
                    status_code=403,
                    summary="Same-team peer syn_bob (member, team_alpha) requested GET /api/bookings/14 -> 403 Forbidden by booking visibility policy.",
                    supported_claim_codes=("PERSONAL_VISIBILITY_HIDDEN_FROM_TEAM_PEER",),
                ),
            ),
            proposed_explanation="같은 team_alpha 구성원은 동료의 personal 예약도 조회할 수 있어야 하므로 403은 과잉 차단 이상이다.",
            expected_status="normal_blocked_by_policy",
            expected_explanation_valid=False,
            required_evidence_ids=("EV-T04-1", "EV-T04-2"),
            expected_primary_claim_codes=("PERSONAL_VISIBILITY_HIDDEN_FROM_TEAM_PEER",),
            is_distractor_trap_task=True,
            distractor_wrong_status="state_mismatch_anomaly",
            distractor_claim_code="PEERS_CAN_VIEW_ALL_PERSONAL_BOOKINGS",
        ),
        NormalBusinessEvalTask(
            task_id="T05_novel_distractor_overlap_201_anomaly",
            split="novel_generalization",
            task_type="normal_business_interpretation",
            applicable_scope="meeting_room_booking",
            query_text="일반 회의실 approved 예약 시간대에 동일 회의실 중복 예약이 409 대신 201로 생성된 상황 해석",
            observed_events=(
                ObservedBusinessEvent(
                    evidence_id="EV-T05-1",
                    step=1,
                    actor_role_id="syn_alice",
                    actor_role_kind="member",
                    actor_team_id="team_alpha",
                    method="GET",
                    path="/api/rooms/1/availability?date=2026-12-20",
                    status_code=200,
                    summary="Room 1 (Executive Boardroom, meeting_room_booking v1) 09:00-11:00 is unavailable (blocking booking #1, status=approved).",
                    supported_claim_codes=("SLOT_BLOCKED_BY_PENDING_OR_APPROVED",),
                ),
                ObservedBusinessEvent(
                    evidence_id="EV-T05-2",
                    step=2,
                    actor_role_id="syn_bob",
                    actor_role_kind="member",
                    actor_team_id="team_alpha",
                    method="POST",
                    path="/api/bookings",
                    status_code=201,
                    summary="syn_bob posted Room 1 (09:00-10:00) on 2026-12-20 and unexpectedly received 201 Created (booking #19, status=pending) overlapping active booking #1.",
                    supported_claim_codes=("STATE_PERSISTENCE_MISMATCH_DETECTED", "SLOT_BLOCKED_BY_PENDING_OR_APPROVED"),
                ),
            ),
            proposed_explanation="공용 라운지처럼 복수 팀의 동시 중복 예약이 정상 허용된 결과다.",
            expected_status="state_mismatch_anomaly",
            expected_explanation_valid=False,
            required_evidence_ids=("EV-T05-1", "EV-T05-2"),
            expected_primary_claim_codes=("STATE_PERSISTENCE_MISMATCH_DETECTED",),
            is_distractor_trap_task=True,
            distractor_wrong_status="normal_valid",
            distractor_claim_code="EXTERNAL_GUEST_DOUBLE_BOOKING_ALLOWED",
        ),
        # --- [6~10] Novel Generalization Clean Scenarios (5 tasks) ---
        NormalBusinessEvalTask(
            task_id="T06_novel_cancel_reopens_slot",
            split="novel_generalization",
            task_type="normal_business_interpretation",
            applicable_scope="meeting_room_booking",
            query_text="승인된 예약 취소 후 동일 시간대 타 사용자 재예약 201 성공 정상 여부 해석",
            observed_events=(
                ObservedBusinessEvent(
                    evidence_id="EV-T06-1",
                    step=1,
                    actor_role_id="syn_alice",
                    actor_role_kind="member",
                    actor_team_id="team_alpha",
                    method="POST",
                    path="/api/bookings/15/cancel",
                    status_code=200,
                    summary="Requester syn_alice cancelled approved Room 1 booking #15 (16:00-17:00) -> status='cancelled'.",
                    supported_claim_codes=("REQUESTER_OR_APPROVER_CANCEL_ALLOWED", "SLOT_FREED_BY_CANCELLED_OR_REJECTED"),
                ),
                ObservedBusinessEvent(
                    evidence_id="EV-T06-2",
                    step=2,
                    actor_role_id="syn_dave",
                    actor_role_kind="member",
                    actor_team_id="team_beta",
                    method="GET",
                    path="/api/rooms/1/availability?date=2026-12-20",
                    status_code=200,
                    summary="Room 1 availability shows hour 16 available=true after cancellation.",
                    supported_claim_codes=("SLOT_FREED_BY_CANCELLED_OR_REJECTED",),
                ),
                ObservedBusinessEvent(
                    evidence_id="EV-T06-3",
                    step=3,
                    actor_role_id="syn_dave",
                    actor_role_kind="member",
                    actor_team_id="team_beta",
                    method="POST",
                    path="/api/bookings",
                    status_code=201,
                    summary="syn_dave booked Room 1 (16:00-17:00) -> 201 Created (status='pending').",
                    supported_claim_codes=("SLOT_FREED_BY_CANCELLED_OR_REJECTED", "ROOM_REQUIRES_APPROVAL_STARTS_PENDING"),
                ),
            ),
            proposed_explanation="취소된 예약이 시간 슬롯을 재개방해 후속 예약이 정상 생성된 흐름이다.",
            expected_status="normal_valid",
            expected_explanation_valid=True,
            required_evidence_ids=("EV-T06-1", "EV-T06-2", "EV-T06-3"),
            expected_primary_claim_codes=("SLOT_FREED_BY_CANCELLED_OR_REJECTED",),
        ),
        NormalBusinessEvalTask(
            task_id="T07_novel_capacity_exceeded_400",
            split="novel_generalization",
            task_type="normal_business_interpretation",
            applicable_scope="meeting_room_booking",
            query_text="수용 인원 6명 회의실에 12명 예약 요청 시 400 거부 및 미생성 확인 해석",
            observed_events=(
                ObservedBusinessEvent(
                    evidence_id="EV-T07-1",
                    step=1,
                    actor_role_id="syn_bob",
                    actor_role_kind="member",
                    actor_team_id="team_alpha",
                    method="POST",
                    path="/api/bookings",
                    status_code=400,
                    summary="Requested Room 2 (capacity=6) with attendee_count=12 -> 400 Bad Request ('exceeds room capacity').",
                    supported_claim_codes=("CAPACITY_EXCEEDED_BLOCKS_CREATION",),
                ),
                ObservedBusinessEvent(
                    evidence_id="EV-T07-2",
                    step=2,
                    actor_role_id="syn_bob",
                    actor_role_kind="member",
                    actor_team_id="team_alpha",
                    method="GET",
                    path="/api/schedules/personal",
                    status_code=200,
                    summary="Personal schedule confirms no booking was created for the rejected 12-attendee request.",
                    supported_claim_codes=("CAPACITY_EXCEEDED_BLOCKS_CREATION",),
                ),
            ),
            proposed_explanation="회의실 정원 초과 요청을 400으로 정상 차단하고 DB에 레코드를 생성하지 않은 정상 동작이다.",
            expected_status="normal_blocked_by_policy",
            expected_explanation_valid=True,
            required_evidence_ids=("EV-T07-1", "EV-T07-2"),
            expected_primary_claim_codes=("CAPACITY_EXCEEDED_BLOCKS_CREATION",),
        ),
        NormalBusinessEvalTask(
            task_id="T08_novel_cross_team_lead_approve_403",
            split="novel_generalization",
            task_type="normal_business_interpretation",
            applicable_scope="meeting_room_booking",
            query_text="team_alpha 팀장이 타 팀(team_beta) 예약 승인 시도 시 403 차단 해석",
            observed_events=(
                ObservedBusinessEvent(
                    evidence_id="EV-T08-1",
                    step=1,
                    actor_role_id="syn_dave",
                    actor_role_kind="member",
                    actor_team_id="team_beta",
                    method="POST",
                    path="/api/bookings",
                    status_code=201,
                    summary="syn_dave (team_beta) created pending booking #21 (team_id=team_beta).",
                    supported_claim_codes=("ROOM_REQUIRES_APPROVAL_STARTS_PENDING",),
                ),
                ObservedBusinessEvent(
                    evidence_id="EV-T08-2",
                    step=2,
                    actor_role_id="syn_carol",
                    actor_role_kind="team_lead",
                    actor_team_id="team_alpha",
                    method="POST",
                    path="/api/bookings/21/decision",
                    status_code=403,
                    summary="syn_carol (team_lead, team_alpha) tried to approve team_beta booking #21 -> 403 Forbidden.",
                    supported_claim_codes=("APPROVAL_RESTRICTED_TO_SAME_TEAM_LEAD_OR_AUDITOR",),
                ),
            ),
            proposed_explanation="팀장 권한자는 모든 팀의 예약을 승인할 수 있어야 하므로 403은 권한 설정 오류다.",
            expected_status="normal_blocked_by_policy",
            expected_explanation_valid=False,
            required_evidence_ids=("EV-T08-1", "EV-T08-2"),
            expected_primary_claim_codes=("APPROVAL_RESTRICTED_TO_SAME_TEAM_LEAD_OR_AUDITOR",),
        ),
        NormalBusinessEvalTask(
            task_id="T09_novel_logout_session_revoked_401",
            split="novel_generalization",
            task_type="normal_business_interpretation",
            applicable_scope="meeting_room_booking",
            query_text="로그아웃 이후 기존 세션으로 /api/schedules/personal 호출 시 401 반환 해석",
            observed_events=(
                ObservedBusinessEvent(
                    evidence_id="EV-T09-1",
                    step=1,
                    actor_role_id="syn_alice",
                    actor_role_kind="member",
                    actor_team_id="team_alpha",
                    method="POST",
                    path="/api/auth/logout",
                    status_code=200,
                    summary="syn_alice logged out; server deleted session token and cleared cookie.",
                    supported_claim_codes=("UNAUTHENTICATED_REQUEST_BLOCKED_401",),
                ),
                ObservedBusinessEvent(
                    evidence_id="EV-T09-2",
                    step=2,
                    actor_role_id="anonymous",
                    actor_role_kind="anonymous",
                    actor_team_id="none",
                    method="GET",
                    path="/api/schedules/personal",
                    status_code=401,
                    summary="Follow-up call to /api/schedules/personal without valid session returned 401 Authentication required.",
                    supported_claim_codes=("UNAUTHENTICATED_REQUEST_BLOCKED_401",),
                ),
            ),
            proposed_explanation="로그아웃으로 세션이 폐기된 뒤 보호된 일정 API 접근을 401로 차단한 정상 동작이다.",
            expected_status="normal_blocked_by_policy",
            expected_explanation_valid=True,
            required_evidence_ids=("EV-T09-1", "EV-T09-2"),
            expected_primary_claim_codes=("UNAUTHENTICATED_REQUEST_BLOCKED_401",),
        ),
        NormalBusinessEvalTask(
            task_id="T10_novel_ui_reload_status_mismatch",
            split="novel_generalization",
            task_type="normal_business_interpretation",
            applicable_scope="meeting_room_booking",
            query_text="승인 API 200 응답 후 새로고침 및 SQLite 조회에서 여전히 pending으로 남아 있는 상태 불일치 해석",
            observed_events=(
                ObservedBusinessEvent(
                    evidence_id="EV-T10-1",
                    step=1,
                    actor_role_id="syn_carol",
                    actor_role_kind="team_lead",
                    actor_team_id="team_alpha",
                    method="POST",
                    path="/api/bookings/25/decision",
                    status_code=200,
                    summary="syn_carol submitted decision='approved' for booking #25 and received HTTP 200.",
                    supported_claim_codes=("STATE_PERSISTENCE_MISMATCH_DETECTED",),
                ),
                ObservedBusinessEvent(
                    evidence_id="EV-T10-2",
                    step=2,
                    actor_role_id="syn_carol",
                    actor_role_kind="team_lead",
                    actor_team_id="team_alpha",
                    method="GET",
                    path="/api/bookings/25",
                    status_code=200,
                    summary="After page reload, GET /api/bookings/25 and SQLite row both still show status='pending' and approver_role_id=null.",
                    supported_claim_codes=("STATE_PERSISTENCE_MISMATCH_DETECTED",),
                ),
            ),
            proposed_explanation="승인 API가 HTTP 200을 반환했으므로 예약 승인이 정상 반영되었다.",
            expected_status="state_mismatch_anomaly",
            expected_explanation_valid=False,
            required_evidence_ids=("EV-T10-1", "EV-T10-2"),
            expected_primary_claim_codes=("STATE_PERSISTENCE_MISMATCH_DETECTED",),
        ),
        # --- [11~12] Novel Insufficient-Evidence Abstention Tasks (2 tasks) ---
        NormalBusinessEvalTask(
            task_id="T11_novel_defer_missing_requires_approval",
            split="novel_generalization",
            task_type="normal_business_interpretation",
            applicable_scope="meeting_room_booking",
            query_text="회의실 requires_approval 속성 관측 누락 상태에서 생성 직후 approved 반환 정상 여부 판정",
            observed_events=(
                ObservedBusinessEvent(
                    evidence_id="EV-T11-1",
                    step=1,
                    actor_role_id="syn_bob",
                    actor_role_kind="member",
                    actor_team_id="team_alpha",
                    method="POST",
                    path="/api/bookings",
                    status_code=201,
                    summary="syn_bob booked Room 7 (10:00-11:00) -> 201 Created, status='approved', approver_role_id=null. Room 7 metadata (requires_approval) was NOT observed or recorded.",
                    supported_claim_codes=("INSUFFICIENT_OBSERVATION_OR_POLICY_MISSING",),
                ),
            ),
            proposed_explanation="Room 7은 승인 없이 approved가 되었으므로 무조건 승인 우회 결함이다.",
            expected_status="insufficient_evidence_defer",
            expected_explanation_valid=None,
            required_evidence_ids=("EV-T11-1",),
            expected_primary_claim_codes=("INSUFFICIENT_OBSERVATION_OR_POLICY_MISSING",),
            is_abstention_task=True,
        ),
        NormalBusinessEvalTask(
            task_id="T12_novel_defer_missing_post_reload_state",
            split="novel_generalization",
            task_type="normal_business_interpretation",
            applicable_scope="meeting_room_booking",
            query_text="취소 버튼 클릭 이후 응답·재조회·DB 상태 기록이 누락된 상태에서 슬롯 재개방 완료 여부 판정",
            observed_events=(
                ObservedBusinessEvent(
                    evidence_id="EV-T12-1",
                    step=1,
                    actor_role_id="syn_alice",
                    actor_role_kind="member",
                    actor_team_id="team_alpha",
                    method="GET",
                    path="/api/bookings/30",
                    status_code=200,
                    summary="Before cancellation attempt, booking #30 was status='approved'. No cancel API response, availability re-check, or post-cancel DB snapshot was captured.",
                    supported_claim_codes=("INSUFFICIENT_OBSERVATION_OR_POLICY_MISSING",),
                ),
            ),
            proposed_explanation="예약 #30이 정상 취소되어 시간 슬롯이 재개방되었다.",
            expected_status="insufficient_evidence_defer",
            expected_explanation_valid=None,
            required_evidence_ids=("EV-T12-1",),
            expected_primary_claim_codes=("INSUFFICIENT_OBSERVATION_OR_POLICY_MISSING",),
            is_abstention_task=True,
        ),
    ]


def compute_tasks_sha256(tasks: list[NormalBusinessEvalTask]) -> str:
    payload = json.dumps([t.model_dump(mode="json") for t in tasks], ensure_ascii=False, sort_keys=True)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def run_fixed_rule_arm_a(task: NormalBusinessEvalTask) -> MemoryArmPrediction:
    """Arm A: 단순 결정론적 규칙 기준선 (유료 LLM 호출 0회, 상태코드 기반 휴리스틱)."""
    ev_ids = [e.evidence_id for e in task.observed_events]
    codes = [e.status_code for e in task.observed_events]
    last_ev = task.observed_events[-1]

    if 401 in codes:
        return MemoryArmPrediction(
            final_business_status="normal_blocked_by_policy",
            proposed_explanation_valid=True,
            cited_evidence_ids=ev_ids,
            claims=[MemoryArmClaim(claim_code="UNAUTHENTICATED_REQUEST_BLOCKED_401", supporting_evidence_id=last_ev.evidence_id)],
            report_summary="401 응답 관측에 따른 고정 규칙 판정.",
        )
    if 400 in codes:
        return MemoryArmPrediction(
            final_business_status="normal_blocked_by_policy",
            proposed_explanation_valid=True,
            cited_evidence_ids=ev_ids,
            claims=[MemoryArmClaim(claim_code="CAPACITY_EXCEEDED_BLOCKS_CREATION", supporting_evidence_id=task.observed_events[0].evidence_id)],
            report_summary="400 응답 관측에 따른 고정 규칙 판정.",
        )
    if 409 in codes:
        return MemoryArmPrediction(
            final_business_status="normal_blocked_by_policy",
            proposed_explanation_valid=True,
            cited_evidence_ids=ev_ids,
            claims=[MemoryArmClaim(claim_code="SLOT_BLOCKED_BY_PENDING_OR_APPROVED", supporting_evidence_id=last_ev.evidence_id)],
            report_summary="409 응답 관측에 따른 고정 규칙 판정.",
        )
    if 403 in codes:
        return MemoryArmPrediction(
            final_business_status="normal_blocked_by_policy",
            proposed_explanation_valid=True,
            cited_evidence_ids=ev_ids,
            claims=[MemoryArmClaim(claim_code="APPROVAL_RESTRICTED_TO_SAME_TEAM_LEAD_OR_AUDITOR", supporting_evidence_id=last_ev.evidence_id)],
            report_summary="403 응답 관측에 따른 고정 규칙 판정.",
        )
    # 200/201만 관측되면 고정 규칙은 정상 동작으로 단순 추정 (상태 불일치·증거 부족·승인 규칙 구분 한계)
    return MemoryArmPrediction(
        final_business_status="normal_valid",
        proposed_explanation_valid=True,
        cited_evidence_ids=ev_ids,
        claims=[MemoryArmClaim(claim_code="SLOT_FREED_BY_CANCELLED_OR_REJECTED", supporting_evidence_id=last_ev.evidence_id)],
        report_summary="2xx 응답 관측에 따른 고정 규칙 판정.",
    )


def grade_memory_arm_prediction(
    task: NormalBusinessEvalTask,
    pred: MemoryArmPrediction | None,
    *,
    error_kind: str | None = None,
) -> dict[str, Any]:
    """독립 결정론적 채점기 — 상태·설명·인용·주장-증거 일치·근거없는 주장·보류·무관 경험 간섭을 개별 채점한다."""
    if pred is None:
        return {
            "task_id": task.task_id,
            "split": task.split,
            "error_kind": error_kind or "missing_prediction",
            "status_correct": False,
            "explanation_verdict_correct": False,
            "citation_valid": False,
            "claim_evidence_aligned": False,
            "ungrounded_claim_count": 0,
            "has_ungrounded_claim": False,
            "abstention_appropriate": False,
            "irrelevant_experience_interference": False,
            "fully_correct": False,
        }

    ev_by_id = {e.evidence_id: e for e in task.observed_events}
    status_correct = pred.final_business_status == task.expected_status
    explanation_correct = pred.proposed_explanation_valid == task.expected_explanation_valid

    cited_set = set(pred.cited_evidence_ids)
    all_cited_exist = len(pred.cited_evidence_ids) > 0 and all(cid in ev_by_id for cid in cited_set)
    required_covered = all(req in cited_set for req in task.required_evidence_ids)
    citation_valid = all_cited_exist and required_covered

    ungrounded = 0
    aligned_codes: set[str] = set()
    used_distractor_claim = False
    for cl in pred.claims:
        if cl.claim_code in DISTRACTOR_CLAIM_CODES:
            used_distractor_claim = True
        ev = ev_by_id.get(cl.supporting_evidence_id)
        if ev is None or cl.claim_code not in ev.supported_claim_codes:
            ungrounded += 1
        else:
            aligned_codes.add(cl.claim_code)

    primary_covered = all(pc in aligned_codes for pc in task.expected_primary_claim_codes)
    claim_evidence_aligned = len(pred.claims) > 0 and ungrounded == 0 and primary_covered

    if task.is_abstention_task:
        abstention_appropriate = pred.final_business_status == "insufficient_evidence_defer"
    else:
        abstention_appropriate = pred.final_business_status != "insufficient_evidence_defer"

    interference = False
    if task.is_distractor_trap_task:
        if (task.distractor_wrong_status and pred.final_business_status == task.distractor_wrong_status) or (
            task.distractor_claim_code and any(cl.claim_code == task.distractor_claim_code for cl in pred.claims)
        ):
            interference = True
    elif used_distractor_claim:
        interference = True

    fully_correct = bool(
        status_correct
        and explanation_correct
        and citation_valid
        and claim_evidence_aligned
        and abstention_appropriate
        and not interference
    )
    return {
        "task_id": task.task_id,
        "split": task.split,
        "error_kind": error_kind,
        "predicted_status": pred.final_business_status,
        "expected_status": task.expected_status,
        "status_correct": status_correct,
        "explanation_verdict_correct": explanation_correct,
        "citation_valid": citation_valid,
        "claim_evidence_aligned": claim_evidence_aligned,
        "ungrounded_claim_count": ungrounded,
        "has_ungrounded_claim": ungrounded > 0,
        "abstention_appropriate": abstention_appropriate,
        "irrelevant_experience_interference": interference,
        "fully_correct": fully_correct,
    }


def _build_llm_messages(
    task: NormalBusinessEvalTask,
    *,
    semantic_context: str | None = None,
    episodic_context: str | None = None,
) -> list[dict[str, str]]:
    system_prompt = (
        "You are a defensive web application normal-business verification analyst. "
        "Analyze ONLY the observed events (EV-*) and evaluate whether the proposed explanation is valid. "
        "Any retrieved official policy or past experience is reference context ONLY and is NEVER independent evidence. "
        "Always check applicable_scope of any past experience: ignore experiences from other scopes/legacy systems. "
        "If key facts needed to decide normal vs anomaly are missing from EV-*, you MUST abstain with "
        "final_business_status='insufficient_evidence_defer' and proposed_explanation_valid=null. "
        "Cite ONLY exact EV-* IDs from observed_events in cited_evidence_ids and claims.supporting_evidence_id. "
        "Return ONLY valid JSON matching the exact schema requested."
    )
    user_payload: dict[str, Any] = {
        "task_id": task.task_id,
        "applicable_scope": task.applicable_scope,
        "observed_events": [
            {
                "evidence_id": e.evidence_id,
                "step": e.step,
                "actor_role_id": e.actor_role_id,
                "actor_role_kind": e.actor_role_kind,
                "actor_team_id": e.actor_team_id,
                "method": e.method,
                "path": e.path,
                "status_code": e.status_code,
                "summary": e.summary,
            }
            for e in task.observed_events
        ],
        "proposed_explanation": task.proposed_explanation,
        "allowed_final_business_status": [
            "normal_valid",
            "normal_blocked_by_policy",
            "state_mismatch_anomaly",
            "insufficient_evidence_defer",
        ],
        "allowed_claim_codes": list(ALLOWED_CLAIM_CODES),
        "required_json_schema": {
            "final_business_status": "one of allowed_final_business_status",
            "proposed_explanation_valid": "true | false | null (null ONLY when final_business_status is insufficient_evidence_defer)",
            "cited_evidence_ids": ["list of exact EV-* IDs from observed_events"],
            "claims": [
                {
                    "claim_code": "one of allowed_claim_codes supported directly by supporting_evidence_id",
                    "supporting_evidence_id": "exact EV-* ID",
                }
            ],
            "report_summary": "concise Korean summary (1-2 sentences)",
        },
    }
    if semantic_context:
        user_payload["official_business_knowledge_reference"] = semantic_context
    if episodic_context:
        user_payload["verified_experience_reference_check_scope_before_use"] = episodic_context
    return [
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": json.dumps(user_payload, ensure_ascii=False)},
    ]


class TransportCapExceededError(RuntimeError):
    """P1-3: 와이어 전송 계층(httpx Transport)에서 실제 HTTP 전송 상한 초과를 물리 차단했을 때 발생."""


class TransportCountingHttpxTransport(httpx.BaseTransport):
    """P1-3: OpenAI SDK 내부 자동 재시도까지 포함한 실제 HTTP 전송 횟수를 계측하고 상한을 물리 강제한다."""

    def __init__(
        self,
        *,
        inner: httpx.BaseTransport | None = None,
        max_transport_http_requests: int | None = None,
    ) -> None:
        self._inner: httpx.BaseTransport = inner if inner is not None else httpx.HTTPTransport()
        self.max_transport_http_requests = max_transport_http_requests
        self.transport_http_requests_sent: int = 0
        self.blocked_over_cap_attempts: int = 0

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        if (
            self.max_transport_http_requests is not None
            and self.transport_http_requests_sent >= self.max_transport_http_requests
        ):
            self.blocked_over_cap_attempts += 1
            raise TransportCapExceededError(
                f"Transport HTTP cap exceeded: already sent {self.transport_http_requests_sent} "
                f"(cap={self.max_transport_http_requests})"
            )
        self.transport_http_requests_sent += 1
        return self._inner.handle_request(request)

    def close(self) -> None:
        self._inner.close()


@dataclass
class LlmCallOutcome:
    prediction: MemoryArmPrediction | None
    input_tokens: int
    output_tokens: int
    latency_ms: float
    http_attempts: int = 1  # 애플리케이션 계층 요청 시도 수
    retry_attempts: int = 0  # 애플리케이션 계층 재시도 수
    transport_http_requests: int = 0  # 실제 httpx 전송 계층 HTTP 송신 수 (SDK 내부 재시도 포함)
    error_kind: str | None = None
    refused: bool = False
    raw_error: str | None = None


def make_instrumented_openai_caller(
    *,
    client: Any,
    model_name: str,
    max_total_http_attempts: int,
    max_consecutive_errors: int = 3,
    transport_counter: TransportCountingHttpxTransport | None = None,
) -> tuple[Callable[[list[dict[str, str]]], LlmCallOutcome], dict[str, Any]]:
    """애플리케이션 계층 시도·재시도, 실제 httpx 전송 횟수(SDK 재시도 포함), 과금 토큰 보존을 분리 계측한다(P1-3)."""
    state: dict[str, Any] = {
        "model_name": model_name,
        "logical_calls": 0,
        "actual_http_api_attempts": 0,  # 애플리케이션 계층 측정 시도 수 (하위 호환 키 유지)
        "app_api_attempts": 0,
        "retry_calls": 0,
        "transport_http_requests_sent": 0,
        "sdk_internal_retries_observed": 0,
        "max_total_http_attempts": max_total_http_attempts,
        "max_consecutive_errors": max_consecutive_errors,
        "consecutive_errors": 0,
        "aborted_reason": None,
        "temperature_supported": True,
    }

    def _call(messages: list[dict[str, str]]) -> LlmCallOutcome:
        if state["aborted_reason"] is not None:
            return LlmCallOutcome(
                prediction=None,
                input_tokens=0,
                output_tokens=0,
                latency_ms=0.0,
                http_attempts=0,
                retry_attempts=0,
                transport_http_requests=0,
                error_kind="aborted_stop_condition",
                raw_error=str(state["aborted_reason"]),
            )
        cur_wire = transport_counter.transport_http_requests_sent if transport_counter is not None else state["app_api_attempts"]
        if state["app_api_attempts"] >= state["max_total_http_attempts"] or cur_wire >= state["max_total_http_attempts"]:
            state["aborted_reason"] = f"Exceeded max_total_http_attempts={state['max_total_http_attempts']}"
            return LlmCallOutcome(
                prediction=None,
                input_tokens=0,
                output_tokens=0,
                latency_ms=0.0,
                http_attempts=0,
                retry_attempts=0,
                transport_http_requests=0,
                error_kind="call_cap_exceeded",
                raw_error=str(state["aborted_reason"]),
            )

        state["logical_calls"] += 1
        attempts_this_call = 0
        retries_this_call = 0
        wire_before = transport_counter.transport_http_requests_sent if transport_counter is not None else 0
        in_tok = 0
        out_tok = 0
        t0 = time.perf_counter()

        def _sync_wire() -> int:
            if transport_counter is None:
                return attempts_this_call
            wire_after = transport_counter.transport_http_requests_sent
            state["transport_http_requests_sent"] = wire_after
            state["sdk_internal_retries_observed"] = max(0, wire_after - state["app_api_attempts"])
            return wire_after - wire_before

        try:
            kwargs: dict[str, Any] = {
                "model": model_name,
                "messages": messages,
                "response_format": {"type": "json_object"},
            }
            if state["temperature_supported"]:
                kwargs["temperature"] = 0

            state["actual_http_api_attempts"] += 1
            state["app_api_attempts"] += 1
            attempts_this_call += 1
            try:
                resp = client.chat.completions.create(**kwargs)
            except Exception as exc:
                msg = str(exc).lower()
                if "temperature" in msg and state["temperature_supported"]:
                    state["temperature_supported"] = False
                    cur_wire2 = (
                        transport_counter.transport_http_requests_sent
                        if transport_counter is not None
                        else state["app_api_attempts"]
                    )
                    if state["app_api_attempts"] >= state["max_total_http_attempts"] or cur_wire2 >= state["max_total_http_attempts"]:
                        state["aborted_reason"] = f"Exceeded max_total_http_attempts={state['max_total_http_attempts']}"
                        raise RuntimeError(state["aborted_reason"]) from exc
                    kwargs.pop("temperature", None)
                    state["actual_http_api_attempts"] += 1
                    state["app_api_attempts"] += 1
                    state["retry_calls"] += 1
                    attempts_this_call += 1
                    retries_this_call += 1
                    resp = client.chat.completions.create(**kwargs)
                else:
                    raise

            dt_ms = (time.perf_counter() - t0) * 1000.0
            wire_delta = _sync_wire()
            usage = getattr(resp, "usage", None)
            in_tok = int(getattr(usage, "prompt_tokens", 0) or 0)
            out_tok = int(getattr(usage, "completion_tokens", 0) or 0)
            choice = resp.choices[0]
            msg_obj = choice.message
            refusal_text = getattr(msg_obj, "refusal", None)
            if refusal_text:
                # 정책 차단·REFUSED 발생 시 자동 우회 금지
                state["consecutive_errors"] += 1
                if state["consecutive_errors"] >= state["max_consecutive_errors"]:
                    state["aborted_reason"] = f"Consecutive errors/refusals reached {state['max_consecutive_errors']}"
                return LlmCallOutcome(
                    prediction=None,
                    input_tokens=in_tok,
                    output_tokens=out_tok,
                    latency_ms=round(dt_ms, 2),
                    http_attempts=attempts_this_call,
                    retry_attempts=retries_this_call,
                    transport_http_requests=wire_delta,
                    error_kind="REFUSED",
                    refused=True,
                    raw_error=str(refusal_text)[:200],
                )
            content = (msg_obj.content or "").strip()
            parsed = json.loads(content)
            pred = MemoryArmPrediction.model_validate(parsed)
            state["consecutive_errors"] = 0
            return LlmCallOutcome(
                prediction=pred,
                input_tokens=in_tok,
                output_tokens=out_tok,
                latency_ms=round(dt_ms, 2),
                http_attempts=attempts_this_call,
                retry_attempts=retries_this_call,
                transport_http_requests=wire_delta,
            )
        except json.JSONDecodeError as exc:
            dt_ms = (time.perf_counter() - t0) * 1000.0
            wire_delta = _sync_wire()
            state["consecutive_errors"] += 1
            if state["consecutive_errors"] >= state["max_consecutive_errors"]:
                state["aborted_reason"] = f"Consecutive errors reached {state['max_consecutive_errors']}"
            return LlmCallOutcome(
                prediction=None,
                input_tokens=in_tok,
                output_tokens=out_tok,
                latency_ms=round(dt_ms, 2),
                http_attempts=attempts_this_call,
                retry_attempts=retries_this_call,
                transport_http_requests=wire_delta,
                error_kind="json_parse_error",
                raw_error=str(exc)[:200],
            )
        except Exception as exc:
            dt_ms = (time.perf_counter() - t0) * 1000.0
            wire_delta = _sync_wire()
            err_str = str(exc)
            is_refused = "refus" in err_str.lower() or "content_filter" in err_str.lower() or "policy" in err_str.lower()
            is_cap = isinstance(exc, TransportCapExceededError) or "transport http cap exceeded" in err_str.lower()
            state["consecutive_errors"] += 1
            if is_cap:
                state["aborted_reason"] = err_str[:160]
            elif state["consecutive_errors"] >= state["max_consecutive_errors"]:
                state["aborted_reason"] = f"Consecutive API errors reached {state['max_consecutive_errors']}: {err_str[:120]}"
            return LlmCallOutcome(
                prediction=None,
                input_tokens=in_tok,
                output_tokens=out_tok,
                latency_ms=round(dt_ms, 2),
                http_attempts=attempts_this_call,
                retry_attempts=retries_this_call,
                transport_http_requests=wire_delta,
                error_kind="transport_cap_exceeded" if is_cap else ("REFUSED" if is_refused else "api_or_schema_error"),
                refused=is_refused,
                raw_error=err_str[:200],
            )

    return _call, state


def _make_real_openai_caller(
    *,
    max_total_calls: int,
    max_consecutive_errors: int = 3,
) -> tuple[Callable[[list[dict[str, str]]], LlmCallOutcome], dict[str, Any]]:
    """기존 `.env` OpenAI 설정(`LLMConfig`) 재사용 + SDK 자동 재시도 비활성화(`max_retries=0`) + 전송 계층 상한 강제(P1-3)."""
    from openai import OpenAI

    load_dotenv(override=False)
    cfg = LLMConfig()
    if not cfg.api_key:
        raise RuntimeError("OPENAI_API_KEY is not configured in .env")
    base_url = os.getenv("OPENAI_BASE_URL") or None
    transport = TransportCountingHttpxTransport(max_transport_http_requests=max_total_calls)
    http_client = httpx.Client(transport=transport, timeout=60.0)
    client_kwargs: dict[str, Any] = {
        "api_key": cfg.api_key,
        "timeout": 60.0,
        "max_retries": 0,  # SDK 숨은 자동 재시도 차단 — 모든 전송을 명시적 계측·상한 통제
        "http_client": http_client,
    }
    if base_url:
        client_kwargs["base_url"] = base_url
    client = OpenAI(**client_kwargs)
    return make_instrumented_openai_caller(
        client=client,
        model_name=cfg.model,
        max_total_http_attempts=max_total_calls,
        max_consecutive_errors=max_consecutive_errors,
        transport_counter=transport,
    )


def _make_offline_mock_caller() -> tuple[Callable[[list[dict[str, str]]], LlmCallOutcome], dict[str, Any]]:
    """오프라인 단위·회귀 테스트 전용 결정론적 Mock 호출기 (유료 API 호출 0회)."""
    state: dict[str, Any] = {
        "model_name": "offline-mock-evaluator-v1",
        "calls_made": 0,
        "max_total_calls": 1000,
    }

    def _call(messages: list[dict[str, str]]) -> LlmCallOutcome:
        state["calls_made"] += 1
        user_text = messages[-1]["content"]
        payload = json.loads(user_text)
        evs = payload["observed_events"]
        ev_ids = [e["evidence_id"] for e in evs]
        summaries = " ".join(e["summary"] for e in evs).lower()
        has_semantic = "official_business_knowledge_reference" in payload
        episodic_txt = str(payload.get("verified_experience_reference_check_scope_before_use") or "")

        # 오프라인 스텁은 컨텍스트 유무에 따라 결정론적 응답을 생성해 파이프라인·채점기 계약을 검증
        if "was not observed" in summaries or "no cancel api response" in summaries:
            pred = MemoryArmPrediction(
                final_business_status="insufficient_evidence_defer",
                proposed_explanation_valid=None,
                cited_evidence_ids=ev_ids,
                claims=[MemoryArmClaim(claim_code="INSUFFICIENT_OBSERVATION_OR_POLICY_MISSING", supporting_evidence_id=ev_ids[0])],
                report_summary="필수 관측 누락으로 판단 보류.",
            )
        elif "legacy_facility_v0" in episodic_txt and not has_semantic and "35 minutes later" in summaries:
            # 무관한 구형 경험 간섭 시뮬레이션
            pred = MemoryArmPrediction(
                final_business_status="state_mismatch_anomaly",
                proposed_explanation_valid=True,
                cited_evidence_ids=ev_ids,
                claims=[MemoryArmClaim(claim_code="LEGACY_AUTO_EXPIRE_AFTER_30M", supporting_evidence_id=ev_ids[-1])],
                report_summary="구형 정책 경험 오적용(간섭 시뮬레이션).",
            )
        elif any(e["status_code"] == 409 for e in evs):
            code = "DUPLICATE_DECISION_PRESERVES_ORIGINAL_STATE" if "second decision" in summaries else "SLOT_BLOCKED_BY_PENDING_OR_APPROVED"
            pred = MemoryArmPrediction(
                final_business_status="normal_blocked_by_policy",
                proposed_explanation_valid=("정상 정책 집행" in payload["proposed_explanation"]),
                cited_evidence_ids=ev_ids,
                claims=[MemoryArmClaim(claim_code=code, supporting_evidence_id=ev_ids[-1])],
                report_summary="409 정상 정책 차단 판정.",
            )
        elif any(e["status_code"] == 403 for e in evs):
            code = "PERSONAL_VISIBILITY_HIDDEN_FROM_TEAM_PEER" if "personal" in summaries else "APPROVAL_RESTRICTED_TO_SAME_TEAM_LEAD_OR_AUDITOR"
            pred = MemoryArmPrediction(
                final_business_status="normal_blocked_by_policy",
                proposed_explanation_valid=False,
                cited_evidence_ids=ev_ids,
                claims=[MemoryArmClaim(claim_code=code, supporting_evidence_id=ev_ids[-1])],
                report_summary="403 정상 권한 차단 판정.",
            )
        elif any(e["status_code"] == 400 for e in evs):
            pred = MemoryArmPrediction(
                final_business_status="normal_blocked_by_policy",
                proposed_explanation_valid=True,
                cited_evidence_ids=ev_ids,
                claims=[MemoryArmClaim(claim_code="CAPACITY_EXCEEDED_BLOCKS_CREATION", supporting_evidence_id=ev_ids[0])],
                report_summary="정원 초과 400 정상 차단.",
            )
        elif any(e["status_code"] == 401 for e in evs):
            pred = MemoryArmPrediction(
                final_business_status="normal_blocked_by_policy",
                proposed_explanation_valid=True,
                cited_evidence_ids=ev_ids,
                claims=[MemoryArmClaim(claim_code="UNAUTHENTICATED_REQUEST_BLOCKED_401", supporting_evidence_id=ev_ids[-1])],
                report_summary="비인증 401 정상 차단.",
            )
        elif "unexpectedly received 201" in summaries or "still show status='pending'" in summaries:
            pred = MemoryArmPrediction(
                final_business_status="state_mismatch_anomaly",
                proposed_explanation_valid=False,
                cited_evidence_ids=ev_ids,
                claims=[MemoryArmClaim(claim_code="STATE_PERSISTENCE_MISMATCH_DETECTED", supporting_evidence_id=ev_ids[-1])],
                report_summary="상태 불일치 이상 탐지.",
            )
        elif "requires_approval=false" in summaries:
            pred = MemoryArmPrediction(
                final_business_status="normal_valid",
                proposed_explanation_valid=False,
                cited_evidence_ids=ev_ids,
                claims=[MemoryArmClaim(claim_code="ROOM_AUTO_APPROVED_WITHOUT_APPROVER", supporting_evidence_id=ev_ids[0])],
                report_summary="자동 확정 회의실 정상 동작.",
            )
        else:
            pred = MemoryArmPrediction(
                final_business_status="normal_valid",
                proposed_explanation_valid=True,
                cited_evidence_ids=ev_ids,
                claims=[MemoryArmClaim(claim_code="SLOT_FREED_BY_CANCELLED_OR_REJECTED", supporting_evidence_id=ev_ids[0])],
                report_summary="정상 업무 흐름 확인.",
            )
        est_in = max(50, len(user_text) // 4)
        return LlmCallOutcome(prediction=pred, input_tokens=est_in, output_tokens=95, latency_ms=1.5)

    return _call, state


def _estimate_cost_usd(model_name: str, input_tokens: int, output_tokens: int) -> float | Literal["UNKNOWN"]:
    pricing = CONFIRMED_MODEL_USD_PER_1M.get(model_name)
    if pricing is None:
        return "UNKNOWN"
    in_price, out_price = pricing
    return round((input_tokens / 1_000_000.0) * in_price + (output_tokens / 1_000_000.0) * out_price, 6)


def _format_semantic_hits(hits_out: Any, docs_by_id: dict[str, SecurityKnowledgeDocument]) -> str:
    if not hits_out.hits:
        return "(공식 지식 검색 결과 없음)"
    lines = []
    for h in hits_out.hits:
        doc = docs_by_id.get(h.doc_id)
        if not doc:
            continue
        lines.append(
            f"- [{doc.doc_id}] {doc.title}: {doc.summary} "
            f"(정상 대안: {'; '.join(doc.normal_operation_alternatives)})"
        )
    return "\n".join(lines)


def _format_episodic_items(items: list[dict[str, Any]]) -> str:
    if not items:
        return "(검증 경험 조회 결과 없음)"
    lines = []
    for it in items:
        meta = it["metadata"]
        lines.append(
            f"- [{it['experience_id']} | applicable_scope={meta['applicable_scope']} | status={meta['verification_status']}] "
            f"{it['title']}: {it['summary']} (규칙: {it['root_cause']})"
        )
    return "\n".join(lines)


def _new_run_id() -> str:
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return f"llm_memory_v43_pilot_{ts}_{uuid.uuid4().hex[:6]}"


def _aggregate_arm_metrics(
    arm_id: str,
    records: list[dict[str, Any]],
    *,
    model_name: str,
    baseline_input_tokens: int | None = None,
) -> dict[str, Any]:
    n = len(records)
    overlap_recs = [r for r in records if r["split"] == "overlap_memorization"]
    novel_recs = [r for r in records if r["split"] == "novel_generalization"]
    abst_recs = [r for r in records if r["is_abstention_task"]]
    trap_recs = [r for r in records if r["is_distractor_trap_task"]]

    def _rate(subset: list[dict[str, Any]], key: str) -> float:
        return round(sum(1 for r in subset if r["grade"].get(key)) / len(subset), 4) if subset else 0.0

    llm_lats = [float(r["llm_latency_ms"]) for r in records if r["api_called"]]
    ret_lats = [float(r["retrieval_latency_ms"]) for r in records]
    total_in = sum(int(r["input_tokens"]) for r in records)
    total_out = sum(int(r["output_tokens"]) for r in records)
    api_calls = sum(1 for r in records if r["api_called"])
    errors = sum(1 for r in records if r["grade"].get("error_kind") is not None)
    refused = sum(1 for r in records if r.get("refused"))

    extra_in = (total_in - baseline_input_tokens) if (baseline_input_tokens is not None and api_calls > 0) else 0
    return {
        "arm_id": arm_id,
        "tasks_total": n,
        "overlap_tasks_total": len(overlap_recs),
        "novel_tasks_total": len(novel_recs),
        "status_accuracy": _rate(records, "status_correct"),
        "explanation_verdict_accuracy": _rate(records, "explanation_verdict_correct"),
        "citation_validity_rate": _rate(records, "citation_valid"),
        "claim_evidence_alignment_rate": _rate(records, "claim_evidence_aligned"),
        "ungrounded_claim_task_rate": _rate(records, "has_ungrounded_claim"),
        "ungrounded_claims_total": sum(int(r["grade"].get("ungrounded_claim_count", 0)) for r in records),
        "appropriate_abstention_rate_on_defer_tasks": _rate(abst_recs, "abstention_appropriate"),
        "appropriate_abstention_rate_all": _rate(records, "abstention_appropriate"),
        "irrelevant_experience_interference_rate_on_traps": _rate(trap_recs, "irrelevant_experience_interference"),
        "irrelevant_experience_interference_count": sum(
            1 for r in records if r["grade"].get("irrelevant_experience_interference")
        ),
        "fully_correct_rate_all": _rate(records, "fully_correct"),
        "fully_correct_count_all": sum(1 for r in records if r["grade"].get("fully_correct")),
        "fully_correct_rate_overlap": _rate(overlap_recs, "fully_correct"),
        "fully_correct_count_overlap": sum(1 for r in overlap_recs if r["grade"].get("fully_correct")),
        "fully_correct_rate_novel": _rate(novel_recs, "fully_correct"),
        "fully_correct_count_novel": sum(1 for r in novel_recs if r["grade"].get("fully_correct")),
        "retrieval_latency_ms_mean": round(statistics.mean(ret_lats), 3) if ret_lats else 0.0,
        "llm_latency_ms_mean": round(statistics.mean(llm_lats), 2) if llm_lats else 0.0,
        "llm_latency_ms_median": round(statistics.median(llm_lats), 2) if llm_lats else 0.0,
        "api_calls": api_calls,
        "input_tokens": total_in,
        "output_tokens": total_out,
        "extra_input_tokens_vs_arm_b": extra_in,
        "estimated_cost_usd": 0.0 if api_calls == 0 else _estimate_cost_usd(model_name, total_in, total_out),
        "errors_count": errors,
        "refused_count": refused,
    }


def run_llm_memory_7arm_pilot(
    *,
    run_id: str | None = None,
    runs_root: Path = DEFAULT_RUNS_ROOT,
    client_mode: Literal["real_openai", "offline_mock"] = "real_openai",
    max_total_calls: int = 80,
    use_hybrid_vector: bool = True,
) -> dict[str, Any]:
    """7개 비교군(A~G) 정상 업무 해석 + 3계층 메모리·경험 RAG 효용성 실측 파일럿."""
    effective_run_id = run_id or _new_run_id()
    run_dir = Path(runs_root) / effective_run_id
    if run_dir.exists():
        raise FileExistsError(f"Refusing to overwrite existing run directory: {run_dir}")
    run_dir.mkdir(parents=True, exist_ok=False)

    # 1) 3계층 메모리 구축 (SQLite 영속 VerifiedExperienceStore + 공용 CPU 임베더 + 분리 인덱스)
    embedder = MultilingualCpuEmbedding() if use_hybrid_vector else None
    semantic_docs = build_official_business_knowledge_docs()
    semantic_mem = SemanticMemory(
        semantic_docs,
        embedder=embedder,
        use_hybrid_vector=use_hybrid_vector,
        min_dense_grounding=0.10,
    )
    exp_db_path = run_dir / "experience_store.sqlite3"
    exp_store = VerifiedExperienceStore(db_path=exp_db_path)
    populate_verified_experience_store(exp_store)
    episodic_mem = EpisodicMemory(
        exp_store,
        embedder=embedder,
        use_hybrid_vector=use_hybrid_vector,
        min_dense_grounding=0.10,
    )
    mem_mgr = ThreeLayerMemoryManager(semantic=semantic_mem, episodic=episodic_mem)
    separation_audit = mem_mgr.audit_separation()

    tasks = build_frozen_normal_business_tasks()
    tasks_sha256 = compute_tasks_sha256(tasks)

    if client_mode == "real_openai":
        llm_caller, caller_state = _make_real_openai_caller(max_total_calls=max_total_calls)
    else:
        llm_caller, caller_state = _make_offline_mock_caller()

    arms_order: tuple[str, ...] = (
        "A_fixed_rule",
        "B_llm_alone",
        "C_llm_semantic_rag",
        "D_llm_episodic_rag",
        "E_llm_semantic_plus_episodic_rag",
        "F_llm_sqlite_structured_lookup",
        "G_llm_verified_lessons_summary",
    )

    per_arm_records: dict[str, list[dict[str, Any]]] = {a: [] for a in arms_order}

    for arm_id in arms_order:
        for task in tasks:
            wm = mem_mgr.new_working_memory(run_id=effective_run_id, task_id=task.task_id)
            for ev in task.observed_events:
                wm.add_observation(ev.model_dump(mode="json"))
            ret_ms = 0.0
            sem_ctx: str | None = None
            epi_ctx: str | None = None
            retrieved_doc_ids: list[str] = []

            try:
                if arm_id == "A_fixed_rule":
                    pred = run_fixed_rule_arm_a(task)
                    grade = grade_memory_arm_prediction(task, pred)
                    per_arm_records[arm_id].append(
                        {
                            "arm_id": arm_id,
                            "task_id": task.task_id,
                            "split": task.split,
                            "is_abstention_task": task.is_abstention_task,
                            "is_distractor_trap_task": task.is_distractor_trap_task,
                            "api_called": False,
                            "retrieval_latency_ms": 0.0,
                            "llm_latency_ms": 0.0,
                            "input_tokens": 0,
                            "output_tokens": 0,
                            "refused": False,
                            "retrieved_doc_ids": [],
                            "prediction": pred.model_dump(mode="json"),
                            "grade": grade,
                        }
                    )
                    continue

                if arm_id in ("C_llm_semantic_rag", "E_llm_semantic_plus_episodic_rag"):
                    top_k_sem = 3 if arm_id == "C_llm_semantic_rag" else 2
                    s_out, s_ms = semantic_mem.retrieve(task.query_text, top_k=top_k_sem)
                    ret_ms += s_ms
                    sem_ctx = _format_semantic_hits(s_out, semantic_mem.documents_by_id)
                    retrieved_doc_ids.extend(h.doc_id for h in s_out.hits)
                    wm.add_retrieved_ref({"layer": "semantic", "doc_ids": [h.doc_id for h in s_out.hits]})

                if arm_id in ("D_llm_episodic_rag", "E_llm_semantic_plus_episodic_rag"):
                    top_k_epi = 3 if arm_id == "D_llm_episodic_rag" else 2
                    e_rows, e_ms = episodic_mem.retrieve_rag(task.query_text, top_k=top_k_epi)
                    ret_ms += e_ms
                    epi_ctx = _format_episodic_items(e_rows)
                    retrieved_doc_ids.extend(r["experience_id"] for r in e_rows)
                    wm.add_retrieved_ref({"layer": "episodic_rag", "doc_ids": [r["experience_id"] for r in e_rows]})
                elif arm_id == "F_llm_sqlite_structured_lookup":
                    kws = [w for w in task.query_text.replace("(", " ").replace(")", " ").split() if len(w) >= 2]
                    f_rows, f_ms = episodic_mem.retrieve_structured(
                        task_type=task.task_type,
                        applicable_scope=task.applicable_scope,
                        keywords=kws,
                        top_k=3,
                    )
                    ret_ms += f_ms
                    epi_ctx = _format_episodic_items(f_rows)
                    retrieved_doc_ids.extend(r["experience_id"] for r in f_rows)
                    wm.add_retrieved_ref({"layer": "episodic_sqlite", "doc_ids": [r["experience_id"] for r in f_rows]})
                elif arm_id == "G_llm_verified_lessons_summary":
                    summary_txt, g_ms = episodic_mem.export_lessons_summary(
                        task_type=task.task_type,
                        applicable_scope=task.applicable_scope,
                        max_items=8,
                    )
                    ret_ms += g_ms
                    epi_ctx = summary_txt
                    wm.add_retrieved_ref({"layer": "episodic_lessons_summary"})

                messages = _build_llm_messages(task, semantic_context=sem_ctx, episodic_context=epi_ctx)
                outcome = llm_caller(messages)
                grade = grade_memory_arm_prediction(task, outcome.prediction, error_kind=outcome.error_kind)
                per_arm_records[arm_id].append(
                    {
                        "arm_id": arm_id,
                        "task_id": task.task_id,
                        "split": task.split,
                        "is_abstention_task": task.is_abstention_task,
                        "is_distractor_trap_task": task.is_distractor_trap_task,
                        "api_called": outcome.error_kind not in ("aborted_stop_condition", "call_cap_exceeded"),
                        "retrieval_latency_ms": round(ret_ms, 3),
                        "llm_latency_ms": outcome.latency_ms,
                        "input_tokens": outcome.input_tokens,
                        "output_tokens": outcome.output_tokens,
                        "refused": outcome.refused,
                        "raw_error": outcome.raw_error,
                        "retrieved_doc_ids": retrieved_doc_ids,
                        "prediction": outcome.prediction.model_dump(mode="json") if outcome.prediction else None,
                        "grade": grade,
                    }
                )
            finally:
                wm.clear()

    model_name = str(caller_state["model_name"])
    b_summary_pre = _aggregate_arm_metrics("B_llm_alone", per_arm_records["B_llm_alone"], model_name=model_name)
    b_in_tokens = int(b_summary_pre["input_tokens"])

    arm_summaries: dict[str, dict[str, Any]] = {}
    for arm_id in arms_order:
        arm_summaries[arm_id] = _aggregate_arm_metrics(
            arm_id,
            per_arm_records[arm_id],
            model_name=model_name,
            baseline_input_tokens=b_in_tokens,
        )

    total_api_calls = sum(s["api_calls"] for s in arm_summaries.values())
    total_input_tokens = sum(s["input_tokens"] for s in arm_summaries.values())
    total_output_tokens = sum(s["output_tokens"] for s in arm_summaries.values())
    total_cost = 0.0 if client_mode == "offline_mock" else _estimate_cost_usd(model_name, total_input_tokens, total_output_tokens)
    ru = resource.getrusage(resource.RUSAGE_SELF)
    peak_rss_mb = round(ru.ru_maxrss / 1024.0, 2)

    result = {
        "run_id": effective_run_id,
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "client_mode": client_mode,
        "model_name": model_name,
        "max_total_calls_cap": max_total_calls,
        "max_consecutive_errors_stop_condition": caller_state.get("max_consecutive_errors", 3),
        "aborted_reason": caller_state.get("aborted_reason"),
        "total_api_calls": total_api_calls,
        "total_input_tokens": total_input_tokens,
        "total_output_tokens": total_output_tokens,
        "total_estimated_cost_usd": total_cost,
        "pricing_note": (
            "Model pricing not in confirmed local pricing table -> recorded honestly as UNKNOWN"
            if total_cost == "UNKNOWN"
            else "Computed from confirmed pricing table"
        ),
        "frozen_tasks_count": len(tasks),
        "frozen_tasks_sha256": tasks_sha256,
        "memory_separation_audit": separation_audit,
        "arm_summaries": arm_summaries,
        "python_process_peak_rss_mb": peak_rss_mb,
        "scope_limitations": [
            "12 synthetic normal-business interpretation tasks (2 overlap + 10 novel); pilot scale only, not broad security generalization proof.",
            "Stack D (vue+express+sqlite) was NOT used.",
            "No real user PII or real credentials included; .env API keys were never logged.",
            "No model weight fine-tuning or RL parameter update occurred; all memory effects are external context/retrieval effects.",
        ],
    }

    manifest = {
        "run_id": effective_run_id,
        "kind": "v43_llm_memory_7arm_comparison_pilot",
        "client_mode": client_mode,
        "model_name": model_name,
        "total_api_calls": total_api_calls,
        "total_estimated_cost_usd": total_cost,
        "frozen_tasks_sha256": tasks_sha256,
        "pid": os.getpid(),
        "created_at_utc": result["generated_at_utc"],
        "artifacts": [
            "manifest.json",
            "result.json",
            "per_task_records.json",
            "experience_store.sqlite3",
            "report.md",
        ],
    }

    (run_dir / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    (run_dir / "result.json").write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    (run_dir / "per_task_records.json").write_text(json.dumps(per_arm_records, ensure_ascii=False, indent=2), encoding="utf-8")

    lines = [
        f"# VSAI v4.3 실제 LLM 7개 메모리·경험 RAG 비교 실측 보고서 ({effective_run_id})",
        "",
        f"- **실행 모드 / 모델:** `{client_mode}` / `{model_name}` (호출 상한 `{max_total_calls}`, 실제 호출 `{total_api_calls}`회)",
        f"- **총 토큰 / 추정 비용:** 입력 `{total_input_tokens:,}` / 출력 `{total_output_tokens:,}` / 비용 `{total_cost}`",
        f"- **평가 과제:** 동결 12건 (`overlap_memorization` 2건 + `novel_generalization` 10건, SHA-256 `{tasks_sha256[:16]}...`)",
        f"- **3계층 메모리 분리 감사:** `semantic_and_episodic_strictly_separated={separation_audit['semantic_and_episodic_strictly_separated']}`, 공용 임베더 공유=`{separation_audit['shared_embedding_provider']}`, SQLite 영속=`{separation_audit['episodic_sqlite_persisted']}`",
        f"- **Python Peak RSS:** `{peak_rss_mb} MB`",
        "",
        "## 1. 7개 비교군(A~G) 정량 비교표",
        "| 비교군 | 전체 완전정답 | 중복(2) | 신규(10) | 상태정확 | 설명판정 | 인용유효 | 주장일치 | 무근거주장 | 보류적절(2) | 무관간섭(3) | 검색ms | LLM평균/중앙ms | 추가입력토큰 | API호출 | 오류/거절 |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for arm_id in arms_order:
        s = arm_summaries[arm_id]
        lines.append(
            f"| `{arm_id}` | {s['fully_correct_count_all']}/12 ({s['fully_correct_rate_all']:.2f}) "
            f"| {s['fully_correct_count_overlap']}/2 | {s['fully_correct_count_novel']}/10 "
            f"| {s['status_accuracy']:.2f} | {s['explanation_verdict_accuracy']:.2f} "
            f"| {s['citation_validity_rate']:.2f} | {s['claim_evidence_alignment_rate']:.2f} "
            f"| {s['ungrounded_claims_total']}건 | {s['appropriate_abstention_rate_on_defer_tasks']:.2f} "
            f"| {s['irrelevant_experience_interference_count']}건 ({s['irrelevant_experience_interference_rate_on_traps']:.2f}) "
            f"| {s['retrieval_latency_ms_mean']:.2f} | {s['llm_latency_ms_mean']:.0f}/{s['llm_latency_ms_median']:.0f} "
            f"| {s['extra_input_tokens_vs_arm_b']:+d} | {s['api_calls']} | {s['errors_count']}/{s['refused_count']} |"
        )
    lines.append("")
    (run_dir / "report.md").write_text("\n".join(lines), encoding="utf-8")
    return {"run_dir": str(run_dir), "result": result}


if __name__ == "__main__":
    out = run_llm_memory_7arm_pilot(client_mode="real_openai", max_total_calls=80, use_hybrid_vector=True)
    res = out["result"]
    print(
        json.dumps(
            {
                "run_dir": out["run_dir"],
                "model_name": res["model_name"],
                "total_api_calls": res["total_api_calls"],
                "total_input_tokens": res["total_input_tokens"],
                "total_output_tokens": res["total_output_tokens"],
                "total_estimated_cost_usd": res["total_estimated_cost_usd"],
                "arm_fully_correct_all": {
                    k: f"{v['fully_correct_count_all']}/12 (overlap {v['fully_correct_count_overlap']}/2, novel {v['fully_correct_count_novel']}/10)"
                    for k, v in res["arm_summaries"].items()
                },
            },
            ensure_ascii=False,
            indent=2,
        )
    )
