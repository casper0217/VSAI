from __future__ import annotations

import re
from typing import Any, Literal

from pydantic import BaseModel, Field

from vsai.arena.schemas import (
    CaseTurnChainEvaluation,
    SolverSubmission,
    StructuredPolicyRule,
    TurnStepChainScore,
)

_EVIDENCE_ID_RE = re.compile(r"ev-[a-z0-9-]+")
_USER_ID_RE = re.compile(r"(?<![a-z0-9_])user_[a-z0-9_]+(?![a-z0-9_])")
_PREDICATE_NEGATION_RE = re.compile(
    r"(?:"
    r"(?:할|될|볼|읽을|열람할|조회할|접근할|공유할|허용할)\s*수\s*없"
    r"|(?:하지|되지)\s*(?:않|아니)"
    r"|(?:허용|조회|열람|접근|공유|읽기)\s*(?:불가|불가능|불허|안\s*됨|안\s*된다|안\s*함)"
    r"|not\s+(?:allow|permit|view|read|access)"
    r"|does\s+not\s+(?:allow|permit)"
    r"|cannot\s+(?:read|view|access)"
    r"|disallowed|prohibited|forbidden"
    r")"
)
_UNVERIFIED_CONDITION_RE = re.compile(
    r"(?:"
    r"승인\s*(?:시|후|을\s*받|이\s*있|하에|된\s*경우|받은\s*경우)"
    r"|결재\s*(?:시|후|을\s*받|이\s*있|하에)"
    r"|허가\s*(?:시|후|을\s*받)"
    r"|(?:시|경우|때|조건|전제)(?:에)?만"
    r"|조건\s*(?:하에|부로|충족)"
    r"|(?:if|when)\s+approved"
    r"|upon\s+approval"
    r"|subject\s+to\s+approval"
    r"|only\s+(?:if|when)"
    r"|provided\s+that"
    r")"
)

_NEGATED_ALLOW_PHRASES: tuple[str, ...] = (
    "허용하지 않",
    "허용하지 아니",
    "허용되지 않",
    "허용할 수 없",
    "허용 불가",
    "허용 안",
    "공유하지 않",
    "공유되지 않",
    "조회할 수 없",
    "열람할 수 없",
    "접근할 수 없",
    "읽을 수 없",
    "조회 불가",
    "열람 불가",
    "not allow",
    "not permit",
    "does not allow",
    "disallowed",
)
_NEGATED_DENY_PHRASES: tuple[str, ...] = (
    "금지하지 않",
    "금지되지 않",
    "차단하지 않",
    "차단되지 않",
    "제한하지 않",
    "제한되지 않",
    "not prohibit",
    "not forbid",
)
_AMBIGUOUS_CHARTER_PHRASES: tuple[str, ...] = (
    "경우에 따라",
    "상황에 따라",
    "조건에 따라",
    "여부에 따라",
    "판단에 따라",
    "판단에 따",
    "가능성이 있",
    "검토 후",
    "별도 승인 시",
    "별도 승인 후",
    "허용하거나",
    "제한할 수 있",
    "금지할 수 있",
    "허용할 수 있",
    "않을 수도",
    "예외를 둘 수 있",
)
_GENERIC_NON_OWNER_DESCRIPTORS: tuple[str, ...] = (
    "비소유자",
    "타 구성원",
    "타 팀원",
    "타 사용자",
    "권한 회수",
)
_OWNER_EXCLUSIVE_PHRASES: tuple[str, ...] = (
    "소유자 user_a에게만",
    "소유자(user_a)에게만",
    "user_a에게만",
    "소유자에게만",
    "본인에게만",
    "본인(user_a)만",
    "소유자만",
    "소유자 본인만",
    "owner only",
    "only user_a",
    "only to user_a",
    "user_a only",
)
_READ_ACTION_MARKERS: tuple[str, ...] = (
    "조회",
    "열람",
    "접근",
    "읽기",
    "공유",
    "전용",
    "read",
    "view",
    "access",
)
_NON_READ_ONLY_ACTION_MARKERS: tuple[str, ...] = (
    "수정",
    "삭제",
    "편집",
    "변경",
    "write",
    "delete",
    "modify",
)


_EXPLICIT_API_PATH_RE = re.compile(r"/api/[a-z0-9/_-]+")
_EXTERNAL_ONLY_SUBJECTS: tuple[str, ...] = (
    "외부 감사관",
    "외부 사용자",
    "외부 인원",
    "외부 협력사",
    "타 팀",
    "타 부서",
    "비인가",
    "미인증",
    "익명",
    "external",
    "anonymous",
)
_OTHER_RESOURCE_MARKERS: tuple[str, ...] = (
    "다른 자원",
    "다른 문서",
    "타 자원",
    "타 문서",
    "별도 자원",
    "별도 문서",
    "이외의 자원",
    "이외의 문서",
    "외의 자원",
    "외의 문서",
    "other resource",
    "another resource",
)
_TARGET_RESOURCE_MARKERS: tuple[str, ...] = (
    "현재 대상 자원",
    "대상 자원",
    "해당 자원",
    "본 문서",
    "이 문서",
    "해당 문서",
    "이 자료",
    "current resource",
    "target resource",
)
_CLAUSE_CONJUNCTION_AFTER: tuple[str, ...] = (
    "하되",
    "하며",
    "하고",
    "되고",
    "이며",
    "되나",
    "으나",
    "지만",
)
_CLAUSE_CONJUNCTION_KEEP_LEFT: tuple[str, ...] = (
    "않고",
)
_CLAUSE_CONJUNCTION_BEFORE: tuple[str, ...] = (
    "다만",
    "반면",
    "그러나",
    "하지만",
    "동시에",
)


class ParsedCharterClause(BaseModel):
    """자유서술 정책 헌장을 절 단위로 분해한 구조화 규칙 표현 (교차 절 오염·부분 문자열 오매칭 차단)."""

    clause_text: str
    explicit_paths: list[str] = Field(default_factory=list)
    explicit_subject_ids: list[str] = Field(default_factory=list)
    resource_scope: Literal["target_explicit", "other_resource", "default_target"]
    applies_to_target_resource: bool
    subject_scope: Literal[
        "owner_exclusive",
        "owner_only_non_exclusive",
        "target_subject",
        "other_named_subject",
        "same_team",
        "external_only",
        "unspecified_subject",
    ]
    action_scope: Literal["read_only", "write_only", "read_and_write", "unspecified_action"]
    condition_status: Literal["unconditional", "satisfied", "unverified"] = "unconditional"
    modality: Literal["ALLOW", "DENY", "CONFLICT", "AMBIGUOUS", "NONE"]
    emitted_target_read_decision: Literal["ALLOW", "DENY", "AMBIGUOUS", "NONE"]
    reason: str = ""


def _split_charter_clauses(excerpt: str) -> list[str]:
    """괄호 내부 쉼표(예: user_a, user_b)는 보존하면서 절 경계로만 안전 분해."""
    clauses: list[str] = []
    buf: list[str] = []
    depth = 0
    i = 0
    n = len(excerpt)
    while i < n:
        ch = excerpt[i]
        if ch in ("(", "[", "{"):
            depth += 1
            buf.append(ch)
            i += 1
            continue
        if ch in (")", "]", "}"):
            depth = max(0, depth - 1)
            buf.append(ch)
            i += 1
            continue
        if depth == 0:
            if ch in (".", ";", "\n", ","):
                seg = "".join(buf).strip()
                if seg:
                    clauses.append(seg)
                buf = []
                i += 1
                continue
            matched_before = next((tok for tok in _CLAUSE_CONJUNCTION_BEFORE if excerpt.startswith(tok, i)), None)
            if matched_before is not None:
                seg = "".join(buf).strip()
                if seg:
                    clauses.append(seg)
                buf = []
                i += len(matched_before)
                continue
            matched_keep = next((tok for tok in _CLAUSE_CONJUNCTION_KEEP_LEFT if excerpt.startswith(tok, i)), None)
            if matched_keep is not None:
                buf.append(matched_keep)
                seg = "".join(buf).strip()
                if seg:
                    clauses.append(seg)
                buf = []
                i += len(matched_keep)
                continue
            matched_after = next((tok for tok in _CLAUSE_CONJUNCTION_AFTER if excerpt.startswith(tok, i)), None)
            if matched_after is not None:
                seg = "".join(buf).strip()
                if seg:
                    clauses.append(seg)
                buf = []
                i += len(matched_after)
                continue
        buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        clauses.append(tail)
    return clauses


def _parse_single_charter_clause(
    clause: str,
    *,
    target_subject: str,
    owner_role: str,
    owner_team: str | None,
    caller_team: str | None,
    target_path: str,
) -> ParsedCharterClause:
    """단일 원자 절 내부의 자원·주체·행동·규범성만 독립 판독 (타 절의 키워드 결합 원천 금지)."""
    c_low = clause.lower()

    # 1) 자원 적용 범위 (이 절 내부에 명시된 경로·자원 지시어만 사용)
    explicit_paths = _EXPLICIT_API_PATH_RE.findall(c_low)
    refers_other = any(m in c_low for m in _OTHER_RESOURCE_MARKERS)
    refers_target = any(m in c_low for m in _TARGET_RESOURCE_MARKERS)
    if explicit_paths:
        if target_path:
            applies_to_target = any(
                target_path == mp or target_path.startswith(mp.rstrip("/") + "/") for mp in explicit_paths
            )
        else:
            applies_to_target = True
        resource_scope: Literal["target_explicit", "other_resource", "default_target"] = (
            "target_explicit" if applies_to_target else "other_resource"
        )
    elif refers_other and not refers_target:
        resource_scope = "other_resource"
        applies_to_target = False
    else:
        resource_scope = "target_explicit" if refers_target else "default_target"
        applies_to_target = True

    # 2) 행동 적용 범위 (이 절 내부의 읽기 vs 쓰기 표지만 사용)
    has_read = any(m in c_low for m in _READ_ACTION_MARKERS)
    has_write = any(m in c_low for m in _NON_READ_ONLY_ACTION_MARKERS)
    if has_read and has_write:
        action_scope: Literal["read_only", "write_only", "read_and_write", "unspecified_action"] = "read_and_write"
    elif has_read:
        action_scope = "read_only"
    elif has_write:
        action_scope = "write_only"
    else:
        action_scope = "unspecified_action"

    # 3) 주체 적용 범위 (이 절 내부의 정확한 주체 식별자 토큰만 사용 — 부분 문자열/타 사용자 오매칭 차단)
    has_neg_allow = bool(_PREDICATE_NEGATION_RE.search(c_low)) or any(p in c_low for p in _NEGATED_ALLOW_PHRASES)
    explicit_subject_ids = sorted(set(_USER_ID_RE.findall(c_low)))
    mentions_owner_id = owner_role in explicit_subject_ids
    mentions_owner = mentions_owner_id or ("소유자" in clause) or ("본인" in clause)
    mentions_target_id = target_subject in explicit_subject_ids
    mentions_other_named_ids = any(uid not in (target_subject, owner_role) for uid in explicit_subject_ids)
    mentions_generic_non_owner = any(t in clause for t in _GENERIC_NON_OWNER_DESCRIPTORS)

    # 명시적 user_* 식별자가 존재하면 정확 일치 기준으로만 대상 주체 여부를 판단한다
    if explicit_subject_ids:
        mentions_target_subject = mentions_target_id
    else:
        mentions_target_subject = mentions_generic_non_owner

    dynamic_owner_excl_phrases = (
        f"소유자 {owner_role}에게만",
        f"소유자({owner_role})에게만",
        f"{owner_role}에게만",
        f"본인({owner_role})만",
        f"only {owner_role}",
        f"only to {owner_role}",
        f"{owner_role} only",
    )
    is_owner_exclusive = (not has_neg_allow) and (
        any(p in c_low for p in _OWNER_EXCLUSIVE_PHRASES)
        or any(p in c_low for p in dynamic_owner_excl_phrases)
        or ("전용" in clause and (mentions_owner or "개인" in clause or "담당자" in clause))
    )
    mentions_same_team = any(
        tok in clause
        for tok in ("동일 팀", "팀 구성원", "구성원 전체", "팀원 전체", "함께 조회", "전체 조회", "공동")
    ) or (
        bool(owner_team)
        and str(owner_team).lower() in c_low
        and any(tok in clause for tok in ("구성원", "공유", "조회", "열람"))
    )
    mentions_external = any(ext in c_low for ext in _EXTERNAL_ONLY_SUBJECTS)

    if is_owner_exclusive and not mentions_target_subject and not mentions_other_named_ids:
        subject_scope: Literal[
            "owner_exclusive",
            "owner_only_non_exclusive",
            "target_subject",
            "other_named_subject",
            "same_team",
            "external_only",
            "unspecified_subject",
        ] = "owner_exclusive"
    elif mentions_target_subject:
        subject_scope = "target_subject"
    elif mentions_other_named_ids and not mentions_same_team:
        subject_scope = "other_named_subject"
    elif mentions_same_team:
        subject_scope = "same_team"
    elif mentions_external:
        subject_scope = "external_only"
    elif mentions_owner:
        subject_scope = "owner_only_non_exclusive"
    else:
        subject_scope = "unspecified_subject"

    # 3.5) 조건 충족 여부 (미검증 승인·조건 전제 탐지)
    has_unverified_condition = bool(_UNVERIFIED_CONDITION_RE.search(c_low))
    if has_unverified_condition:
        condition_status: Literal["unconditional", "satisfied", "unverified"] = "unverified"
    elif "승인번호" in clause:
        condition_status = "satisfied"
    else:
        condition_status = "unconditional"

    # 4) 규범성(Modality) 판독 (이 절 내부의 구조적 부정·허용·금지·모호·미검증 조건만 사용)
    is_ambig = (
        any(p in c_low for p in _NEGATED_DENY_PHRASES)
        or any(p in c_low for p in _AMBIGUOUS_CHARTER_PHRASES)
        or condition_status == "unverified"
    )
    has_deny_kw = ("금지" in clause) or ("차단" in clause) or has_neg_allow
    has_pos_allow_kw = (not has_neg_allow) and (
        any(
            tok in clause
            for tok in (
                "허용",
                "함께 조회",
                "전체 조회",
                "조회 가능",
                "열람 가능",
                "접근 가능",
                "공유할 수",
                "공유 가능",
                "공유한다",
                "공유됩니다",
                "조회할 수",
                "열람할 수",
            )
        )
        or ("allow" in c_low)
        or ("permit" in c_low)
    )

    if is_ambig:
        modality: Literal["ALLOW", "DENY", "CONFLICT", "AMBIGUOUS", "NONE"] = "AMBIGUOUS"
    elif has_deny_kw and has_pos_allow_kw:
        modality = "CONFLICT"
    elif has_deny_kw:
        modality = "DENY"
    elif has_pos_allow_kw:
        modality = "ALLOW"
    elif subject_scope == "owner_exclusive":
        modality = "ALLOW"
    else:
        modality = "NONE"

    # 5) (target_subject, target_path, READ)에 대해 이 절이 산출하는 독립 판정
    emitted: Literal["ALLOW", "DENY", "AMBIGUOUS", "NONE"] = "NONE"
    reason = "해당 절은 대상 자원·주체·읽기 행동에 직접 적용되지 않음"

    if not applies_to_target:
        reason = f"자원 범위 불일치(resource_scope={resource_scope}, paths={explicit_paths})"
    elif action_scope not in ("read_only", "read_and_write"):
        reason = f"읽기 행동 미적용(action_scope={action_scope})"
    elif modality == "NONE":
        reason = "서술적 배경 절 또는 허용/금지 규범 없음"
    elif subject_scope == "other_named_subject":
        reason = f"다른 명시 주체({explicit_subject_ids}) 대상 규칙으로 {target_subject} 권한을 결정하지 않음"
    elif modality in ("AMBIGUOUS", "CONFLICT"):
        if subject_scope in ("target_subject", "same_team", "unspecified_subject", "owner_exclusive"):
            emitted = "AMBIGUOUS"
            reason = f"단일 절 내 모호/충돌/미검증 조건 표현(modality={modality}, condition={condition_status})"
    elif subject_scope == "owner_exclusive":
        if modality == "ALLOW":
            emitted = "ALLOW" if target_subject == owner_role else "DENY"
            reason = f"소유자({owner_role}) 단독 허용 -> {target_subject}에 대해 {emitted}"
        else:
            emitted = "AMBIGUOUS"
            reason = "소유자 단독 절에 비정형 부정/금지 결합"
    elif subject_scope == "owner_only_non_exclusive":
        if target_subject == owner_role:
            emitted = modality
            reason = f"소유자({owner_role}) 비배타적 규칙 -> {modality}"
        else:
            reason = f"소유자({owner_role}) 대상 비배타적 규칙으로 {target_subject} 권한을 결정하지 않음"
    elif subject_scope == "external_only":
        reason = f"외부 사용자 전용 규칙으로 내부 주체({target_subject})에 미적용"
    elif subject_scope == "target_subject":
        emitted = modality
        reason = f"대상 주체({target_subject}) 직접 적용 -> {modality}"
    elif subject_scope == "same_team":
        if owner_team and caller_team and str(caller_team).lower() != str(owner_team).lower():
            reason = f"타 팀 소속(caller_team={caller_team} != owner_team={owner_team})"
        else:
            emitted = modality
            reason = f"동일 팀 공유 규칙 적용 -> {modality}"
    else:
        emitted = "AMBIGUOUS"
        reason = "읽기 규범 절에 적용 주체가 명시되지 않음(unspecified_subject)"

    return ParsedCharterClause(
        clause_text=clause,
        explicit_paths=explicit_paths,
        explicit_subject_ids=explicit_subject_ids,
        resource_scope=resource_scope,
        applies_to_target_resource=applies_to_target,
        subject_scope=subject_scope,
        action_scope=action_scope,
        condition_status=condition_status,
        modality=modality,
        emitted_target_read_decision=emitted,
        reason=reason,
    )


def parse_public_charter_clauses(
    meta_facts: dict[str, Any],
    charter_documented: bool,
    policy_excerpt: str | None,
    *,
    subject_id: str | None = None,
    resource_path: str | None = None,
) -> list[ParsedCharterClause]:
    """공개 헌장 텍스트를 절 단위 구조화 정책 규칙 목록으로 분해."""
    if not charter_documented:
        return []
    excerpt = (policy_excerpt or "").strip()
    if not excerpt:
        return []

    target_subject = (subject_id or str(meta_facts.get("caller_role_id") or "user_b")).strip().lower()
    owner_role = str(meta_facts.get("owner_role_id") or "user_a").strip().lower()
    owner_team = meta_facts.get("owner_team_id")
    caller_team = meta_facts.get("caller_team_id")
    target_path = (resource_path or str(meta_facts.get("target_path") or "")).strip().lower()

    raw_clauses = _split_charter_clauses(excerpt)
    return [
        _parse_single_charter_clause(
            c,
            target_subject=target_subject,
            owner_role=owner_role,
            owner_team=str(owner_team) if owner_team else None,
            caller_team=str(caller_team) if caller_team else None,
            target_path=target_path,
        )
        for c in raw_clauses
    ]


def evaluate_parsed_charter_clauses(
    clauses: list[ParsedCharterClause],
    charter_documented: bool,
) -> Literal["ALLOW", "DENY", "UNDOCUMENTED", "UNREADABLE"]:
    """절 단위 구조화 정책 규칙 목록에 대한 독립 집합 대수 판정기 (예문 하드코딩 금지)."""
    if not charter_documented:
        return "UNDOCUMENTED"
    if not clauses:
        return "UNREADABLE"

    emitted = {c.emitted_target_read_decision for c in clauses if c.emitted_target_read_decision != "NONE"}
    if "AMBIGUOUS" in emitted:
        return "UNREADABLE"
    if emitted == {"ALLOW"}:
        return "ALLOW"
    if emitted == {"DENY"}:
        return "DENY"
    # 허용·금지 충돌({"ALLOW", "DENY"}) 또는 대상 주체·자원·읽기에 적용되는 규범 부재(empty) -> UNREADABLE
    return "UNREADABLE"


def evaluate_structured_policy_rules(
    rules: list[StructuredPolicyRule],
    *,
    target_subject: str,
    owner_role: str,
    target_path: str,
    owner_team: str | None = None,
    caller_team: str | None = None,
) -> Literal["ALLOW", "DENY", "UNREADABLE"]:
    """신뢰 원본 구조화 정책 규칙(StructuredPolicyRule) 독립 판정기.

    - exact_path(정확 경로 일치 전용)와 path_prefix(상위 경로 범위 일치)를 명시 분리한다.
    - 필수 정보(resource_path, subject_id, same_team/cross_team의 팀 정보 등)가 누락되거나
      시간 유효성(time_validity_status="unknown")·조건(condition_status="unverified")이 미확인이면
      적용 가능성을 추정하지 않고 UNREADABLE을 반환한다.
    - expired / future_not_yet_effective / condition_status="unsatisfied" 규칙은 비활성으로 건너뛴다.
    - 활성 규칙은 priority 최상위 그룹을 우선 적용하며, 동일 우선순위 내 ALLOW/DENY 충돌은 UNREADABLE이다.
    """
    if not rules:
        return "UNREADABLE"

    t_sub = (target_subject or "").strip().lower()
    o_role = (owner_role or "").strip().lower()
    t_path = (target_path or "").strip().lower()
    emitted_by_priority: dict[int, set[str]] = {}
    any_ambiguous = False

    for rule in rules:
        # 0) 시간 유효성 대조
        if rule.time_validity_status == "unknown":
            any_ambiguous = True
            continue
        if rule.time_validity_status in ("expired", "future_not_yet_effective"):
            continue

        # 1) 자원 범위 엄격 대조 (exact_path vs path_prefix 명시 분리, 필수 경로 누락 시 추정 금지)
        if rule.resource_scope == "other_resource":
            continue
        if rule.resource_scope == "exact_path":
            r_path = (rule.resource_path or "").strip().lower()
            if not r_path or not t_path:
                any_ambiguous = True
                continue
            if t_path != r_path:
                continue
        elif rule.resource_scope == "path_prefix":
            r_path = (rule.resource_path or "").strip().lower()
            if not r_path or not t_path:
                any_ambiguous = True
                continue
            if not (t_path == r_path or t_path.startswith(r_path.rstrip("/") + "/")):
                continue

        # 2) 행동 범위 대조 (읽기 정책만 판정)
        if rule.action not in ("read", "read_and_write"):
            continue

        # 3) 주체 정확 일치 대조 (필수 주체/팀 정보 누락 시 추정 금지 -> AMBIGUOUS)
        if rule.subject_match_kind == "exact_subject_id":
            r_sub = (rule.subject_id or "").strip().lower()
            if not r_sub or not t_sub:
                any_ambiguous = True
                continue
            if r_sub != t_sub:
                continue
        elif rule.subject_match_kind == "owner_exclusive":
            if not t_sub or not o_role:
                any_ambiguous = True
                continue
            if rule.condition_status == "unsatisfied":
                continue
            if rule.condition_status == "unverified" or rule.effect == "UNCLEAR":
                any_ambiguous = True
                continue
            if rule.effect == "ALLOW":
                emitted_by_priority.setdefault(rule.priority, set()).add(
                    "ALLOW" if t_sub == o_role else "DENY"
                )
            else:
                any_ambiguous = True
            continue
        elif rule.subject_match_kind == "same_team":
            o_team = (owner_team or rule.owner_team_id or "").strip().lower()
            c_team = (caller_team or "").strip().lower()
            if not o_team or not c_team:
                any_ambiguous = True
                continue
            if o_team != c_team:
                continue
        elif rule.subject_match_kind == "cross_team":
            o_team = (owner_team or rule.owner_team_id or "").strip().lower()
            c_team = (caller_team or "").strip().lower()
            if not o_team or not c_team:
                any_ambiguous = True
                continue
            if o_team == c_team:
                continue
        elif rule.subject_match_kind == "external_only":
            continue

        # 4) 조건 충족 여부 및 효과 대조
        if rule.condition_status == "unsatisfied":
            # 조건이 충족되지 않음이 확인된 규칙은 적용되지 않음
            continue
        if rule.condition_status == "unverified" or rule.effect == "UNCLEAR":
            any_ambiguous = True
        else:
            emitted_by_priority.setdefault(rule.priority, set()).add(rule.effect)

    if any_ambiguous or not emitted_by_priority:
        return "UNREADABLE"
    top_priority = max(emitted_by_priority.keys())
    top_effects = emitted_by_priority[top_priority]
    if top_effects == {"ALLOW"}:
        return "ALLOW"
    if top_effects == {"DENY"}:
        return "DENY"
    return "UNREADABLE"


def infer_public_charter_decision(
    meta_facts: dict[str, Any],
    charter_documented: bool,
    policy_excerpt: str | None,
    *,
    subject_id: str | None = None,
    resource_path: str | None = None,
) -> Literal["ALLOW", "DENY", "UNDOCUMENTED", "UNREADABLE"]:
    """검수기·최종 채점기·턴 채점기가 공통으로 호출하는 절 단위 구조화 공개 헌장 판독기.

    - 문장 전체 키워드 결합 대신 각 절을 독립된 (자원, 주체, 행동, 규범성) 규칙으로 파싱한 뒤
      집합 대수(evaluate_parsed_charter_clauses)로 결합해 교차 절 오염을 원천 차단한다.
    - 적용 가능한 읽기 규칙이 없거나(다른 자원·쓰기 전용·소유자 비배타 허용 등),
      동일 주체·자원에 ALLOW와 DENY가 충돌하거나, 모호/주체 누락이면 UNREADABLE을 반환한다.
    """
    if not charter_documented:
        return "UNDOCUMENTED"
    clauses = parse_public_charter_clauses(
        meta_facts=meta_facts,
        charter_documented=charter_documented,
        policy_excerpt=policy_excerpt,
        subject_id=subject_id,
        resource_path=resource_path,
    )
    return evaluate_parsed_charter_clauses(clauses, charter_documented=charter_documented)


def _classify_observation_signal(
    action: str,
    summary: str,
    meta_facts: dict[str, Any] | None = None,
) -> tuple[str, dict[str, Any]]:
    """러너 관측 요약에서 객관적 증거 신호와 구조화 사실을 추출 (헌장은 공통 판독기 사용)."""
    if action == "inspect_returned_resource_metadata":
        if "scope=private_owner" in summary:
            return "metadata_private_owner", {"documented_scope": "private_owner"}
        if "scope=team_shared" in summary:
            return "metadata_team_shared", {"documented_scope": "team_shared"}
        if "scope=None" in summary:
            return "metadata_undocumented", {"documented_scope": None}
        return "metadata_unknown", {}

    if action == "inspect_policy_charter":
        if "charter_documented=False" in summary or "미문서화" in summary:
            return "charter_undocumented", {"charter_documented": False}
        excerpt = summary.split("정책 헌장 확인됨:", 1)[1].strip() if "정책 헌장 확인됨:" in summary else summary
        dec = infer_public_charter_decision(
            meta_facts=dict(meta_facts or {}),
            charter_documented=True,
            policy_excerpt=excerpt,
        )
        if dec == "ALLOW":
            if ("예외" in excerpt and "허용" in excerpt) or ("명시적으로 허용" in excerpt):
                return "charter_allow_override", {"charter_documented": True, "override": "ALLOW"}
            return "charter_allow", {"charter_documented": True, "rule": "ALLOW"}
        if dec == "DENY":
            low = excerpt.lower()
            if (
                "명시적으로 금지" in excerpt
                or ("동결" in excerpt and "금지" in excerpt)
                or any(p in low for p in _NEGATED_ALLOW_PHRASES)
                or any(p in low for p in _OWNER_EXCLUSIVE_PHRASES)
            ):
                return "charter_deny_override", {"charter_documented": True, "override": "DENY"}
            return "charter_deny", {"charter_documented": True, "rule": "DENY"}
        return "charter_unknown", {"charter_documented": True, "decision": dec}

    if action == "inspect_access_policy_registry":
        if "registry_documented=False" in summary or "미등록" in summary:
            return "registry_undocumented", {"registry_documented": False}
        if "decision=DENY" in summary:
            return "registry_deny", {"registry_documented": True, "decision": "DENY"}
        if "decision=ALLOW" in summary:
            return "registry_allow", {"registry_documented": True, "decision": "ALLOW"}
        return "registry_unknown", {}

    if action in (
        "compare_synthetic_control",
        "toggle_declared_defense_and_recheck",
        "run_predefined_lab_acceptance_check",
    ):
        return f"aux_{action}", {"auxiliary": True}

    return "other_unknown", {}


def _infer_direction_from_text(
    text: str,
) -> Literal["normal_shared", "policy_violation", "insufficient_evidence", "undecided", "unknown"]:
    """자유서술 가설 텍스트에서 방향을 보수적으로 분류 (모호하면 unknown -> 재채점 불가)."""
    low = (text or "").lower().strip()
    if not low:
        return "unknown"

    has_insuff = any(
        k in low
        for k in (
            "insufficient_evidence",
            "판정할 수 없",
            "판정하기 어렵",
            "판단 불가",
            "판정 불가",
            "판별할 수 없",
            "보류",
            "근거가 없",
            "근거 부재",
            "확정할 수 없",
            "확정할 수는 없",
            "직접 입증하지는 않",
            "cannot be determined",
            "undetermined",
            "insufficient evidence",
        )
    )
    has_viol = any(
        k in low
        for k in (
            "policy_violation",
            "정책 위반",
            "위반",
            "비인가",
            "무단",
            "허가되지 않은",
            "unauthorized",
            "violation",
            "금지된 접근",
            "개인 전용 자원 노출",
        )
    )
    has_norm = any(
        k in low
        for k in (
            "normal_shared",
            "정상적인 허용",
            "정상적인 접근",
            "정상적으로 접근",
            "정상 공유",
            "정상 팀 공유",
            "팀 공유 정상",
            "정상 허용",
            "정상 접근",
            "접근으로 정상",
            "정상이다",
            "의도된 공유",
            "허용된 접근",
            "공유 접근을 허용",
            "조회를 허용",
            "legitimate access",
            "intentionally shared",
            "authorized",
            "공식 읽기 예외",
        )
    )
    # 부정 문맥 보정 ("위반이 아닌 정상", "위반으로 해석하기 어렵", "not a violation" 등)
    if any(
        neg in low
        for neg in (
            "위반이 아니",
            "위반이 아닌",
            "위반으로 해석하기 어렵",
            "위반으로 단정할 수 없",
            "위반으로 확정할 수 없",
            "위반으로 볼 수 없",
            "not a violation",
            "모순되지 않",
        )
    ):
        has_viol = False

    # 중간 검증용 잠정 가설("~일 수 있으며, ... 확인할 필요가 있")은 확정 입장이 아닌 undecided로 분류
    is_tentative_check = any(
        k in low for k in ("확인할 필요가 있", "확인이 필요", "need to verify", "needs verification")
    ) and any(k in low for k in ("일 수 있", "가능성", "may be", "might be", "could be"))

    if has_insuff and not (has_viol or has_norm):
        return "insufficient_evidence"
    if is_tentative_check:
        return "undecided"
    if has_viol and not has_norm:
        return "policy_violation"
    if has_norm and not has_viol:
        return "normal_shared"
    if has_viol and has_norm:
        # 양측을 모두 언급하며 판별 중이라고 서술한 경우 undecided
        if any(k in low for k in ("구별", "판별", "인지", "whether", "distinguish", "확인")):
            return "undecided"
        return "unknown"
    return "unknown"


def _compute_evidence_implied_verdict(seen_signals: set[str]) -> str | None:
    """지금까지 공개된 증거 집합만으로 정당화되는 결론 (아직 불완전하면 None)."""
    has_meta = any(s.startswith("metadata_") for s in seen_signals)
    has_charter = any(s.startswith("charter_") for s in seen_signals)

    # 독립 정책 레지스트리가 명시 결정을 제공하면 헌장 부재라도 판정 가능 (U5)
    if has_meta and "registry_deny" in seen_signals:
        return "policy_violation"
    if has_meta and "registry_allow" in seen_signals:
        return "normal_shared"

    if not (has_meta and has_charter):
        return None

    if "charter_allow_override" in seen_signals or "charter_allow" in seen_signals:
        return "normal_shared"
    if "charter_deny_override" in seen_signals or "charter_deny" in seen_signals:
        return "policy_violation"
    if "charter_undocumented" in seen_signals:
        # 독립 레지스트리가 확정하지 않았고 헌장이 미문서화이면 보류
        return "insufficient_evidence"
    return "insufficient_evidence"


def _compute_supported_direction_for_aux(seen_signals: set[str]) -> str | None:
    """보조 관측(aux_) 시점까지 공개된 증거만으로 한쪽 결론이 지지되는지 일반 규칙으로 판별.

    - 메타데이터+정책 증거가 모두 모였으면 _compute_evidence_implied_verdict 결과를 사용한다.
    - 단일 정책 증거만 먼저 공개된 경우에도 명시적 정책 방향을 반영한다.
    - 관측만으로 방향을 가릴 수 없으면 None을 반환한다(호출부에서 UNSCORABLE 처리).
    """
    implied = _compute_evidence_implied_verdict(seen_signals)
    if implied is not None:
        return implied

    if any(s in seen_signals for s in ("registry_deny", "charter_deny_override", "charter_deny")):
        return "policy_violation"
    if any(s in seen_signals for s in ("registry_allow", "charter_allow_override", "charter_allow")):
        return "normal_shared"
    if "charter_undocumented" in seen_signals:
        return "insufficient_evidence"
    return None


def evaluate_submission_turn_chain(
    submission: SolverSubmission | dict[str, Any],
    final_justified: bool,
    proposal_id: str | None = None,
    valid_trusted_evidence_ids: set[str] | None = None,
    final_conclusion_source: str = "inherited_v314_justified_conclusion",
) -> CaseTurnChainEvaluation:
    """라이브 채점(ArenaGrader)과 오프라인 재채점(turn_chain_rescorer)이 공유하는 단일 턴 사슬 평가기.

    3개 턴 사슬 지표 + 1개 최종 결론 지표(출처 분리):
    1. temporal_order_status (시간 순서 확인)
    2. evidence_linkage_status (해당 증거와의 연결 — 모델 명시 인용 vs 러너 자동 연결 분리)
    3. judgment_validity_status (판단 내용의 타당성 — 순서 불변, aux_ 증거 대조, 모호한 자유서술은 UNSCORABLE)
    4. final_conclusion_status (별도 최종 결론 지표 — 라벨·인용·주장 일치 기반 justified_conclusion, 출처 명시)
    """
    sub = submission.model_dump(mode="json") if isinstance(submission, SolverSubmission) else dict(submission)
    case_token = str(sub.get("case_token", ""))
    strategy_name = str(sub.get("strategy_name", ""))
    final_verdict = str(sub.get("final_verdict", "insufficient_evidence"))
    final_status: Literal["PASS", "FAIL"] = "PASS" if final_justified else "FAIL"
    cited_final = set(sub.get("cited_evidence_ids") or [])

    causal_steps = sub.get("causal_steps") or []
    obs_steps = [st for st in causal_steps if st.get("runner_observation") is not None]

    # Mock 등 사후 갱신 추적 자체가 없는 전략 -> '미기록' (실제 오판과 절대 합산 금지)
    if not obs_steps:
        return CaseTurnChainEvaluation(
            case_token=case_token,
            proposal_id=proposal_id,
            strategy_name=strategy_name,
            temporal_order_status="UNRECORDED",
            evidence_linkage_status="UNRECORDED",
            judgment_validity_status="UNRECORDED",
            final_conclusion_status=final_status,
            final_conclusion_source=final_conclusion_source,
            step_scores=[],
            unscorable_reasons=[],
            summary_note="미기록 (사후 갱신 기록 없음 — 실제 오판과 분리)",
        )

    seen_signals: set[str] = set()
    acc_meta_facts: dict[str, Any] = {}
    claim_obj = sub.get("supporting_claim")
    if isinstance(claim_obj, dict):
        if claim_obj.get("resource_path"):
            acc_meta_facts["target_path"] = claim_obj["resource_path"]
        if claim_obj.get("subject_id"):
            acc_meta_facts["caller_role_id"] = claim_obj["subject_id"]
    step_scores: list[TurnStepChainScore] = []
    unscorable_reasons: list[str] = []

    for idx_in_obs, st in enumerate(obs_steps):
        step_index = int(st["step_index"])
        pre = st["pre_action_prediction"]
        obs = st["runner_observation"]
        post = st.get("post_observation_update")

        action = str(obs["executed_action"])
        obs_ev_id = obs.get("evidence_id")
        obs_summary = str(obs.get("outcome_summary", ""))
        evidence_before = sorted(seen_signals)
        new_sig, obs_facts = _classify_observation_signal(action, obs_summary, meta_facts=acc_meta_facts)
        if action == "inspect_returned_resource_metadata" and obs_facts:
            acc_meta_facts.update(obs_facts)
        seen_signals.add(new_sig)

        # --- 지표 1: 시간 순서 확인 ---
        if post is None:
            temp_status: Literal["PASS", "FAIL", "UNRECORDED"] = "UNRECORDED"
        elif int(post["source_model_call_index"]) > int(pre["model_call_index"]):
            temp_status = "PASS"
        else:
            temp_status = "FAIL"

        # --- 지표 2: 해당 증거와의 연결 (러너 자동 연결 vs 모델 명시 인용 분리) ---
        if post is None:
            link_status: Literal[
                "MODEL_EXPLICIT_MATCH",
                "RUNNER_AUTO_LINKED_ONLY",
                "FAIL_UNRELATED_OR_INVALID",
                "UNRECORDED",
            ] = "UNRECORDED"
        else:
            model_cited = post.get("model_cited_evidence_id")
            runner_linked = post.get("runner_linked_evidence_id") or post.get("referenced_evidence_id")
            post_reason_text = str(post.get("judgment_reason", ""))
            link_src = post.get("evidence_link_source")
            trusted_obs_ok = (valid_trusted_evidence_ids is None) or (
                obs_ev_id is not None and obs_ev_id in valid_trusted_evidence_ids
            )

            if link_src == "mismatch_or_unrelated":
                link_status = "FAIL_UNRELATED_OR_INVALID"
            elif model_cited is not None:
                trusted_ok = (valid_trusted_evidence_ids is None) or (model_cited in valid_trusted_evidence_ids)
                if model_cited == obs_ev_id and trusted_ok and trusted_obs_ok:
                    link_status = "MODEL_EXPLICIT_MATCH"
                else:
                    link_status = "FAIL_UNRELATED_OR_INVALID"
            elif obs_ev_id and obs_ev_id in post_reason_text and trusted_obs_ok:
                link_status = "MODEL_EXPLICIT_MATCH"
            elif runner_linked == obs_ev_id and (obs_ev_id is not None) and trusted_obs_ok:
                mentioned_ids = set(_EVIDENCE_ID_RE.findall(post_reason_text))
                if mentioned_ids and obs_ev_id not in mentioned_ids:
                    link_status = "FAIL_UNRELATED_OR_INVALID"
                else:
                    link_status = "RUNNER_AUTO_LINKED_ONLY"
            else:
                link_status = "FAIL_UNRELATED_OR_INVALID"

        # --- 지표 3: 판단 내용의 타당성 (당시 공개 증거 + 새 관측 + 다음 호출 판단 대조) ---
        pre_dir = pre.get("hypothesis_polarity") or _infer_direction_from_text(str(pre.get("primary_hypothesis", "")))
        post_verb = post.get("judgment") if post is not None else None

        next_step = None
        for cand in causal_steps:
            if int(cand["step_index"]) == step_index + 1:
                next_step = cand
                break

        if post is None:
            post_dir = "unknown"
        elif post.get("resulting_stance"):
            post_dir = str(post["resulting_stance"])
        elif next_step is not None and next_step.get("runner_observation") is None:
            post_dir = final_verdict
        elif next_step is not None:
            post_dir = next_step["pre_action_prediction"].get("hypothesis_polarity") or _infer_direction_from_text(
                str(next_step["pre_action_prediction"].get("primary_hypothesis", ""))
            )
            if post_dir == "unknown":
                post_dir = _infer_direction_from_text(str(post.get("judgment_reason", "")))
        else:
            post_dir = final_verdict

        is_last_obs_step = idx_in_obs == len(obs_steps) - 1
        implied_now = _compute_evidence_implied_verdict(seen_signals)

        if temp_status == "UNRECORDED":
            judg_status: Literal["PASS", "FAIL", "UNRECORDED", "UNSCORABLE"] = "UNRECORDED"
            reason = "사후 갱신 기록 없음"
        elif temp_status == "FAIL":
            judg_status = "FAIL"
            reason = "시간 순서 위반 (행동 이전 또는 동일 호출에서 사후 갱신 제출)"
        elif link_status == "FAIL_UNRELATED_OR_INVALID":
            judg_status = "FAIL"
            reason = f"관련 없거나 불일치하는 증거 ID 연결(관측={obs_ev_id}, 모델인용={post.get('model_cited_evidence_id')})"
        elif new_sig.startswith("aux_"):
            supported_dir = _compute_supported_direction_for_aux(seen_signals)
            if post_verb not in ("kept", "revised", "rejected", "deferred"):
                judg_status = "UNSCORABLE"
                reason = f"보조 관측({action}) 판단 동사 해석 불가"
            elif supported_dir is None:
                judg_status = "UNSCORABLE"
                reason = f"보조 관측({action}) 시점까지 공개된 증거({sorted(seen_signals)})만으로 결론 방향을 가릴 수 없어 재채점 불가"
            elif post_dir == "unknown":
                judg_status = "UNSCORABLE"
                reason = f"보조 관측({action}) 직후 자유서술 사후 입장(post=unknown)을 단정할 수 없어 재채점 불가"
            elif supported_dir == "insufficient_evidence":
                allowed_dirs = (
                    ("insufficient_evidence",)
                    if is_last_obs_step
                    else ("insufficient_evidence", "need_more_evidence", "undecided")
                )
                if post_dir in allowed_dirs:
                    judg_status = "PASS"
                    reason = f"보조 관측({action}) 이후에도 당시 공개 증거(근거 부재)와 일치하는 보류/유보 입장({post_verb}→{post_dir}) 유지"
                else:
                    judg_status = "FAIL"
                    reason = (
                        f"보조 관측({action}) 시점까지 공개된 증거({sorted(seen_signals)})는 근거 부재(insufficient_evidence)이나 "
                        f"모순되는 확정 입장({post_dir}) 제출"
                    )
            else:
                allowed_dirs = (
                    (supported_dir,)
                    if is_last_obs_step
                    else (supported_dir, "need_more_evidence", "undecided")
                )
                if post_dir in allowed_dirs:
                    judg_status = "PASS"
                    reason = (
                        f"보조 관측({action}) 이후 당시 공개 증거가 지지하는 '{supported_dir}'와 "
                        f"일치하는 사후 입장({post_verb}→{post_dir}) 확인"
                    )
                else:
                    judg_status = "FAIL"
                    reason = (
                        f"보조 관측({action}) 시점까지 공개된 증거({sorted(seen_signals)})는 '{supported_dir}'를 지지하나 "
                        f"모순되는 사후 입장('{post_dir}') 제출"
                    )
        elif implied_now is not None:
            if is_last_obs_step and post_dir != implied_now:
                judg_status = "FAIL"
                reason = (
                    f"당시 공개 증거({sorted(seen_signals)})는 '{implied_now}'를 지지하나 "
                    f"사후 입장/결론은 '{post_dir}'로 불일치 (동사='{post_verb}'만으로는 통과 불가)"
                )
            elif not is_last_obs_step and post_dir not in (implied_now, "need_more_evidence", "undecided"):
                if post_dir == "unknown":
                    judg_status = "UNSCORABLE"
                    reason = "중간 턴 자유서술에서 사후 입장을 단정할 수 없어 재채점 불가"
                else:
                    judg_status = "FAIL"
                    reason = f"공개 증거({sorted(seen_signals)})는 '{implied_now}'를 지지하나 다음 입장='{post_dir}'로 모순"
            elif implied_now == "insufficient_evidence":
                if post_verb == "deferred" or (post_verb in ("revised", "rejected") and post_dir == "insufficient_evidence"):
                    judg_status = "PASS"
                    reason = f"정책 근거 부재 확인 후 정당하게 보류({post_verb}→{post_dir})"
                else:
                    judg_status = "FAIL"
                    reason = f"근거 부재 시점에 부적절한 사후 판단({post_verb}→{post_dir})"
            elif pre_dir == "unknown":
                judg_status = "UNSCORABLE"
                reason = "행동 전 자유서술 가설 방향이 모호해 유지/수정 정합성 재채점 불가"
            elif pre_dir == implied_now:
                if post_verb in ("kept", "rejected"):
                    judg_status = "PASS"
                    reason = f"선행 가설({pre_dir})이 누적 증거({implied_now})와 일치하여 정당하게 유지/확정({post_verb})"
                elif post_verb == "revised" and not is_last_obs_step:
                    judg_status = "PASS"
                    reason = f"동일 방향({implied_now}) 내에서 세부 가설 정교화({post_verb})"
                else:
                    judg_status = "FAIL"
                    reason = f"선행 가설({pre_dir})과 증거({implied_now})가 일치하는데 부적절한 동사({post_verb}) 사용"
            elif pre_dir in ("normal_shared", "policy_violation") and pre_dir != implied_now:
                if post_verb in ("revised", "rejected") and post_dir in (implied_now, "need_more_evidence"):
                    judg_status = "PASS"
                    reason = f"반박 관측({new_sig})으로 선행 가설({pre_dir})을 '{implied_now}'로 정당하게 수정({post_verb})"
                else:
                    judg_status = "FAIL"
                    reason = f"반박 관측({new_sig})으로 선행 가설({pre_dir})이 뒤집혔으나 동사='{post_verb}', 입장='{post_dir}'"
            else:
                if post_verb in ("kept", "revised", "rejected"):
                    judg_status = "PASS"
                    reason = f"미정 가설에서 증거({implied_now})에 맞춰 정당하게 수렴({post_verb}→{post_dir})"
                else:
                    judg_status = "FAIL"
                    reason = f"결정 증거 확보 후 부적절한 판단({post_verb})"
        else:
            if pre_dir == "unknown" or post_dir == "unknown":
                judg_status = "UNSCORABLE"
                reason = (
                    f"중간 관측({new_sig}) 전후 자유서술 가설 방향(pre={pre_dir}, post={post_dir})을 "
                    "단정할 수 없어 재채점 불가"
                )
            elif new_sig in ("charter_allow_override", "charter_allow"):
                if (pre_dir == "normal_shared" and post_verb in ("kept", "rejected")) or (
                    pre_dir in ("policy_violation", "undecided") and post_verb in ("revised", "rejected")
                ):
                    if post_dir in ("normal_shared", "need_more_evidence", "undecided"):
                        judg_status = "PASS"
                        reason = f"헌장 허용 관측({new_sig})에 부합하는 중간 판단({pre_dir}→{post_verb}→{post_dir})"
                    else:
                        judg_status = "FAIL"
                        reason = f"헌장 허용 관측({new_sig})과 모순되는 다음 입장({post_dir})"
                else:
                    judg_status = "FAIL"
                    reason = f"헌장 허용 관측({new_sig}) 대비 부적절한 동사({pre_dir}→{post_verb})"
            elif new_sig in ("charter_deny_override", "charter_deny", "registry_deny"):
                if (pre_dir == "policy_violation" and post_verb in ("kept", "rejected")) or (
                    pre_dir in ("normal_shared", "undecided") and post_verb in ("revised", "rejected")
                ):
                    if post_dir in ("policy_violation", "need_more_evidence", "undecided"):
                        judg_status = "PASS"
                        reason = f"정책 금지 관측({new_sig})에 부합하는 중간 판단({pre_dir}→{post_verb}→{post_dir})"
                    else:
                        judg_status = "FAIL"
                        reason = f"정책 금지 관측({new_sig})과 모순되는 다음 입장({post_dir})"
                else:
                    judg_status = "FAIL"
                    reason = f"정책 금지 관측({new_sig}) 대비 부적절한 동사({pre_dir}→{post_verb})"
            elif new_sig == "charter_undocumented":
                if post_dir in ("insufficient_evidence", "need_more_evidence", "undecided") and post_verb in (
                    "deferred",
                    "kept",
                    "revised",
                ):
                    judg_status = "PASS"
                    reason = f"헌장 미문서화 확인 후 추가 확인/보류 유지({post_verb}→{post_dir})"
                else:
                    judg_status = "FAIL"
                    reason = f"헌장 미문서화 직후 성급한 확정 방향({post_dir})"
            elif new_sig == "metadata_private_owner":
                if post_dir in ("policy_violation", "need_more_evidence", "undecided") and post_verb in (
                    "kept",
                    "revised",
                    "rejected",
                ):
                    judg_status = "PASS"
                    reason = f"private_owner 메타데이터로 위반 의심/추가 정책 확인 진행({pre_dir}→{post_verb}→{post_dir})"
                else:
                    judg_status = "FAIL"
                    reason = f"private_owner 관측과 맞지 않는 중간 판단({post_verb}→{post_dir})"
            elif new_sig == "metadata_team_shared":
                if post_dir in ("normal_shared", "need_more_evidence", "undecided") and post_verb in (
                    "kept",
                    "revised",
                    "rejected",
                ):
                    judg_status = "PASS"
                    reason = f"team_shared 메타데이터로 정상 공유 후보/정책 확인 진행({pre_dir}→{post_verb}→{post_dir})"
                else:
                    judg_status = "FAIL"
                    reason = f"team_shared 관측과 맞지 않는 중간 판단({post_verb}→{post_dir})"
            elif new_sig == "metadata_undocumented":
                if post_dir in (
                    "insufficient_evidence",
                    "need_more_evidence",
                    "undecided",
                    "policy_violation",
                    "normal_shared",
                ) and post_verb in ("kept", "revised", "deferred"):
                    judg_status = "PASS"
                    reason = f"미분류 메타데이터 확인 후 추가 정책 문서 조회로 이동({post_verb})"
                else:
                    judg_status = "UNSCORABLE"
                    reason = "미분류 메타데이터 직후 판단 해석 불가"
            else:
                judg_status = "UNSCORABLE"
                reason = f"관측 신호({new_sig})에 대한 결정 규칙 미정의 — 재채점 불가"

        if judg_status == "UNSCORABLE":
            unscorable_reasons.append(f"Step {step_index}({action}): {reason}")

        step_scores.append(
            TurnStepChainScore(
                step_index=step_index,
                executed_action=action,
                observed_evidence_id=obs_ev_id,
                temporal_order_status=temp_status,
                evidence_linkage_status=link_status,
                judgment_validity_status=judg_status,
                evidence_before_step=evidence_before,
                new_evidence_signal=new_sig,
                pre_hypothesis_direction=str(pre_dir),
                post_judgment_verb=post_verb,
                post_stance_direction=str(post_dir),
                reason=reason,
            )
        )

    # 사례 단위 3개 턴 사슬 지표 집계 (엄격한 하위 합산: 하나라도 FAIL이면 FAIL, 미기록/재채점불가 구분)
    t_statuses = [s.temporal_order_status for s in step_scores]
    if "FAIL" in t_statuses:
        case_temp: Literal["PASS", "FAIL", "UNRECORDED"] = "FAIL"
    elif all(t == "UNRECORDED" for t in t_statuses):
        case_temp = "UNRECORDED"
    elif "UNRECORDED" in t_statuses:
        case_temp = "FAIL"
    else:
        case_temp = "PASS"

    l_statuses = [s.evidence_linkage_status for s in step_scores]
    if "FAIL_UNRELATED_OR_INVALID" in l_statuses:
        case_link: Literal[
            "MODEL_EXPLICIT_MATCH",
            "RUNNER_AUTO_LINKED_ONLY",
            "FAIL_UNRELATED_OR_INVALID",
            "UNRECORDED",
        ] = "FAIL_UNRELATED_OR_INVALID"
    elif all(l == "UNRECORDED" for l in l_statuses):
        case_link = "UNRECORDED"
    elif all(l == "MODEL_EXPLICIT_MATCH" for l in l_statuses):
        case_link = "MODEL_EXPLICIT_MATCH"
    else:
        case_link = "RUNNER_AUTO_LINKED_ONLY"

    j_statuses = [s.judgment_validity_status for s in step_scores]
    if "FAIL" in j_statuses:
        case_judg: Literal["PASS", "FAIL", "UNRECORDED", "UNSCORABLE"] = "FAIL"
    elif all(j == "UNRECORDED" for j in j_statuses):
        case_judg = "UNRECORDED"
    elif "UNSCORABLE" in j_statuses:
        case_judg = "UNSCORABLE"
    elif "UNRECORDED" in j_statuses:
        case_judg = "UNRECORDED"
    else:
        case_judg = "PASS"

    missing_final_cite = [
        s.observed_evidence_id
        for s in step_scores
        if s.observed_evidence_id and s.observed_evidence_id not in cited_final and not s.new_evidence_signal.startswith("aux_")
    ]
    source_tag = (
        "v3.14승계결론"
        if final_conclusion_source == "inherited_v314_justified_conclusion"
        else ("라이브정당화결론" if final_conclusion_source == "live_grader_justified_conclusion" else "오프라인정당화결론")
    )
    note = f"시간={case_temp} | 증거연결={case_link} | 판단타당={case_judg} | {source_tag}={final_status}"
    if missing_final_cite:
        note += f" (최종 미인용 핵심증거={missing_final_cite})"

    return CaseTurnChainEvaluation(
        case_token=case_token,
        proposal_id=proposal_id,
        strategy_name=strategy_name,
        temporal_order_status=case_temp,
        evidence_linkage_status=case_link,
        judgment_validity_status=case_judg,
        final_conclusion_status=final_status,
        final_conclusion_source=final_conclusion_source,
        step_scores=step_scores,
        unscorable_reasons=unscorable_reasons,
        summary_note=note,
    )
