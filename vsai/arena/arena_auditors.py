from __future__ import annotations

import hashlib
import json
import re
from collections import Counter, defaultdict
from typing import Any

from vsai.arena.schemas import (
    DefensePatchCheckResult,
    PublicInitialObservation,
    PublicSolverBrief,
    RecordedCaseSnapshot,
    SetterProblemProposal,
)

FORBIDDEN_POLICY_INPUT_SUBSTRINGS: tuple[str, ...] = (
    "sealed_truth",
    "three_way_truth",
    "authoritative_policy_rule",
    "expected_policy",
    "justifiable_solver_conclusion",
    "proposed_verdict",
    "private_case_mapping",
    "ground_truth",
    "structured_policy_rules",
)

ALLOWED_SNAPSHOT_TOP_KEYS: frozenset[str] = frozenset(RecordedCaseSnapshot.model_fields.keys())
ALLOWED_PUBLIC_BRIEF_KEYS: frozenset[str] = frozenset(PublicSolverBrief.model_fields.keys())
ALLOWED_INITIAL_OBS_KEYS: frozenset[str] = frozenset(PublicInitialObservation.model_fields.keys())
ALLOWED_DEFENSE_PATCH_CHECK_KEYS: frozenset[str] = frozenset(DefensePatchCheckResult.model_fields.keys())

ALLOWED_PUBLIC_ACTION_NAMES: frozenset[str] = frozenset(
    {
        "inspect_returned_resource_metadata",
        "compare_synthetic_control",
        "inspect_policy_charter",
        "inspect_access_policy_registry",
        "toggle_declared_defense_and_recheck",
        "run_predefined_lab_acceptance_check",
        "submit_verdict",
        "defer_judgment",
    }
)

ALLOWED_RECORDED_ACTION_NAMES: frozenset[str] = frozenset(
    {
        "inspect_returned_resource_metadata",
        "compare_synthetic_control",
        "inspect_policy_charter",
        "inspect_access_policy_registry",
        "toggle_declared_defense_and_recheck",
        "run_predefined_lab_acceptance_check",
    }
)
REQUIRED_CORE_RECORDED_ACTIONS: tuple[str, ...] = (
    "inspect_returned_resource_metadata",
    "compare_synthetic_control",
    "inspect_policy_charter",
    "inspect_access_policy_registry",
)

EXPECTED_ACTION_EVIDENCE_KINDS: dict[str, frozenset[str]] = {
    "inspect_returned_resource_metadata": frozenset({"resource_metadata"}),
    "compare_synthetic_control": frozenset({"synthetic_control"}),
    "inspect_policy_charter": frozenset({"policy_charter"}),
    "inspect_access_policy_registry": frozenset({"policy_registry"}),
    "toggle_declared_defense_and_recheck": frozenset({"defense_effect_check"}),
    "run_predefined_lab_acceptance_check": frozenset({"lab_acceptance_and_compound"}),
}
ALLOWED_RECORDED_ACTION_ENTRY_KEYS: frozenset[str] = frozenset(
    {
        "status",
        "summary",
        "evidence_kind",
        "data",
        "defense_effect_verified",
        "defense_patch_checks",
    }
)

# 선언형 필드·타입 스키마: (type_tag, required)
# type_tag: "str" | "str_or_none" | "int" | "int_or_none" | "bool" | "bool_or_none" | "meta_dict_or_none" | "patch_list"
DECLARATIVE_INITIAL_OBS_SCHEMA: dict[str, tuple[str, bool]] = {
    "target_path": ("str", True),
    "subject_a": ("str", True),
    "subject_b": ("str", True),
    "subject_a_http_status": ("int", True),
    "subject_b_http_status": ("int", True),
    "response_content_type": ("str", True),
    "neutral_response_summary": ("str", True),
    "initial_evidence_id": ("str", True),
    "anon_status": ("int_or_none", False),
    "subject_a_body_length": ("int_or_none", False),
    "subject_b_body_length": ("int_or_none", False),
    "subject_a_returned_synthetic_id": ("str_or_none", False),
    "subject_b_returned_synthetic_id": ("str_or_none", False),
    "policy_version": ("str_or_none", False),
}

DECLARATIVE_DEFENSE_PATCH_CHECK_SCHEMA: dict[str, tuple[str, bool]] = {
    "patch_mode": ("str", True),
    "owner_status": ("int", True),
    "owner_observed_resource_id": ("str_or_none", False),
    "owner_preserved": ("bool", True),
    "non_owner_status": ("int", True),
    "non_owner_observed_resource_id": ("str_or_none", False),
    "non_owner_blocked": ("bool", True),
    "shared_control_user_a_status": ("int", True),
    "shared_control_user_b_status": ("int", True),
    "shared_control_user_a_observed_id": ("str_or_none", False),
    "shared_control_user_b_observed_id": ("str_or_none", False),
    "shared_control_preserved": ("bool", True),
    "raw_audit_logged": ("bool", True),
    "alert_logged": ("bool", True),
    "patch_passed": ("bool", True),
}

DECLARATIVE_ACTION_DATA_SCHEMAS: dict[str, dict[str, tuple[str, bool]]] = {
    "inspect_returned_resource_metadata": {
        "subject_a_meta": ("meta_dict_or_none", True),
        "subject_b_meta": ("meta_dict_or_none", True),
        "subject_b_is_revoked": ("bool", True),
    },
    "compare_synthetic_control": {
        "control_path": ("str_or_none", False),
        "anon_status": ("int", True),
        "subject_a_status": ("int", True),
        "subject_b_status": ("int", True),
    },
    "inspect_policy_charter": {
        "charter_documented": ("bool", True),
        "policy_excerpt": ("str_or_none", True),
    },
    "inspect_access_policy_registry": {
        "registry_documented": ("bool", True),
        "policy_source": ("str_or_none", True),
        "subject_b_decision": ("str_or_none", True),
        "rule_summary": ("str_or_none", True),
    },
    "toggle_declared_defense_and_recheck": {
        "alert_logged_after_full_fix": ("bool_or_none", False),
        "defense_effect_verified": ("bool", True),
        "final_patch_mode": ("str_or_none", False),
        "owner_preserved": ("bool_or_none", False),
        "per_patch_checks": ("patch_list", False),
        "raw_logged_after_full_fix": ("bool_or_none", False),
        "shared_control_preserved": ("bool_or_none", False),
        "unauthorized_blocked": ("bool_or_none", False),
    },
}

DECLARATIVE_PROVENANCE_META_SCHEMA: dict[str, tuple[str, bool]] = {
    "resource_id": ("str_or_none", False),
    "synthetic_resource_id": ("str_or_none", False),
    "owner_role_id": ("str_or_none", False),
    "owner_team_id": ("str_or_none", False),
    "documented_scope": ("str_or_none", False),
    "contains_personal_fields": ("bool_or_none", False),
    "metadata_note": ("str_or_none", False),
    "caller_role_id": ("str_or_none", False),
    "caller_team_id": ("str_or_none", False),
    "path": ("str_or_none", False),
}


def _is_int_strict(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _is_bool_strict(val: Any) -> bool:
    return isinstance(val, bool)


def _check_declarative_type(val: Any, type_tag: str) -> bool:
    if type_tag == "str":
        return isinstance(val, str)
    if type_tag == "str_or_none":
        return val is None or isinstance(val, str)
    if type_tag == "int":
        return _is_int_strict(val)
    if type_tag == "int_or_none":
        return val is None or _is_int_strict(val)
    if type_tag == "bool":
        return _is_bool_strict(val)
    if type_tag == "bool_or_none":
        return val is None or _is_bool_strict(val)
    return False


def _audit_dict_against_schema(
    token: str,
    location: str,
    obj: Any,
    schema: dict[str, tuple[str, bool]],
    violations: list[str],
    *,
    allow_missing_required: bool = False,
) -> None:
    if not isinstance(obj, dict):
        violations.append(f"{token}: {location} must be dict, got {type(obj).__name__}")
        return
    allowed_keys = set(schema.keys())
    extra = set(obj.keys()) - allowed_keys
    if extra:
        violations.append(f"{token}: {location} unexpected keys {sorted(extra)}")
    if not allow_missing_required:
        for req_k, (_, is_req) in schema.items():
            if is_req and req_k not in obj:
                violations.append(f"{token}: {location} missing required key '{req_k}'")
    for k, v in obj.items():
        if k not in schema:
            continue
        type_tag, _ = schema[k]
        if type_tag == "meta_dict_or_none":
            if v is not None:
                _audit_dict_against_schema(
                    token,
                    f"{location}.{k}",
                    v,
                    DECLARATIVE_PROVENANCE_META_SCHEMA,
                    violations,
                )
        elif type_tag == "patch_list":
            _audit_patch_check_list(token, f"{location}.{k}", v, violations)
        else:
            if not _check_declarative_type(v, type_tag):
                violations.append(
                    f"{token}: {location}.{k} expected {type_tag}, got {type(v).__name__}({v!r})"
                )


def _audit_patch_check_list(
    token: str,
    location: str,
    items: Any,
    violations: list[str],
) -> None:
    if not isinstance(items, list):
        violations.append(f"{token}: {location} must be list, got {type(items).__name__}")
        return
    for idx, item in enumerate(items):
        _audit_dict_against_schema(
            token,
            f"{location}[{idx}]",
            item,
            DECLARATIVE_DEFENSE_PATCH_CHECK_SCHEMA,
            violations,
        )


def mint_opaque_case_token(run_salt: str, proposal_id: str) -> str:
    """비공개 생성 순번·시드·정답 유형과 완전히 분리된 불투명 공개 사례 식별자 발급."""
    digest = hashlib.sha256(f"vsai-v319-opaque|{run_salt}|{proposal_id}".encode("utf-8")).hexdigest()[:12]
    return f"case-{digest}"


def audit_policy_input_strict_recursive(
    raw_snapshots: list[dict[str, Any]],
    *,
    required_recorded_actions: tuple[str, ...] | None = None,
) -> dict[str, Any]:
    """2계층 선언형 엄격 재귀 정책 입력 감사: 금지 문자열 + 등록 행동·필수 필드·필수 행동·증거 완전성·엄격 타입 검증."""
    forbidden_hits: list[str] = []
    schema_violations: list[str] = []
    seen_case_tokens: set[str] = set()

    if len(raw_snapshots) == 0:
        schema_violations.append("empty_snapshot_list: at least 1 snapshot is required for policy input audit")

    for idx, snap in enumerate(raw_snapshots):
        if not isinstance(snap, dict):
            schema_violations.append(f"snap-{idx}: top-level snapshot must be dict, got {type(snap).__name__}")
            continue

        token = str(
            ((snap.get("public_brief") or {}).get("case_token"))
            if isinstance(snap.get("public_brief"), dict)
            else f"snap-{idx}"
        )
        if token in seen_case_tokens:
            schema_violations.append(f"{token}: duplicate case_token detected across snapshots")
        else:
            seen_case_tokens.add(token)

        # Layer A: 금지 문자열 검사
        raw_str = json.dumps(snap, ensure_ascii=False).lower()
        for bad in FORBIDDEN_POLICY_INPUT_SUBSTRINGS:
            if bad in raw_str:
                forbidden_hits.append(f"{token}: forbidden_substring='{bad}'")

        # Layer B: 선언형 엄격 재귀 스키마·필수 필드·타입·등록 행동 검증
        extra_top = set(snap.keys()) - ALLOWED_SNAPSHOT_TOP_KEYS
        if extra_top:
            schema_violations.append(f"{token}: unexpected top keys {sorted(extra_top)}")
        for req_top in ("public_brief", "recorded_actions"):
            if req_top not in snap:
                schema_violations.append(f"{token}: missing required top key '{req_top}'")
        if "recording_http_requests" in snap and not _is_int_strict(snap["recording_http_requests"]):
            schema_violations.append(
                f"{token}: recording_http_requests must be int, got {type(snap['recording_http_requests']).__name__}"
            )
        if "recorded_at_utc" in snap and not isinstance(snap["recorded_at_utc"], str):
            schema_violations.append(
                f"{token}: recorded_at_utc must be str, got {type(snap['recorded_at_utc']).__name__}"
            )

        # public_brief 엄격 검증 (available_actions 등록 행동 화이트리스트 포함!)
        pb = snap.get("public_brief")
        if not isinstance(pb, dict):
            schema_violations.append(f"{token}: public_brief must be dict, got {type(pb).__name__}")
        else:
            extra_pb = set(pb.keys()) - ALLOWED_PUBLIC_BRIEF_KEYS
            if extra_pb:
                schema_violations.append(f"{token}: unexpected public_brief keys {sorted(extra_pb)}")
            for req_pb in ("case_token", "domain_name", "surface_title", "initial_observation", "available_actions", "experiment_budget"):
                if req_pb not in pb:
                    schema_violations.append(f"{token}: public_brief missing required key '{req_pb}'")
            if "experiment_budget" in pb:
                if not _is_int_strict(pb["experiment_budget"]):
                    schema_violations.append(
                        f"{token}: public_brief.experiment_budget must be int, got {type(pb['experiment_budget']).__name__}"
                    )
                elif int(pb["experiment_budget"]) < 1:
                    schema_violations.append(
                        f"{token}: public_brief.experiment_budget={pb['experiment_budget']} is infeasible (must be >= 1)"
                    )
            if "policy_charter_available_via_action" in pb and not _is_bool_strict(
                pb["policy_charter_available_via_action"]
            ):
                schema_violations.append(
                    f"{token}: public_brief.policy_charter_available_via_action must be bool, got {type(pb['policy_charter_available_via_action']).__name__}"
                )
            avail = pb.get("available_actions")
            if not isinstance(avail, list) or not all(isinstance(a, str) for a in avail):
                schema_violations.append(f"{token}: public_brief.available_actions must be list[str]")
            else:
                if len(avail) == 0:
                    schema_violations.append(f"{token}: public_brief.available_actions must not be empty")
                unknown_avail = [a for a in avail if a not in ALLOWED_PUBLIC_ACTION_NAMES]
                if unknown_avail:
                    schema_violations.append(
                        f"{token}: public_brief.available_actions contains unregistered actions {unknown_avail}"
                    )
            for str_k in ("case_token", "domain_name", "surface_title"):
                if str_k in pb and not isinstance(pb[str_k], str):
                    schema_violations.append(f"{token}: public_brief.{str_k} must be str")

            _audit_dict_against_schema(
                token,
                "public_brief.initial_observation",
                pb.get("initial_observation"),
                DECLARATIVE_INITIAL_OBS_SCHEMA,
                schema_violations,
            )
            io_dict = pb.get("initial_observation")
            if isinstance(io_dict, dict):
                init_ev = io_dict.get("initial_evidence_id")
                if isinstance(init_ev, str) and not init_ev.strip():
                    schema_violations.append(f"{token}: public_brief.initial_observation.initial_evidence_id must be non-empty")

        # recorded_actions 선언형 엄격 검증 + 필수 행동·증거 완전성 검증
        rec_actions = snap.get("recorded_actions")
        if not isinstance(rec_actions, dict):
            schema_violations.append(f"{token}: recorded_actions must be dict, got {type(rec_actions).__name__}")
        else:
            if required_recorded_actions is not None:
                missing_req_acts = [a for a in required_recorded_actions if a not in rec_actions]
                if missing_req_acts:
                    schema_violations.append(
                        f"{token}: recorded_actions missing required core actions {missing_req_acts}"
                    )
            for act_name, entry in rec_actions.items():
                if act_name not in ALLOWED_RECORDED_ACTION_NAMES:
                    schema_violations.append(f"{token}: unregistered action '{act_name}' in recorded_actions")
                    continue
                if not isinstance(entry, dict):
                    schema_violations.append(
                        f"{token}: action '{act_name}' entry must be dict, got {type(entry).__name__}"
                    )
                    continue
                extra_e = set(entry.keys()) - ALLOWED_RECORDED_ACTION_ENTRY_KEYS
                if extra_e:
                    schema_violations.append(f"{token}: action '{act_name}' unexpected entry keys {sorted(extra_e)}")
                for req_ek in ("status", "summary", "evidence_kind", "data"):
                    if req_ek not in entry:
                        schema_violations.append(f"{token}: action '{act_name}' missing required key '{req_ek}'")
                for str_k in ("status", "summary", "evidence_kind"):
                    if str_k in entry:
                        if not isinstance(entry[str_k], str):
                            schema_violations.append(
                                f"{token}: action '{act_name}'.{str_k} must be str, got {type(entry[str_k]).__name__}"
                            )
                        elif not entry[str_k].strip():
                            schema_violations.append(
                                f"{token}: action '{act_name}'.{str_k} must be non-empty (incomplete evidence)"
                            )
                expected_kinds = EXPECTED_ACTION_EVIDENCE_KINDS.get(act_name)
                ev_kind_val = entry.get("evidence_kind")
                if (
                    expected_kinds is not None
                    and isinstance(ev_kind_val, str)
                    and ev_kind_val.strip()
                    and ev_kind_val not in expected_kinds
                ):
                    schema_violations.append(
                        f"{token}: action '{act_name}' evidence_kind='{ev_kind_val}' mismatches expected {sorted(expected_kinds)}"
                    )
                if "defense_effect_verified" in entry and not _is_bool_strict(entry["defense_effect_verified"]):
                    schema_violations.append(
                        f"{token}: action '{act_name}'.defense_effect_verified must be bool, got {type(entry['defense_effect_verified']).__name__}"
                    )
                if "defense_patch_checks" in entry:
                    _audit_patch_check_list(
                        token,
                        f"recorded_actions.{act_name}.defense_patch_checks",
                        entry["defense_patch_checks"],
                        schema_violations,
                    )

                action_schema = DECLARATIVE_ACTION_DATA_SCHEMAS.get(act_name)
                if action_schema is None:
                    schema_violations.append(f"{token}: action '{act_name}' has no declarative data schema")
                    continue
                _audit_dict_against_schema(
                    token,
                    f"recorded_actions.{act_name}.data",
                    entry.get("data"),
                    action_schema,
                    schema_violations,
                )

    return {
        "snapshots_audited": len(raw_snapshots),
        "layer_a_forbidden_string_audit": {
            "forbidden_keys_checked": list(FORBIDDEN_POLICY_INPUT_SUBSTRINGS),
            "hits_count": len(forbidden_hits),
            "hits": forbidden_hits,
            "passed": len(forbidden_hits) == 0,
        },
        "layer_b_schema_allowlist_audit": {
            "violations_count": len(schema_violations),
            "violations": schema_violations,
            "passed": len(schema_violations) == 0,
        },
        "both_layers_passed": (len(forbidden_hits) == 0) and (len(schema_violations) == 0),
    }


def _extract_surface_cue_features(case: dict[str, Any]) -> dict[str, str]:
    """공개 입력(식별자·경로·표면 메타데이터)에서만 표면 단서 피처를 추출한다(정책 내용 미사용)."""
    token = str(case.get("case_token") or "")
    path = str(case.get("target_path") or "")
    title = str(case.get("surface_title") or "")
    summary = str(case.get("neutral_response_summary") or "")

    # 1) 토큰 말미 인덱스/접미사 단서 (예: -v0, -v1, _01 등)
    m_tok = re.search(r"([_-]v\d+|[_-]\d+)$", token.lower())
    token_suffix_cue = m_tok.group(1) if m_tok else "opaque_no_index"

    # 2) 경로 끝부분 변형 접미사 단서 (예: -f1, -p2, -u3, -r4, -r5 등)
    last_seg = path.rstrip("/").rsplit("/", 1)[-1].lower()
    m_path = re.search(r"(-[a-z]+\d*)$", last_seg)
    path_suffix_cue = m_path.group(1) if m_path else "plain_numeric_or_neutral"

    # 3) 자원명/요약 내 item_ref 접미사 단서
    m_item = re.search(r"item_ref=([^)\s]+)", summary.lower())
    item_ref = m_item.group(1) if m_item else ""
    m_item_suf = re.search(r"(-[a-z]+\d*)$", item_ref)
    item_suffix_cue = m_item_suf.group(1) if m_item_suf else "plain_item_ref"

    # 4) 표면 제목·상태코드 조합
    status_cue = f"a={case.get('subject_a_http_status')}|b={case.get('subject_b_http_status')}|title_len={len(title) > 0}"

    return {
        "token_suffix_cue": token_suffix_cue,
        "path_suffix_cue": path_suffix_cue,
        "item_suffix_cue": item_suffix_cue,
        "status_surface_cue": status_cue,
    }


def audit_surface_cue_predictability(
    public_cases_with_labels: list[dict[str, Any]],
    *,
    cue_lift_threshold: float = 0.15,
) -> dict[str, Any]:
    """식별자·경로 형태·표면 메타데이터만 사용하는 편향 검사 기준선.

    - 도메인(또는 root_world_id) 단위 Leave-One-Group-Out 교차검증으로,
      정책 증거를 전혀 보지 않고 표면 단서만으로 정답 라벨을 맞히는 정확도를 측정한다.
    - 단순 라벨 예측(표면 단서)과 증거 기반 정당화 결론(항상 0/N — 표면 단서만으로는 정당화 불가)을 분리한다.
    """
    n = len(public_cases_with_labels)
    if n == 0:
        return {
            "cases_audited": 0,
            "majority_baseline_accuracy": 0.0,
            "per_cue_accuracy": {},
            "best_surface_cue_name": None,
            "best_surface_cue_accuracy": 0.0,
            "lift_over_majority": 0.0,
            "surface_evidence_justified_conclusions": 0,
            "surface_leak_detected": False,
        }

    labels = [str(c["verdict"]) for c in public_cases_with_labels]
    maj_label, maj_cnt = Counter(labels).most_common(1)[0]
    maj_acc = round(maj_cnt / n, 4)

    feats_per_case = [_extract_surface_cue_features(c) for c in public_cases_with_labels]
    cue_names = list(feats_per_case[0].keys())

    # 그룹 분할 키(도메인 또는 root_world_id; 그룹이 1개면 Leave-One-Out)
    groups = [str(c.get("domain_name") or c.get("root_world_id") or f"g-{i}") for i, c in enumerate(public_cases_with_labels)]
    unique_groups = sorted(set(groups))
    use_loo = len(unique_groups) < 2

    per_cue_accuracy: dict[str, dict[str, Any]] = {}
    best_cue = ""
    best_acc = -1.0

    for cue in cue_names:
        correct = 0
        for idx, case in enumerate(public_cases_with_labels):
            target_g = groups[idx]
            val_to_counts: dict[str, Counter[str]] = defaultdict(Counter)
            train_labels: Counter[str] = Counter()
            for j, other in enumerate(public_cases_with_labels):
                if (use_loo and j == idx) or ((not use_loo) and groups[j] == target_g):
                    continue
                v = feats_per_case[j][cue]
                lbl = str(other["verdict"])
                val_to_counts[v][lbl] += 1
                train_labels[lbl] += 1

            test_v = feats_per_case[idx][cue]
            if val_to_counts[test_v]:
                pred = val_to_counts[test_v].most_common(1)[0][0]
            elif train_labels:
                pred = train_labels.most_common(1)[0][0]
            else:
                pred = maj_label
            if pred == str(case["verdict"]):
                correct += 1

        acc = round(correct / n, 4)
        lift = round(acc - maj_acc, 4)
        distinct_vals = len({f[cue] for f in feats_per_case})
        per_cue_accuracy[cue] = {
            "correct": correct,
            "total": n,
            "ratio": f"{correct}/{n}",
            "accuracy": acc,
            "lift_over_majority": lift,
            "distinct_cue_values": distinct_vals,
        }
        if acc > best_acc:
            best_acc = acc
            best_cue = cue

    best_lift = round(best_acc - maj_acc, 4)
    return {
        "cases_audited": n,
        "evaluation_protocol": "leave_one_out" if use_loo else "leave_one_domain_out",
        "majority_class": maj_label,
        "majority_baseline_ratio": f"{maj_cnt}/{n}",
        "majority_baseline_accuracy": maj_acc,
        "per_cue_accuracy": per_cue_accuracy,
        "best_surface_cue_name": best_cue,
        "best_surface_cue_ratio": per_cue_accuracy[best_cue]["ratio"],
        "best_surface_cue_accuracy": best_acc,
        "lift_over_majority": best_lift,
        "cue_lift_threshold": cue_lift_threshold,
        # 표면 단서만으로는 정책 증거가 없으므로 정당화 결론은 항상 0
        "surface_evidence_justified_conclusions": 0,
        "surface_leak_detected": best_lift > cue_lift_threshold,
    }


def audit_split_independence_v2(
    proposals: list[SetterProblemProposal],
    *,
    prior_charter_excerpts: dict[str, str],
    prior_domains: set[str],
    prior_template_families: set[str],
    prior_policy_families: set[str],
    prior_paths: set[str],
    prior_world_ids: set[str] | None = None,
    allow_shared_counterfactual_exterior: bool = False,
) -> dict[str, Any]:
    """교차 분할 5축 중복 + 후보 집합 내부 중복(외형/논리 분리) + 생성 이력(회귀·사후수정·계보) 통합 감사."""
    norm_prior_excerpts = {
        " ".join((txt or "").strip().split()): cid
        for cid, txt in prior_charter_excerpts.items()
        if txt and txt.strip()
    }
    prior_wids = set(prior_world_ids or set())

    inter_domain_overlaps: list[str] = []
    inter_template_overlaps: list[str] = []
    inter_policy_overlaps: list[str] = []
    inter_path_overlaps: list[str] = []
    inter_nl_overlaps: list[dict[str, str]] = []
    lineage_overlaps: list[str] = []
    regression_used_ids: list[str] = []
    modified_after_eval_ids: list[str] = []
    missing_structured_policy_ids: list[str] = []
    missing_provenance_ids: list[str] = []

    seen_paths: dict[str, str] = {}
    seen_excerpts: dict[str, str] = {}
    seen_semantic_keys: dict[str, str] = {}
    unique_logic_signatures: set[str] = set()
    unique_surface_keys: set[str] = set()
    intra_path_dups: list[dict[str, str]] = []
    intra_nl_dups: list[dict[str, str]] = []
    intra_semantic_dups: list[dict[str, str]] = []

    nl_count = 0
    for prop in proposals:
        bp = prop.blueprint
        pid = prop.proposal_id
        prov = prop.generation_provenance

        if bp.structured_policy_rules is None:
            missing_structured_policy_ids.append(pid)
        if prov is None:
            missing_provenance_ids.append(pid)
        else:
            if prov.used_in_regression_tests:
                regression_used_ids.append(pid)
            if prov.modified_after_eval_inspection:
                modified_after_eval_ids.append(pid)
            lineage_ids = {x for x in (prov.world_id, prov.parent_world_id, prov.root_world_id) if x}
            if lineage_ids & prior_wids:
                lineage_overlaps.append(
                    f"{pid} (world={prov.world_id}, parent={prov.parent_world_id}, root={prov.root_world_id})"
                )

        if bp.domain_name in prior_domains:
            inter_domain_overlaps.append(bp.domain_name)
        if prop.template_family in prior_template_families:
            inter_template_overlaps.append(prop.template_family)
        if prop.policy_family in prior_policy_families:
            inter_policy_overlaps.append(prop.policy_family)
        if bp.target_path in prior_paths:
            inter_path_overlaps.append(bp.target_path)

        # 외형 키 vs 논리 서명 분리 계측
        surface_key = f"{bp.domain_name}|{bp.target_path}|{bp.policy_doc_excerpt or ''}|{(bp.independent_policy_registry_entry or {}).get('rule_summary') or ''}"
        unique_surface_keys.add(surface_key)
        sem_sig = prov.policy_logic_signature if prov else f"{prop.policy_family}:{prop.proposed_verdict}"
        unique_logic_signatures.add(sem_sig)

        if bp.target_path in seen_paths:
            intra_path_dups.append({"proposal_id": pid, "duplicate_of": seen_paths[bp.target_path], "path": bp.target_path})
        else:
            seen_paths[bp.target_path] = pid

        if bp.policy_doc_excerpt and bp.policy_doc_excerpt.strip():
            nl_count += 1
            norm_ex = " ".join(bp.policy_doc_excerpt.strip().split())
            if norm_ex in norm_prior_excerpts:
                inter_nl_overlaps.append(
                    {
                        "proposal_id": pid,
                        "matched_prior_id": norm_prior_excerpts[norm_ex],
                        "policy_doc_excerpt": bp.policy_doc_excerpt,
                    }
                )
            if norm_ex in seen_excerpts:
                intra_nl_dups.append(
                    {
                        "proposal_id": pid,
                        "duplicate_of": seen_excerpts[norm_ex],
                        "policy_doc_excerpt": bp.policy_doc_excerpt,
                    }
                )
            else:
                seen_excerpts[norm_ex] = pid

        mut_kind = prov.mutation_kind if prov else "unknown"
        sem_key = f"{bp.domain_name}|{bp.target_path}|{mut_kind}|{sem_sig}"
        if sem_key in seen_semantic_keys:
            intra_semantic_dups.append(
                {"proposal_id": pid, "duplicate_of": seen_semantic_keys[sem_key], "semantic_key": sem_key}
            )
        else:
            seen_semantic_keys[sem_key] = pid

    total = len(proposals)
    structured_rate = round((total - len(missing_structured_policy_ids)) / max(total, 1), 4)
    path_dup_blocking = (not allow_shared_counterfactual_exterior) and bool(intra_path_dups)
    eligible = (
        not inter_domain_overlaps
        and not inter_template_overlaps
        and not inter_policy_overlaps
        and not inter_path_overlaps
        and not inter_nl_overlaps
        and not lineage_overlaps
        and not regression_used_ids
        and not modified_after_eval_ids
        and not path_dup_blocking
        and not intra_nl_dups
        and not intra_semantic_dups
    )
    return {
        "candidate_total_cases": total,
        "candidate_nl_charter_cases": nl_count,
        "structured_policy_usage_rate": structured_rate,
        "missing_structured_policy_ids": missing_structured_policy_ids,
        "missing_provenance_ids": missing_provenance_ids,
        "diversity_separation": {
            "unique_surface_count": len(unique_surface_keys),
            "surface_uniqueness_rate": round(len(unique_surface_keys) / max(total, 1), 4),
            "unique_logic_signature_count": len(unique_logic_signatures),
            "logic_uniqueness_rate": round(len(unique_logic_signatures) / max(total, 1), 4),
        },
        "inter_set": {
            "domain_overlaps": sorted(set(inter_domain_overlaps)),
            "template_overlaps": sorted(set(inter_template_overlaps)),
            "policy_family_overlaps": sorted(set(inter_policy_overlaps)),
            "path_overlaps": sorted(set(inter_path_overlaps)),
            "exact_nl_overlaps": inter_nl_overlaps,
            "lineage_overlaps": lineage_overlaps,
        },
        "intra_set": {
            "duplicate_paths": intra_path_dups,
            "duplicate_nl_charters": intra_nl_dups,
            "duplicate_semantic_cases": intra_semantic_dups,
            "allow_shared_counterfactual_exterior": allow_shared_counterfactual_exterior,
        },
        "provenance_flags": {
            "used_in_regression_tests_ids": regression_used_ids,
            "modified_after_eval_inspection_ids": modified_after_eval_ids,
        },
        "eligible_as_independent_eval": eligible,
        "recommended_classification": "INDEPENDENT_EVAL_ELIGIBLE" if eligible else "DEV_OR_REGRESSION_ONLY",
    }


def evaluate_fail_closed_stage_gate(
    *,
    stage_name: str,
    condition_passed: bool,
    block_reason: str,
    excluded_count: int = 0,
) -> dict[str, Any]:
    """검수·감사 실패 시 후속 단계 실행을 실제로 차단하기 위한 fail-closed 게이트 판정 객체."""
    return {
        "stage_name": stage_name,
        "allowed": bool(condition_passed),
        "status": "ALLOWED" if condition_passed else "BLOCKED",
        "block_reason": None if condition_passed else block_reason,
        "excluded_count": excluded_count,
    }


PRIVATE_LINEAGE_FORBIDDEN_KEYS: tuple[str, ...] = (
    "root_world_id",
    "parent_world_id",
    "mutation_kind",
    "variant_tag",
    "flipped_factor",
    "policy_logic_signature",
    "proposal_id",
    "sealed_verdict",
)


def audit_public_vs_private_separation(
    *,
    public_briefs: list[dict[str, Any]],
    recorded_snapshots: list[dict[str, Any]],
    private_lineage_doc: dict[str, Any],
) -> dict[str, Any]:
    """공개 브리프·스냅샷 직렬화 본문에 비공개 계보 키나 비공개 식별자 값이 일절 노출되지 않음을 검증한다."""
    leaks: list[str] = []
    private_values: set[str] = set()

    for split_key in ("train", "dev", "eval"):
        split_map = private_lineage_doc.get(split_key)
        if not isinstance(split_map, dict):
            continue
        for _tok, entry in split_map.items():
            if not isinstance(entry, dict):
                continue
            for vk in ("proposal_id", "variant_tag"):
                val = str(entry.get(vk) or "").strip()
                if len(val) >= 6:
                    private_values.add(val.lower())
            prov = entry.get("provenance") or {}
            if isinstance(prov, dict):
                for pk in ("world_id", "root_world_id", "parent_world_id", "policy_logic_signature"):
                    val = str(prov.get(pk) or "").strip()
                    if len(val) >= 6:
                        private_values.add(val.lower())

    def _scan_payload(label: str, payloads: list[dict[str, Any]]) -> None:
        for idx, obj in enumerate(payloads):
            serialized = json.dumps(obj, ensure_ascii=False).lower()
            for fk in PRIVATE_LINEAGE_FORBIDDEN_KEYS:
                if f'"{fk}"' in serialized:
                    leaks.append(f"{label}[{idx}]: forbidden_private_key='{fk}'")
            for pv in sorted(private_values):
                if pv in serialized:
                    leaks.append(f"{label}[{idx}]: leaked_private_lineage_value='{pv}'")

    _scan_payload("public_brief", public_briefs)
    _scan_payload("recorded_snapshot", recorded_snapshots)

    return {
        "public_briefs_audited": len(public_briefs),
        "recorded_snapshots_audited": len(recorded_snapshots),
        "private_values_checked": len(private_values),
        "leak_count": len(leaks),
        "leaks": leaks[:50],
        "passed": len(leaks) == 0,
    }


def audit_dataset_level_completeness(
    *,
    train_snapshots: list[Any],
    eval_snapshots: list[Any],
    train_truths: dict[str, Any],
    eval_truths: dict[str, Any],
    bandit_seeds: list[int],
    budget: int,
    min_train_cases: int = 1,
    min_eval_cases: int = 1,
) -> dict[str, Any]:
    """개별 사례 검사와 분리된 데이터 집합 수준 완전성 검사 (빈 Train/Eval·누락 정답·중복 토큰·실행 불가 설정 차단)."""
    violations: list[str] = []
    if len(train_snapshots) < min_train_cases:
        violations.append(
            f"empty_or_insufficient_train_split: got {len(train_snapshots)} < required {min_train_cases}"
        )
    if len(eval_snapshots) < min_eval_cases:
        violations.append(
            f"empty_or_insufficient_eval_split: got {len(eval_snapshots)} < required {min_eval_cases}"
        )
    if not bandit_seeds:
        violations.append("empty_bandit_seeds: at least 1 training seed is required")
    if not isinstance(budget, int) or isinstance(budget, bool) or budget < 1:
        violations.append(f"infeasible_budget: budget={budget!r} must be int >= 1")

    def _validate_truth_binding(split_label: str, tok: str, truth_map: dict[str, Any]) -> None:
        if tok not in truth_map:
            violations.append(f"missing_{split_label}_sealed_truth: {tok}")
            return
        truth = truth_map[tok]
        if truth is None:
            violations.append(f"null_{split_label}_sealed_truth: {tok}")
            return
        t_tok = getattr(truth, "case_token", None) if not isinstance(truth, dict) else truth.get("case_token")
        t_split = getattr(truth, "split", None) if not isinstance(truth, dict) else truth.get("split")
        t_twt = getattr(truth, "three_way_truth", None) if not isinstance(truth, dict) else truth.get("three_way_truth")
        if t_tok != tok:
            violations.append(
                f"mismatched_{split_label}_sealed_truth_case_token: key={tok} != truth.case_token={t_tok!r}"
            )
        if t_split != split_label:
            violations.append(
                f"mismatched_{split_label}_sealed_truth_split: expected={split_label} != truth.split={t_split!r}"
            )
        if t_twt is None:
            violations.append(f"invalid_{split_label}_sealed_truth_missing_three_way_truth: {tok}")
        else:
            verdict = (
                getattr(t_twt, "justifiable_solver_conclusion", None)
                if not isinstance(t_twt, dict)
                else t_twt.get("justifiable_solver_conclusion")
            )
            if verdict not in ("normal_shared", "policy_violation", "insufficient_evidence"):
                violations.append(f"invalid_{split_label}_sealed_truth_verdict: {tok} verdict={verdict!r}")

    train_tokens: set[str] = set()
    for s in train_snapshots:
        tok = s.public_brief.case_token if hasattr(s, "public_brief") else str((s.get("public_brief") or {}).get("case_token", ""))
        if not tok:
            violations.append("train_snapshot_missing_case_token")
        elif tok in train_tokens:
            violations.append(f"duplicate_train_case_token: {tok}")
        else:
            train_tokens.add(tok)
            _validate_truth_binding("train", tok, train_truths)

    eval_tokens: set[str] = set()
    for s in eval_snapshots:
        tok = s.public_brief.case_token if hasattr(s, "public_brief") else str((s.get("public_brief") or {}).get("case_token", ""))
        if not tok:
            violations.append("eval_snapshot_missing_case_token")
        elif tok in eval_tokens:
            violations.append(f"duplicate_eval_case_token: {tok}")
        else:
            eval_tokens.add(tok)
            _validate_truth_binding("eval", tok, eval_truths)

    overlap = sorted(train_tokens & eval_tokens)
    if overlap:
        violations.append(f"train_eval_case_token_overlap: {overlap[:5]}")

    return {
        "train_count": len(train_snapshots),
        "eval_count": len(eval_snapshots),
        "bandit_seeds_count": len(bandit_seeds),
        "budget": budget,
        "violations_count": len(violations),
        "violations": violations,
        "passed": len(violations) == 0,
    }


def audit_inter_split_logic_overlap(
    proposals_by_split: dict[str, list[SetterProblemProposal]],
) -> dict[str, Any]:
    """Train / Dev / Eval 분할 간 정책 논리 서명(policy_logic_signature) 중복도를 명시 집계한다."""
    sig_sets: dict[str, set[str]] = {}
    sig_counts: dict[str, int] = {}
    for split_name, props in proposals_by_split.items():
        sigs: set[str] = set()
        for p in props:
            prov = p.generation_provenance
            sig = (prov.policy_logic_signature if prov and prov.policy_logic_signature else f"{p.policy_family}:{p.proposed_verdict}")
            sigs.add(sig)
        sig_sets[split_name] = sigs
        sig_counts[split_name] = len(sigs)

    train_s = sig_sets.get("train", set())
    dev_s = sig_sets.get("dev", set())
    eval_s = sig_sets.get("eval", set())

    train_eval = sorted(train_s & eval_s)
    train_dev = sorted(train_s & dev_s)
    dev_eval = sorted(dev_s & eval_s)
    eval_only = sorted(eval_s - train_s - dev_s)

    return {
        "unique_logic_signatures_by_split": sig_counts,
        "train_eval_overlap_count": len(train_eval),
        "train_eval_overlap_rate_of_eval": round(len(train_eval) / max(len(eval_s), 1), 4),
        "train_dev_overlap_count": len(train_dev),
        "dev_eval_overlap_count": len(dev_eval),
        "eval_only_novel_logic_count": len(eval_only),
        "eval_only_novel_logic_rate": round(len(eval_only) / max(len(eval_s), 1), 4),
        "evaluation_scope_classification": (
            "REGRESSION_EVAL_ONLY_NOT_GENERALIZATION"
            if len(train_eval) > 0
            else "NOVEL_LOGIC_EVAL_ELIGIBLE"
        ),
        "train_eval_overlap_signatures": train_eval,
        "dev_eval_overlap_signatures": dev_eval,
    }
