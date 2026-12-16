from __future__ import annotations

import json
import socket
from pathlib import Path

import pytest

from vsai.arena.v317_reacceptance_runner import (
    audit_eval_split_five_axis_overlap,
    audit_policy_input_two_layer,
    run_p0_nl_and_structured_policy_gate,
    run_p0_registry_strict_gate,
    run_v317_reacceptance,
)
from vsai.arena.v317_acceptance_supplement import build_structurally_diverse_eval_v2_specs


def test_p0_four_recheck_nl_counterexamples_and_structured_policy_boundary() -> None:
    """재검토 P0 4대 반례(열람할 수 없다 / user_c / user_b2 / 팀장 승인 시에만) + 기존 17건 + 구조화 원본 경계 3건 검증."""
    res = run_p0_nl_and_structured_policy_gate("test-p0-recheck")
    assert res["all_passed"] is True
    assert res["prior_17_passed"] == 17
    assert res["prior_e2e_passed"] == 4
    assert res["new_8_passed"] == 8

    by_id = {c["case_id"]: c for c in res["new_cases"]}
    assert by_id["R1a_cannot_view_under_spec_allow"]["validator_decision"] == "DENY"
    assert by_id["R1a_cannot_view_under_spec_allow"]["sealed"] is False
    assert by_id["R1b_cannot_view_under_spec_deny"]["sealed"] is True

    for cid in (
        "R2_user_c_only_under_spec_allow",
        "R3_user_b2_prefix_under_spec_allow",
        "R4_unverified_team_lead_approval_under_spec_allow",
        "S2_structured_unverified_condition_blocks_seal",
    ):
        assert by_id[cid]["validator_decision"] == "UNREADABLE", cid
        assert by_id[cid]["actual_validation_status"] == "NEEDS_REVISION", cid
        assert by_id[cid]["sealed"] is False, cid

    assert by_id["S1_structured_aligned_with_nl_allow"]["sealed"] is True
    assert by_id["S3_structured_allow_vs_nl_deny_drift_blocks_seal"]["actual_validation_status"] == "NEEDS_REVISION"
    assert by_id["S3_structured_allow_vs_nl_deny_drift_blocks_seal"]["sealed"] is False


def test_p0_unspecified_registry_strict_validation_and_u5_regression() -> None:
    """UNSPECIFIED 레지스트리 결함 주입(obs_decision=DENY, 빈 JSON {}, 필드 누락, 타입 오류, 파싱 실패) 차단 + U5 회귀 검증."""
    res = run_p0_registry_strict_gate("test-p0-reg")
    assert res["all_passed"] is True, [c for c in res["cases"] if not c["passed"]]
    assert res["total_cases"] == 12
    assert res["passed_cases"] == 12

    by_id = {c["case_id"]: c for c in res["cases"]}
    assert by_id["UNSP_01_valid_unregistered"]["sealed"] is True
    assert by_id["UNSP_02_obs_decision_deny_contradiction"]["actual_validation_status"] == "EXCLUDED"
    assert by_id["UNSP_02_obs_decision_deny_contradiction"]["actual_validity"] == "exec_obs_contradiction"
    assert by_id["UNSP_03_empty_json_body"]["actual_validation_status"] == "EXCLUDED"
    assert by_id["UNSP_03_empty_json_body"]["actual_validity"] == "missing_required_fields"
    assert by_id["UNSP_05_invalid_documented_type"]["actual_validity"] == "invalid_field_types"
    assert by_id["UNSP_06_invalid_json_body"]["actual_validity"] == "json_parse_failed"
    assert by_id["U5_01_valid_registered_deny"]["sealed"] is True


def test_p1_two_layer_schema_allowlist_catches_extra_field_missed_by_substring_scan() -> None:
    """금지 문자열 목록에 없는 비공개 필드(예: hidden_policy_tag)도 허용 스키마 화이트리스트 계층이 차단함을 검증."""
    valid_snap = {
        "public_brief": {
            "case_token": "case-abc1234567",
            "domain_name": "Neutral Portal",
            "surface_title": "Portal",
            "initial_observation": {
                "initial_evidence_id": "ev-init",
                "target_path": "/api/demo/1",
                "subject_a": "user_a",
                "subject_b": "user_b",
                "subject_a_http_status": 200,
                "subject_b_http_status": 200,
                "response_content_type": "application/json",
                "neutral_response_summary": "summary",
            },
            "available_actions": ["inspect_policy_charter"],
            "experiment_budget": 4,
            "policy_charter_available_via_action": True,
        },
        "recorded_actions": {
            "inspect_policy_charter": {
                "status": "ok",
                "summary": "ok",
                "evidence_kind": "policy_charter",
                "data": {"charter_documented": True, "policy_excerpt": "text"},
                "defense_effect_verified": False,
                "defense_patch_checks": [],
            }
        },
        "recording_http_requests": 2,
        "recorded_at_utc": "2026-12-15T00:00:00Z",
    }
    clean = audit_policy_input_two_layer([valid_snap])
    assert clean["both_layers_passed"] is True

    # 금지 문자열에 걸리지 않는 추가 비공개 키 주입 -> Layer A는 통과하지만 Layer B(스키마 화이트리스트)가 차단!
    poisoned = json.loads(json.dumps(valid_snap))
    poisoned["public_brief"]["hidden_oracle_tag"] = "ALLOW"
    caught = audit_policy_input_two_layer([poisoned])
    assert caught["layer_a_forbidden_string_audit"]["passed"] is True
    assert caught["layer_b_schema_allowlist_audit"]["passed"] is False
    assert caught["both_layers_passed"] is False


def test_p1_five_axis_overlap_audit_detects_three_duplicate_charters_and_e2e_runner(tmp_path: Path) -> None:
    """5축 중복도 감사가 eval_structural_v2의 3/6 자연어 중복을 탐지하고 전체 재검토 러너가 공정 분해 결과를 생성함을 검증."""
    res = run_v317_reacceptance(
        output_root=tmp_path,
        seeds=(42, 99),
        train_episodes=24,
        run_id="test_v317_reacc",
    )
    assert res["paid_llm_api_calls"] == 0
    assert res["costs"]["simulation_training_http_requests"] == 0
    assert res["costs"]["simulation_eval_http_requests"] == 0
    assert res["p0_nl_and_structured_policy_gate"]["all_passed"] is True
    assert res["p0_registry_strict_gate"]["all_passed"] is True
    assert res["p1_two_layer_policy_input_audit"]["both_layers_passed"] is True

    ov = res["p1_five_axis_overlap_audit"]
    assert ov["axis_3_nl_overlap_ratio"] == "3/6"
    assert ov["eligible_as_unseen_heldout_eval"] is False
    assert ov["recommended_classification"] == "DEV_OR_REGRESSION_ONLY"

    # B=4에서 동일 조건부 레지스트리 규칙 적용 시 Bandit도 12/12 도달(단 고정 규칙 34회보다 비용 열세)
    b4 = res["p1_matched_condition_rl_decomposition"]["by_budget"]["budget_4"]
    assert b4["trained_bandit_plus_cond_registry_agg"]["justified_mean"] == 12.0
    assert b4["fixed_baselines"]["fixed_meta_charter_then_registry"]["justified_conclusions"] == 12
    assert b4["trained_bandit_plus_cond_registry_agg"]["all_freeze_ok"] is True

    for p_str in res["artifacts"].values():
        assert Path(p_str).exists()
