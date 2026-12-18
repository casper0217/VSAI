from __future__ import annotations

import json
import tempfile
from pathlib import Path

import httpx
import pytest

from vsai.arena.environments.stack_a import (
    SYNTHETIC_USERS,
    MeetingRoomsLifecycleManager,
    StackALifecycleManager,
    build_default_stack_a_blueprint,
    build_meeting_room_booking_blueprint,
)
from vsai.arena.environments.stack_a.v43_normal_pilot import (
    REQUIRED_DOMAIN1_SPA_CHECKS,
    _run_playwright_react_spa_workflow,
    evaluate_required_checks,
)
from vsai.arena.environments.stack_a.v43_two_domain_comparison_pilot import (
    run_stack_a_two_domain_comparison_pilot,
)
from vsai.arena.environments.stack_contracts import (
    DEFAULT_V43_STACK_CATALOG,
    assert_stack_allowed_for_purpose,
)
from vsai.web.collectors import HttpxObservationCollector
from vsai.web.observation_model import (
    CookieSecurityFlags,
    NormalizedApplicationState,
    NormalizedHttpRequest,
    NormalizedHttpResponse,
    NormalizedNetworkEvent,
    NormalizedObservationBundle,
    audit_observation_bundle_protection,
    correlate_observation_with_audit_events,
    scan_serialized_text_for_unredacted_secrets_or_pii,
)


# ---------------------------------------------------------------------------
# [P0-1] SPA 상태 변경·미변경 새로고침 부정 대조군·SQLite 대조·필수 항목 누락 차단
# ---------------------------------------------------------------------------


def test_p0_1_spa_dedicated_status_negative_control_sqlite_match_and_missing_key_block() -> None:
    """전용 상태 요소 검증, 미변경 새로고침 부정 대조군(open 유지), SQLite 대조, 필수 항목 누락 차단을 확인한다."""
    # 1) 필수 항목 1개라도 누락되면 PASS 불가
    partial = {k: True for k in REQUIRED_DOMAIN1_SPA_CHECKS[:-1]}
    ev_missing = evaluate_required_checks(partial, REQUIRED_DOMAIN1_SPA_CHECKS)
    assert ev_missing["all_passed"] is False
    assert ev_missing["missing_keys"] == [REQUIRED_DOMAIN1_SPA_CHECKS[-1]]

    # 2) 실제 Chromium SPA에서 open -> 미변경 새로고침(open 유지) -> in_progress -> 새로고침 + SQLite 대조
    blueprint = build_default_stack_a_blueprint()
    stack_a = next(s for s in DEFAULT_V43_STACK_CATALOG if s.stack_id == "stack_a_react_ts_fastapi_sqlite")
    mgr = StackALifecycleManager(purpose="dev")
    handle = mgr.boot(blueprint, stack_a, seed=4311)
    try:
        pw_sum, pw_bundle = _run_playwright_react_spa_workflow(
            handle.frontend_base_url,
            handle.sqlite_db_path,
            blueprint.blueprint_id,
            handle.policy_version,
        )
        assert pw_sum["all_passed"] is True
        st = pw_sum["status_trace"]
        assert st["after_create_ui"] == "open"
        assert st["after_create_sqlite"] == "open"
        assert st["unchanged_reload_ui"] == "open"
        assert st["unchanged_reload_sqlite"] == "open"
        assert st["after_update_ui"] == "in_progress"
        assert st["after_update_reload_ui"] == "in_progress"
        assert st["after_update_reload_sqlite"] == "in_progress"

        # [P1-2] 배정 사용자(syn_alice)와 관측 시점 주체(로그인 전/로그아웃 후 anonymous) 구분 확인
        anon_states = [s for s in pw_bundle.application_states if s.auth_state == "anonymous"]
        auth_states = [s for s in pw_bundle.application_states if s.auth_state == "authenticated"]
        assert len(anon_states) >= 2
        assert len(auth_states) >= 3
        assert all(s.actor_role_id == "anonymous" and s.assigned_actor_role_id == "syn_alice" for s in anon_states)
        assert all(s.actor_role_id == "syn_alice" and s.assigned_actor_role_id == "syn_alice" for s in auth_states)
    finally:
        mgr.stop(handle)


# ---------------------------------------------------------------------------
# [P0-2] 관측 전 필드 합성 개인정보 비식별화 및 직렬화 감사 (긍정·부정 대조군)
# ---------------------------------------------------------------------------


@pytest.mark.fast
def test_p0_2_observation_privacy_all_application_state_and_http_fields_positive_and_negative() -> None:
    """모든 관측 필드의 합성 PII 자동 비식별화(긍정)와 비식별화 누락 검출(부정)을 검증한다."""
    syn_email = "syn.person@example.test"
    syn_phone = "010-5555-0199"
    syn_rrn = "900101-1234567"
    syn_ssn = "123-45-6789"
    syn_card = "4111-2222-3333-4444"
    syn_tok = "syn-sess-abcdef123456"

    # 부정 대조군: 비식별화되지 않은 직렬화 문자열을 스캔하면 모든 합성 PII 패턴이 적발돼야 함
    raw_unredacted = json.dumps(
        {
            "email": syn_email,
            "phone": syn_phone,
            "rrn": syn_rrn,
            "ssn": syn_ssn,
            "card": syn_card,
            "tok": syn_tok,
            "kv": "passcode=syn-raw-secret",
            "url": "http://synuser:synpass@127.0.0.1:8000/api",
        }
    )
    neg_issues = scan_serialized_text_for_unredacted_secrets_or_pii(raw_unredacted)
    assert "unredacted_email_pii_detected" in neg_issues
    assert "unredacted_phone_pii_detected" in neg_issues
    assert "unredacted_kr_rrn_pii_detected" in neg_issues
    assert "unredacted_us_ssn_pii_detected" in neg_issues
    assert "unredacted_card_number_pii_detected" in neg_issues
    assert "unredacted_secret_token_prefix_detected" in neg_issues
    assert any("unredacted_inline_secret_kv_detected" in x for x in neg_issues)
    assert "unredacted_url_userinfo_detected" in neg_issues

    # 긍정 대조군: ApplicationState·Request·Response·Cookie·Bundle 전 필드에 합성 PII를 투입해도 생성 시 자동 마스킹
    bundle = NormalizedObservationBundle(
        bundle_id=f"obs-{syn_tok}",
        target_app_id=f"app-{syn_email}",
        target_app_version=f"v1-{syn_phone}",
        collector_kind="playwright_cdp",
        collected_at_utc="2026-12-16T05:50:00Z",
        network_events=(
            NormalizedNetworkEvent(
                event_id="ev-pii-1",
                collector_kind="playwright_cdp",
                request=NormalizedHttpRequest(
                    request_id=f"req-{syn_tok}",
                    method="GET",
                    raw_url=f"http://127.0.0.1:8000/users/{syn_email}?phone={syn_phone}&ssn={syn_ssn}",
                    canonical_path=f"/users/{syn_email}/{syn_rrn}",
                    query_param_names=(syn_email,),
                    body_field_names=(f"card_{syn_card}",),
                    content_type=f"application/json; passcode=syn-raw-secret",
                    actor_role_id=syn_email,
                    assigned_actor_role_id=syn_phone,
                ),
                response=NormalizedHttpResponse(
                    first_status_code=200,
                    final_status_code=200,
                    final_url=f"http://127.0.0.1:8000/users/syn.person%40example.test",
                    observed_resource_ids=(f"res:{syn_rrn}", f"card:{syn_card}"),
                    set_cookie_flags=(
                        CookieSecurityFlags(cookie_name=f"ck_{syn_tok}", path=f"/{syn_email}"),
                    ),
                ),
            ),
        ),
        application_states=(
            NormalizedApplicationState(
                route_path=f"/profile/{syn_email}?token={syn_tok}",
                page_title=f"Profile {syn_rrn} / {syn_ssn}",
                actor_role_id=syn_email,
                assigned_actor_role_id=syn_phone,
                auth_state="authenticated",
                auth_state_basis=f"card={syn_card} passcode=syn-raw-secret",
                visible_form_actions=(f"/submit?email={syn_email}&phone={syn_phone}",),
                visible_api_endpoints=(f"/api/users/{syn_email}", f"/api/id/{syn_rrn}"),
                local_storage_key_names=(f"ls_{syn_email}", f"tok_{syn_tok}"),
                session_storage_key_names=(f"ss_{syn_phone}", f"card_{syn_card}"),
                cookie_flags=(CookieSecurityFlags(cookie_name=f"sid_{syn_ssn}", path=f"/{syn_phone}"),),
            ),
        ),
        unmeasured_cost_notes=(f"note with {syn_email} and {syn_rrn}",),
    )

    audit = audit_observation_bundle_protection(bundle)
    assert audit["passed"] is True, f"Bundle protection failed: {audit}"
    serialized = json.dumps(bundle.model_dump(mode="json"), ensure_ascii=False)
    for raw_secret in (syn_email, syn_phone, syn_rrn, syn_ssn, syn_card, syn_tok, "syn-raw-secret"):
        assert raw_secret not in serialized


# ---------------------------------------------------------------------------
# [P1-1] 실행 환경 초기화 계보 일치(동일/상이 시드) 및 초기화 실패 시 임시 자원 정리
# ---------------------------------------------------------------------------


def test_p1_1_reset_lineage_same_and_cross_seed_and_init_failure_cleanup(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """동일 시드 재현성, 상이 시드 데이터·policy_version·감사 계보 일치, 초기화 실패 시 임시 자원 정리를 검증한다."""
    blueprint = build_default_stack_a_blueprint()
    stack_a = next(s for s in DEFAULT_V43_STACK_CATALOG if s.stack_id == "stack_a_react_ts_fastapi_sqlite")
    mgr = StackALifecycleManager(purpose="dev")
    handle_4301 = mgr.boot(blueprint, stack_a, seed=4301)

    try:
        sha_4301 = mgr.get_current_db_state_sha256(handle_4301)
        assert handle_4301.active_seed == 4301
        assert handle_4301.policy_version == f"{blueprint.version}-seed4301"

        # 다른 시드(4302)로 reset_state -> DB 데이터·핸들·/api/health·감사 policy_version 모두 4302로 동기화
        handle_4302 = mgr.reset_state(handle_4301, seed=4302)
        sha_4302 = mgr.get_current_db_state_sha256(handle_4302)
        assert sha_4302 != sha_4301
        assert handle_4302.active_seed == 4302
        assert handle_4302.policy_version == f"{blueprint.version}-seed4302"

        with httpx.Client(base_url=handle_4302.backend_base_url, timeout=2.0) as client:
            h_resp = client.get("/api/health").json()
        assert h_resp["seed"] == 4302
        assert h_resp["policy_version"] == f"{blueprint.version}-seed4302"

        meta = mgr.get_active_runtime_metadata(handle_4302)
        assert meta["active_seed"] == 4302
        assert meta["policy_version"] == f"{blueprint.version}-seed4302"

        audits = mgr.collect_raw_audit_events(handle_4302)
        assert len(audits) >= 1
        assert all(ev["policy_version"] == f"{blueprint.version}-seed4302" for ev in audits)

        # 원래 시드(4301)로 복구 시 초기 해시와 완전 일치
        handle_back = mgr.reset_state(handle_4302, seed=4301)
        assert mgr.get_current_db_state_sha256(handle_back) == sha_4301
        assert handle_back.policy_version == f"{blueprint.version}-seed4301"
    finally:
        mgr.stop(handle_4301)

    assert not Path(handle_4301.sqlite_db_path).exists()

    # 초기화 실패 시 임시 디렉터리 누수 없음 확인
    isolated_tmp = tmp_path / "fail_tmp"
    isolated_tmp.mkdir()
    monkeypatch.setattr(tempfile, "gettempdir", lambda: str(isolated_tmp))

    failing_mgr = StackALifecycleManager(purpose="dev")

    def _boom(*args, **kwargs):  # type: ignore[no-untyped-def]
        raise RuntimeError("Simulated DB initialization failure")

    monkeypatch.setattr(failing_mgr.db_adapter, "initialize_and_seed", _boom)
    with pytest.raises(RuntimeError, match="Simulated DB initialization failure"):
        failing_mgr.boot(blueprint, stack_a, seed=4399)
    assert list(isolated_tmp.iterdir()) == []


# ---------------------------------------------------------------------------
# [P1-2] Stack D 허용 목적 화이트리스트 + 요청 ID 전체/비대상/상태확인/결측/중복/일치 분리
# ---------------------------------------------------------------------------


@pytest.mark.fast
def test_p1_2_stack_d_strict_allowlist_and_request_id_audit_breakdown() -> None:
    """Stack D는 오직 final_generalization_eval만 허용하고 미정의 목적을 거부하며, 감사 대조 지표를 분리 집계한다."""
    stack_a = next(s for s in DEFAULT_V43_STACK_CATALOG if s.stack_id == "stack_a_react_ts_fastapi_sqlite")
    stack_d = next(s for s in DEFAULT_V43_STACK_CATALOG if s.stack_id == "stack_d_vue_express_sqlite_eval_only")

    # 미정의 목적은 모든 스택에서 거부(ValueError)
    with pytest.raises(ValueError):
        assert_stack_allowed_for_purpose(stack_d, "staging_eval")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        assert_stack_allowed_for_purpose(stack_a, "unknown_purpose")  # type: ignore[arg-type]
    # Stack D는 final_generalization_eval 외 모든 정의된 목적 거부(PermissionError)
    for bad_purpose in ("dev", "train", "curriculum", "experience_memory"):
        with pytest.raises(PermissionError):
            assert_stack_allowed_for_purpose(stack_d, bad_purpose)  # type: ignore[arg-type]
    assert_stack_allowed_for_purpose(stack_d, "final_generalization_eval")

    # 요청 ID 분리 집계(전체 5 = 비대상 1 + 상태확인 1 + 정상업무 3[일치 1, 중복 1, 결측 1])
    b = NormalizedObservationBundle(
        bundle_id="obs-corr-test",
        target_app_id="corr-app",
        collector_kind="httpx_client",
        collected_at_utc="2026-12-16T05:55:00Z",
        network_events=(
            NormalizedNetworkEvent(
                event_id="e1-static",
                collector_kind="httpx_client",
                request=NormalizedHttpRequest(method="GET", raw_url="http://127.0.0.1/assets/app.js", canonical_path="/assets/app.js"),
                response=NormalizedHttpResponse(first_status_code=200, final_status_code=200, final_url="http://127.0.0.1/assets/app.js"),
            ),
            NormalizedNetworkEvent(
                event_id="e2-health",
                collector_kind="httpx_client",
                request=NormalizedHttpRequest(request_id="rid-health-1", method="GET", raw_url="http://127.0.0.1/api/health", canonical_path="/api/health"),
                response=NormalizedHttpResponse(first_status_code=200, final_status_code=200, final_url="http://127.0.0.1/api/health", response_request_id="rid-health-1"),
            ),
            NormalizedNetworkEvent(
                event_id="e3-biz-match",
                collector_kind="httpx_client",
                request=NormalizedHttpRequest(request_id="rid-biz-1", method="GET", raw_url="http://127.0.0.1/api/rooms", canonical_path="/api/rooms", actor_role_id="syn_alice", assigned_actor_role_id="syn_alice"),
                response=NormalizedHttpResponse(first_status_code=200, final_status_code=200, final_url="http://127.0.0.1/api/rooms", response_request_id="rid-biz-1"),
            ),
            NormalizedNetworkEvent(
                event_id="e4-biz-dup",
                collector_kind="httpx_client",
                request=NormalizedHttpRequest(request_id="rid-biz-1", method="GET", raw_url="http://127.0.0.1/api/rooms", canonical_path="/api/rooms", actor_role_id="syn_alice", assigned_actor_role_id="syn_alice"),
                response=NormalizedHttpResponse(first_status_code=200, final_status_code=200, final_url="http://127.0.0.1/api/rooms", response_request_id="rid-biz-1"),
            ),
            NormalizedNetworkEvent(
                event_id="e5-biz-missing-rid",
                collector_kind="httpx_client",
                request=NormalizedHttpRequest(method="GET", raw_url="http://127.0.0.1/api/bookings", canonical_path="/api/bookings"),
                response=NormalizedHttpResponse(first_status_code=200, final_status_code=200, final_url="http://127.0.0.1/api/bookings"),
            ),
        ),
    )
    raw_audits = [
        {"request_id": "rid-health-1", "actor_role_id": "anonymous", "method": "GET", "path": "/api/health", "status_code": 200, "policy_version": "v1"},
        {"request_id": "rid-biz-1", "actor_role_id": "syn_alice", "method": "GET", "path": "/api/rooms", "status_code": 200, "policy_version": "v1"},
    ]
    corr = correlate_observation_with_audit_events([b], raw_audits)
    s = corr["summary"]
    assert s["total_observed_events_count"] == 5
    assert s["non_target_static_or_page_events_count"] == 1
    assert s["healthcheck_observed_events_count"] == 1
    assert s["business_api_observed_events_count"] == 3
    assert s["missing_request_id_count"] == 1
    assert s["duplicate_request_id_count"] == 1
    assert s["unique_business_request_ids_count"] == 1
    assert s["matched_business_request_ids_count"] == 1
    assert s["sqlite_healthcheck_audit_events_count"] == 1
    assert s["sqlite_business_audit_events_count"] == 1
    assert corr["privacy_audit_passed"] is True


# ---------------------------------------------------------------------------
# [Domain 2] 회의실 예약 및 승인 시스템 (충돌 409 · 승인/반려 · 취소 재개방 · 2도메인 파일럿)
# ---------------------------------------------------------------------------


def test_v43_domain2_meeting_rooms_business_rules_and_two_domain_pilot(tmp_path: Path) -> None:
    """회의실 예약·중복 방지(409)·승인/반려·취소 후 슬롯 재개방·초기화 계보·2도메인 파일럿 덮어쓰기 차단을 검증한다."""
    bp = build_meeting_room_booking_blueprint()
    stack_a = next(s for s in DEFAULT_V43_STACK_CATALOG if s.stack_id == "stack_a_react_ts_fastapi_sqlite")
    mgr = MeetingRoomsLifecycleManager(purpose="dev")
    handle = mgr.boot(bp, stack_a, seed=4411)
    creds = {u["role_id"]: u["passcode"] for u in SYNTHETIC_USERS}

    try:
        # 1) HttpxObservationCollector로 시간 중복 409 + 승인/취소 후 슬롯 재개방 확인
        with httpx.Client(base_url=handle.backend_base_url, timeout=5.0) as c:
            assert c.post("/api/auth/login", json={"role_id": "syn_alice", "passcode": creds["syn_alice"]}).status_code == 200
            # 시드 예약(Room 1, 09-11)과 겹치는 10-12 시도 -> 409 Conflict
            r_conf = c.post(
                "/api/bookings",
                json={
                    "room_id": 1,
                    "booking_date": "2026-12-20",
                    "start_hour": 10,
                    "end_hour": 12,
                    "title": "Overlap Test",
                    "visibility": "team",
                    "attendee_count": 4,
                },
            )
            assert r_conf.status_code == 409

            # 비어있는 15-16 신청 -> pending
            r_ok = c.post(
                "/api/bookings",
                json={
                    "room_id": 1,
                    "booking_date": "2026-12-20",
                    "start_hour": 15,
                    "end_hour": 16,
                    "title": "Clean Slot Booking",
                    "visibility": "team",
                    "attendee_count": 4,
                },
            )
            assert r_ok.status_code == 201
            bid = int(r_ok.json()["booking"]["booking_id"])
            assert r_ok.json()["booking"]["status"] == "pending"
            assert 15 not in c.get("/api/rooms/1/availability?date=2026-12-20").json()["available_hours"]

            # 취소 시 15:00 슬롯 즉시 재개방
            assert c.post(f"/api/bookings/{bid}/cancel").status_code == 200
            assert 15 in c.get("/api/rooms/1/availability?date=2026-12-20").json()["available_hours"]

        # 2) 상이 시드(4412) 초기화 계보 확인
        sha_4411 = mgr.get_current_db_state_sha256(handle)
        h_4412 = mgr.reset_state(handle, seed=4412)
        assert mgr.get_current_db_state_sha256(h_4412) != sha_4411
        assert h_4412.active_seed == 4412
        assert h_4412.policy_version == f"{bp.version}-seed4412"
    finally:
        mgr.stop(handle)

    assert not Path(handle.sqlite_db_path).exists()

    # 3) 2도메인 통합 파일럿 실행 + 동일 run_id 덮어쓰기 차단 검증
    out = run_stack_a_two_domain_comparison_pilot(run_id="two_domain_pytest_smoke_01", runs_root=tmp_path)
    assert out["result"]["overall_passed"] is True
    assert "/approvals" in out["result"]["domain_2"]["normal_business"]["visited_routes"]
    assert (Path(out["run_dir"]) / "sanitized_audit_correlation.json").is_file()
    with pytest.raises(FileExistsError):
        run_stack_a_two_domain_comparison_pilot(run_id="two_domain_pytest_smoke_01", runs_root=tmp_path)
