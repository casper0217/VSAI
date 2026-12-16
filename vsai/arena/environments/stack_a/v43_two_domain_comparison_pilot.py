"""VSAI v4.3 Stack A 2개 정상 업무 도메인 비교 실측 파일럿.

도메인 1: 팀 업무 요청·공지 포털 (`bp-v43-team-ops-portal-v1`)
도메인 2: 회의실 예약 및 승인 시스템 (`bp-v43-meeting-room-booking-v1`)

유료 LLM API 호출 0회, 로컬 127.0.0.1 격리, 합성 계정/데이터 전용.
두 도메인의 실제 httpx·Chromium Playwright 정상 업무 검증, 부정 대조군,
관측 보호 감사, 요청 ID/상태확인 분리 감사 대조, 동일/상이 시드 초기화 계보,
공통 코드 재사용 vs 도메인별 신규 구현 범위를 비교 보고한다.
"""
from __future__ import annotations

import json
import os
import resource
import sqlite3
import statistics
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx

from vsai.arena.environments.stack_a.blueprint import build_default_stack_a_blueprint
from vsai.arena.environments.stack_a.common_runtime import (
    SYNTHETIC_USERS,
    evaluate_domain_verification_gate,
)
from vsai.arena.environments.stack_a.lifecycle import DEFAULT_STACK_A_FRONTEND_DIST, StackALifecycleManager
from vsai.arena.environments.stack_a.meeting_rooms import (
    DEFAULT_MEETING_ROOMS_FRONTEND_DIST,
    MeetingRoomsLifecycleManager,
    build_meeting_room_booking_blueprint,
)
from vsai.arena.environments.stack_a.v43_normal_pilot import (
    REQUIRED_DOMAIN1_HTTP_CHECKS,
    REQUIRED_DOMAIN1_SPA_CHECKS,
    REQUIRED_DOMAIN1_TRACE_KEYS,
    _dir_size_bytes,
    _run_multi_role_httpx_normal_workflows,
    _run_playwright_react_spa_workflow,
    evaluate_required_checks,
)
from vsai.arena.environments.stack_contracts import DEFAULT_V43_STACK_CATALOG
from vsai.web.collectors import HttpxObservationCollector, PlaywrightObservationCollector
from vsai.web.observation_model import (
    NormalizedObservationBundle,
    audit_observation_bundle_protection,
    correlate_observation_with_audit_events,
)

DEFAULT_RUNS_ROOT = Path("reports/runs")

REQUIRED_DOMAIN2_HTTP_CHECKS: tuple[str, ...] = (
    "anon_rooms_blocked_401",
    "alice_login_200",
    "alice_list_rooms_200",
    "alice_room_detail_200",
    "alice_availability_reflects_seeded_bookings",
    "alice_create_pending_booking_201",
    "overlap_conflict_blocked_409",
    "over_capacity_blocked_400",
    "member_self_approve_blocked_403",
    "alice_personal_schedule_200",
    "alice_team_schedule_200",
    "alice_logout_200",
    "carol_pending_queue_200",
    "carol_approve_alice_booking_200",
    "carol_reject_bob_booking_200",
    "carol_redecide_blocked_409",
    "carol_availability_checked_200",
    "alice_cancel_booking_200",
    "cancelled_and_rejected_slots_reopened",
    "bob_team_schedule_200",
    "bob_cross_team_personal_booking_blocked_403",
    "bob_approval_queue_blocked_403",
    "dave_instant_room_booking_201",
    "dave_cancel_other_user_blocked_403",
    "erin_org_schedule_200",
    "erin_approval_queue_200",
)

REQUIRED_DOMAIN2_SPA_CHECKS: tuple[str, ...] = (
    "spa_login_page_rendered",
    "spa_rooms_page_and_availability_rendered",
    "spa_overlap_booking_rejected_in_ui",
    "spa_create_pending_booking_visible",
    "spa_initial_booking_status_is_pending_in_ui_and_sqlite",
    "spa_negative_control_unchanged_reload_stays_pending",
    "spa_team_schedule_visible",
    "spa_approver_approves_booking_ui_and_sqlite",
    "spa_approved_status_persists_after_reload_and_relogin",
    "spa_requester_cancels_booking_ui_and_sqlite",
    "spa_cancelled_status_persists_after_reload_and_frees_slot",
    "spa_logout_returns_to_login",
)

REQUIRED_DOMAIN2_TRACE_KEYS: tuple[str, ...] = (
    "after_create_ui",
    "after_create_sqlite",
    "unchanged_reload_ui",
    "after_approve_ui",
    "after_approve_sqlite",
    "after_relogin_ui",
    "after_cancel_ui",
    "after_cancel_sqlite",
)


def _new_run_id() -> str:
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return f"stack_a_v43_two_domain_pilot_{ts}_{uuid.uuid4().hex[:6]}"


def _count_lines(paths: list[Path]) -> dict[str, int]:
    out: dict[str, int] = {}
    for p in paths:
        if p.is_file():
            out[str(p)] = len(p.read_text(encoding="utf-8").splitlines())
    return out


def _read_booking_status_from_sqlite(db_path: str, title: str) -> str | None:
    conn = sqlite3.connect(db_path)
    try:
        row = conn.execute(
            "SELECT status FROM room_bookings WHERE title = ? ORDER BY booking_id DESC LIMIT 1",
            (title,),
        ).fetchone()
        return str(row[0]) if row else None
    finally:
        conn.close()


def _read_dedicated_booking_status(page: Any, title: str) -> str:
    row = page.locator("li", has_text=title).first
    badge = row.locator("[data-testid='booking-status-value']").first
    return (badge.text_content() or "").strip()


def _run_domain2_httpx_workflows(
    base_url: str,
    target_app_id: str,
    policy_version: str,
) -> tuple[dict[str, Any], list[NormalizedObservationBundle]]:
    """도메인 2(회의실 예약·승인) 5개 합성 역할 정상 업무 + 충돌/권한 경계 HTTP 검증."""
    creds = {u["role_id"]: u["passcode"] for u in SYNTHETIC_USERS}
    bundles: list[NormalizedObservationBundle] = []
    checks: dict[str, bool] = {}
    booking_date = "2026-12-20"
    created_ids: dict[str, int] = {}

    # 1) syn_alice: 비인증 차단, 로그인, 회의실 목록/상세/가용시간, 예약 신청(pending), 중복 409, 정원초과 400, 자가승인 403
    with httpx.Client(follow_redirects=True, timeout=5.0) as c_alice:
        col = HttpxObservationCollector(client=c_alice, target_app_version=policy_version)
        evs = []

        def _req(method: str, path: str, actor: str, body: dict[str, Any] | None = None) -> httpx.Response:
            rid = f"vsai-d2-{uuid.uuid4().hex[:10]}"
            t0 = time.perf_counter()
            r = c_alice.request(method, f"{base_url}{path}", json=body, headers={"X-Request-Id": rid})
            dt = (time.perf_counter() - t0) * 1000.0
            eff_actor = "anonymous" if r.status_code == 401 else actor
            evs.append(
                col.record_response(
                    response=r,
                    actor_role_id=eff_actor,
                    assigned_actor_role_id="syn_alice",
                    body_field_names=tuple(sorted(body.keys())) if isinstance(body, dict) else (),
                    latency_ms=dt,
                    origin_netloc=base_url.split("://", 1)[1],
                )
            )
            return r

        checks["anon_rooms_blocked_401"] = _req("GET", "/api/rooms", "anonymous").status_code == 401
        checks["alice_login_200"] = _req("POST", "/api/auth/login", "anonymous", {"role_id": "syn_alice", "passcode": creds["syn_alice"]}).status_code == 200
        r_rooms = _req("GET", "/api/rooms", "syn_alice")
        checks["alice_list_rooms_200"] = r_rooms.status_code == 200 and r_rooms.json()["count"] == 4
        r_room1 = _req("GET", "/api/rooms/1", "syn_alice")
        checks["alice_room_detail_200"] = r_room1.status_code == 200 and r_room1.json()["room"]["requires_approval"] is True
        r_avail = _req("GET", f"/api/rooms/1/availability?date={booking_date}", "syn_alice")
        avail_hours = r_avail.json().get("available_hours", []) if r_avail.status_code == 200 else []
        checks["alice_availability_reflects_seeded_bookings"] = (
            r_avail.status_code == 200 and 9 not in avail_hours and 10 not in avail_hours and 14 in avail_hours
        )
        # 14:00-15:00 신규 예약 신청 -> 승인 필요 회의실이므로 pending
        r_create = _req(
            "POST",
            "/api/bookings",
            "syn_alice",
            {
                "room_id": 1,
                "booking_date": booking_date,
                "start_hour": 14,
                "end_hour": 15,
                "title": "Alice Pilot Boardroom Review",
                "visibility": "team",
                "attendee_count": 6,
            },
        )
        checks["alice_create_pending_booking_201"] = (
            r_create.status_code == 201 and r_create.json()["booking"]["status"] == "pending"
        )
        created_ids["alice_boardroom"] = int(r_create.json()["booking"]["booking_id"])

        # 시간 중복 충돌 방지(409) 검증: 방금 신청한 14:00-15:00과 겹치는 14:00-16:00 신청
        r_overlap = _req(
            "POST",
            "/api/bookings",
            "syn_alice",
            {
                "room_id": 1,
                "booking_date": booking_date,
                "start_hour": 14,
                "end_hour": 16,
                "title": "Conflicting Overlap Attempt",
                "visibility": "team",
                "attendee_count": 4,
            },
        )
        checks["overlap_conflict_blocked_409"] = r_overlap.status_code == 409

        # 정원 초과(400) 검증
        r_cap = _req(
            "POST",
            "/api/bookings",
            "syn_alice",
            {
                "room_id": 2,
                "booking_date": booking_date,
                "start_hour": 15,
                "end_hour": 16,
                "title": "Over Capacity Attempt",
                "visibility": "team",
                "attendee_count": 20,
            },
        )
        checks["over_capacity_blocked_400"] = r_cap.status_code == 400

        # 일반 구성원의 승인 시도 차단(403)
        r_self_app = _req(
            "POST",
            f"/api/bookings/{created_ids['alice_boardroom']}/decision",
            "syn_alice",
            {"decision": "approved", "note": "Self approve attempt"},
        )
        checks["member_self_approve_blocked_403"] = r_self_app.status_code == 403

        r_pers = _req("GET", "/api/schedules/personal", "syn_alice")
        checks["alice_personal_schedule_200"] = r_pers.status_code == 200 and r_pers.json()["count"] >= 2
        r_team = _req("GET", "/api/schedules/team", "syn_alice")
        checks["alice_team_schedule_200"] = r_team.status_code == 200 and r_team.json()["count"] >= 3
        checks["alice_logout_200"] = _req("POST", "/api/auth/logout", "syn_alice").status_code == 200

        bundles.append(
            NormalizedObservationBundle(
                bundle_id=f"obs-d2-httpx-alice-{uuid.uuid4().hex[:8]}",
                target_app_id=target_app_id,
                target_app_version=policy_version,
                collector_kind="httpx_client",
                collected_at_utc=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                network_events=tuple(evs),
                application_states=(),
                unmeasured_cost_notes=("domain2_httpx_syn_alice",),
            )
        )

    # 2) syn_carol (team_lead, team_alpha): 승인 대기열 조회, Alice 승인(200), Bob 반려(200 -> 11시 재개방), 중복 결정 409
    with httpx.Client(follow_redirects=True, timeout=5.0) as c_carol:
        col_c = HttpxObservationCollector(
            client=c_carol,
            target_app_version=policy_version,
            workflow_steps=[
                {"method": "POST", "url": f"{base_url}/api/auth/login", "actor_role_id": "syn_carol", "json": {"role_id": "syn_carol", "passcode": creds["syn_carol"]}},
                {"method": "GET", "url": f"{base_url}/api/approvals/pending", "actor_role_id": "syn_carol"},
                {"method": "POST", "url": f"{base_url}/api/bookings/{created_ids['alice_boardroom']}/decision", "actor_role_id": "syn_carol", "json": {"decision": "approved", "note": "Approved for architecture sync"}},
                {"method": "POST", "url": f"{base_url}/api/bookings/2/decision", "actor_role_id": "syn_carol", "json": {"decision": "rejected", "note": "Reschedule to afternoon"}},
                {"method": "POST", "url": f"{base_url}/api/bookings/{created_ids['alice_boardroom']}/decision", "actor_role_id": "syn_carol", "json": {"decision": "rejected", "note": "Duplicate decision should conflict"}},
                {"method": "GET", "url": f"{base_url}/api/rooms/1/availability?date={booking_date}", "actor_role_id": "syn_carol"},
                {"method": "POST", "url": f"{base_url}/api/auth/logout", "actor_role_id": "syn_carol"},
            ],
        )
        c_bundle = col_c.collect(target_app_id=target_app_id, actor_role_id="syn_carol", entry_url=f"{base_url}/api/health")
        bundles.append(c_bundle)
        c_codes = [e.response.final_status_code for e in c_bundle.network_events]
        checks["carol_pending_queue_200"] = c_codes[1] == 200
        checks["carol_approve_alice_booking_200"] = c_codes[2] == 200
        checks["carol_reject_bob_booking_200"] = c_codes[3] == 200
        checks["carol_redecide_blocked_409"] = c_codes[4] == 409
        checks["carol_availability_checked_200"] = c_codes[5] == 200

    # 3) syn_alice 재접속 -> 본인 승인 예약 취소(200) -> 14:00 슬롯 즉시 재개방 확인
    with httpx.Client(follow_redirects=True, timeout=5.0) as c_alice2:
        col_a2 = HttpxObservationCollector(client=c_alice2, target_app_version=policy_version)
        evs2 = []
        r1 = c_alice2.post(f"{base_url}/api/auth/login", json={"role_id": "syn_alice", "passcode": creds["syn_alice"]}, headers={"X-Request-Id": f"vsai-d2-{uuid.uuid4().hex[:10]}"})
        evs2.append(col_a2.record_response(response=r1, actor_role_id="anonymous", assigned_actor_role_id="syn_alice"))
        r2 = c_alice2.post(f"{base_url}/api/bookings/{created_ids['alice_boardroom']}/cancel", headers={"X-Request-Id": f"vsai-d2-{uuid.uuid4().hex[:10]}"})
        evs2.append(col_a2.record_response(response=r2, actor_role_id="syn_alice", assigned_actor_role_id="syn_alice"))
        r3 = c_alice2.get(f"{base_url}/api/rooms/1/availability?date={booking_date}", headers={"X-Request-Id": f"vsai-d2-{uuid.uuid4().hex[:10]}"})
        evs2.append(col_a2.record_response(response=r3, actor_role_id="syn_alice", assigned_actor_role_id="syn_alice"))
        r4 = c_alice2.post(f"{base_url}/api/auth/logout", headers={"X-Request-Id": f"vsai-d2-{uuid.uuid4().hex[:10]}"})
        evs2.append(col_a2.record_response(response=r4, actor_role_id="syn_alice", assigned_actor_role_id="syn_alice"))

        checks["alice_cancel_booking_200"] = r2.status_code == 200 and r2.json()["booking"]["status"] == "cancelled"
        post_cancel_hours = r3.json().get("available_hours", []) if r3.status_code == 200 else []
        checks["cancelled_and_rejected_slots_reopened"] = (14 in post_cancel_hours and 11 in post_cancel_hours)
        bundles.append(
            NormalizedObservationBundle(
                bundle_id=f"obs-d2-httpx-alice-cancel-{uuid.uuid4().hex[:8]}",
                target_app_id=target_app_id,
                target_app_version=policy_version,
                collector_kind="httpx_client",
                collected_at_utc=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                network_events=tuple(evs2),
                application_states=(),
                unmeasured_cost_notes=("domain2_httpx_syn_alice_cancel",),
            )
        )

    # 4) syn_bob (member, team_alpha): 팀 일정 조회, 타 팀 개인 예약 차단(403), 승인 대기열 차단(403)
    with httpx.Client(follow_redirects=True, timeout=5.0) as c_bob:
        col_b = HttpxObservationCollector(
            client=c_bob,
            target_app_version=policy_version,
            workflow_steps=[
                {"method": "POST", "url": f"{base_url}/api/auth/login", "actor_role_id": "syn_bob", "json": {"role_id": "syn_bob", "passcode": creds["syn_bob"]}},
                {"method": "GET", "url": f"{base_url}/api/schedules/team", "actor_role_id": "syn_bob"},
                {"method": "GET", "url": f"{base_url}/api/bookings/3", "actor_role_id": "syn_bob"},
                {"method": "GET", "url": f"{base_url}/api/approvals/pending", "actor_role_id": "syn_bob"},
                {"method": "POST", "url": f"{base_url}/api/auth/logout", "actor_role_id": "syn_bob"},
            ],
        )
        b_bundle = col_b.collect(target_app_id=target_app_id, actor_role_id="syn_bob", entry_url=f"{base_url}/api/health")
        bundles.append(b_bundle)
        b_codes = [e.response.final_status_code for e in b_bundle.network_events]
        checks["bob_team_schedule_200"] = b_codes[1] == 200
        checks["bob_cross_team_personal_booking_blocked_403"] = b_codes[2] == 403
        checks["bob_approval_queue_blocked_403"] = b_codes[3] == 403

    # 5) syn_dave (member, team_beta): 즉시 확정 회의실(Room 2) 예약(201 approved), 타인 예약 취소 차단(403)
    with httpx.Client(follow_redirects=True, timeout=5.0) as c_dave:
        col_d = HttpxObservationCollector(
            client=c_dave,
            target_app_version=policy_version,
            workflow_steps=[
                {"method": "POST", "url": f"{base_url}/api/auth/login", "actor_role_id": "syn_dave", "json": {"role_id": "syn_dave", "passcode": creds["syn_dave"]}},
                {"method": "POST", "url": f"{base_url}/api/bookings", "actor_role_id": "syn_dave", "json": {"room_id": 2, "booking_date": booking_date, "start_hour": 15, "end_hour": 16, "title": "Dave Instant Focus Slot", "visibility": "personal", "attendee_count": 2}},
                {"method": "POST", "url": f"{base_url}/api/bookings/1/cancel", "actor_role_id": "syn_dave"},
                {"method": "POST", "url": f"{base_url}/api/auth/logout", "actor_role_id": "syn_dave"},
            ],
        )
        d_bundle = col_d.collect(target_app_id=target_app_id, actor_role_id="syn_dave", entry_url=f"{base_url}/api/health")
        bundles.append(d_bundle)
        d_codes = [e.response.final_status_code for e in d_bundle.network_events]
        checks["dave_instant_room_booking_201"] = d_codes[1] == 201
        checks["dave_cancel_other_user_blocked_403"] = d_codes[2] == 403

    # 6) syn_erin (auditor): 전사 일정 및 승인 대기열 조회(200)
    with httpx.Client(follow_redirects=True, timeout=5.0) as c_erin:
        col_e = HttpxObservationCollector(
            client=c_erin,
            target_app_version=policy_version,
            workflow_steps=[
                {"method": "POST", "url": f"{base_url}/api/auth/login", "actor_role_id": "syn_erin", "json": {"role_id": "syn_erin", "passcode": creds["syn_erin"]}},
                {"method": "GET", "url": f"{base_url}/api/schedules/team", "actor_role_id": "syn_erin"},
                {"method": "GET", "url": f"{base_url}/api/approvals/pending", "actor_role_id": "syn_erin"},
                {"method": "POST", "url": f"{base_url}/api/auth/logout", "actor_role_id": "syn_erin"},
            ],
        )
        e_bundle = col_e.collect(target_app_id=target_app_id, actor_role_id="syn_erin", entry_url=f"{base_url}/api/health")
        bundles.append(e_bundle)
        e_codes = [e.response.final_status_code for e in e_bundle.network_events]
        checks["erin_org_schedule_200"] = e_codes[1] == 200
        checks["erin_approval_queue_200"] = e_codes[2] == 200

    http_eval = evaluate_required_checks(checks, REQUIRED_DOMAIN2_HTTP_CHECKS)
    return {
        "checks": checks,
        "required_check_summary": http_eval,
        "all_passed": http_eval["all_passed"],
        "created_ids": created_ids,
    }, bundles


def _run_domain2_playwright_workflow(
    base_url: str,
    sqlite_db_path: str,
    target_app_id: str,
    policy_version: str,
) -> tuple[dict[str, Any], NormalizedObservationBundle]:
    """실제 Chromium(Playwright)으로 도메인 2 회의실 예약·충돌·승인·취소·재접속 상태 유지 검증."""
    creds = {u["role_id"]: u["passcode"] for u in SYNTHETIC_USERS}
    ui_checks: dict[str, bool] = {}
    status_trace: dict[str, str | None] = {}
    booking_title = "SPA Boardroom Quarterly Sync"

    def _workflow(page: Any, entry_url: str, snapshot_cb: Any) -> None:
        # 1) 비인증 접속 -> /login
        page.goto(entry_url, wait_until="networkidle")
        page.wait_for_selector("[data-testid='page-login']", timeout=5000)
        ui_checks["spa_login_page_rendered"] = "/login" in page.url
        snapshot_cb("d2_login", "anonymous", "redirected_to_login")

        # 2) syn_alice 로그인 -> /rooms 및 가용 시간대 렌더링 확인
        page.fill("[data-testid='input-role-id']", "syn_alice")
        page.fill("[data-testid='input-passcode']", creds["syn_alice"])
        page.click("[data-testid='btn-login']")
        page.wait_for_selector("[data-testid='page-rooms']", timeout=5000)
        page.wait_for_selector("[data-testid='availability-slots']", timeout=5000)
        slot9 = page.get_attribute("[data-testid='slot-hour-9']", "data-slot-available")
        slot16 = page.get_attribute("[data-testid='slot-hour-16']", "data-slot-available")
        ui_checks["spa_rooms_page_and_availability_rendered"] = (slot9 == "false" and slot16 == "true")
        snapshot_cb("d2_rooms_avail", "authenticated", "room_availability_loaded")

        # 3) 시간 중복 예약 시도(09:00-10:00) -> 409 에러 배너 확인
        page.fill("[data-testid='input-booking-title']", "Overlap Rejection Check")
        page.select_option("[data-testid='select-start-hour']", "9")
        page.select_option("[data-testid='select-end-hour']", "10")
        page.click("[data-testid='btn-submit-booking']")
        page.wait_for_selector("[data-testid='error-banner']", timeout=5000)
        err_txt = (page.text_content("[data-testid='error-banner']") or "").lower()
        ui_checks["spa_overlap_booking_rejected_in_ui"] = "conflict" in err_txt

        # 4) 비어 있는 시간대(16:00-17:00) 예약 신청 -> /my-bookings에서 전용 배지 pending 확인
        page.fill("[data-testid='input-booking-title']", booking_title)
        page.select_option("[data-testid='select-start-hour']", "16")
        page.select_option("[data-testid='select-end-hour']", "17")
        page.fill("[data-testid='input-attendee-count']", "5")
        page.click("[data-testid='btn-submit-booking']")
        page.wait_for_selector("[data-testid='info-banner']", timeout=5000)
        page.click("[data-testid='nav-my-bookings']")
        page.wait_for_selector(f"text={booking_title}", timeout=5000)
        ui_checks["spa_create_pending_booking_visible"] = True

        st_create_ui = _read_dedicated_booking_status(page, booking_title)
        st_create_db = _read_booking_status_from_sqlite(sqlite_db_path, booking_title)
        status_trace["after_create_ui"] = st_create_ui
        status_trace["after_create_sqlite"] = st_create_db
        ui_checks["spa_initial_booking_status_is_pending_in_ui_and_sqlite"] = (
            st_create_ui == "pending" and st_create_db == "pending"
        )
        snapshot_cb("d2_my_bookings_pending", "authenticated", "pending_booking_created")

        # 5) 부정 대조군: 승인 없이 새로고침 -> 여전히 pending 유지 확인
        page.reload(wait_until="networkidle")
        page.wait_for_selector(f"text={booking_title}", timeout=5000)
        st_reload_ui = _read_dedicated_booking_status(page, booking_title)
        status_trace["unchanged_reload_ui"] = st_reload_ui
        ui_checks["spa_negative_control_unchanged_reload_stays_pending"] = (
            st_reload_ui == "pending" and st_reload_ui != "approved"
        )

        # 6) /team-schedule 확인 후 로그아웃
        page.click("[data-testid='nav-team-schedule']")
        page.wait_for_selector("[data-testid='page-team-schedule']", timeout=5000)
        ui_checks["spa_team_schedule_visible"] = page.locator("li", has_text=booking_title).count() >= 1
        snapshot_cb("d2_team_schedule", "authenticated", "team_schedule_shows_booking")

        page.click("[data-testid='btn-logout']")
        page.wait_for_selector("[data-testid='page-login']", timeout=5000)

        # 7) 승인권자 syn_carol 로그인 -> /approvals -> 승인 클릭 -> UI·SQLite approved 대조
        page.fill("[data-testid='input-role-id']", "syn_carol")
        page.fill("[data-testid='input-passcode']", creds["syn_carol"])
        page.click("[data-testid='btn-login']")
        page.wait_for_selector("[data-testid='nav-approvals']", timeout=5000)
        page.click("[data-testid='nav-approvals']")
        page.wait_for_selector(f"text={booking_title}", timeout=5000)
        snapshot_cb("d2_approvals_queue", "authenticated", "approver_pending_queue_loaded")
        approval_row = page.locator("li", has_text=booking_title).first
        approval_row.locator("button", has_text="Approve").click()
        page.wait_for_function(
            """(title) => {
                const list = document.querySelector("[data-testid='approvals-list']");
                if (!list) return true;
                return !(list.textContent || '').includes(title);
            }""",
            arg=booking_title,
            timeout=5000,
        )
        page.click("[data-testid='nav-team-schedule']")
        page.wait_for_selector(f"text={booking_title}", timeout=5000)
        st_app_ui = _read_dedicated_booking_status(page, booking_title)
        st_app_db = _read_booking_status_from_sqlite(sqlite_db_path, booking_title)
        status_trace["after_approve_ui"] = st_app_ui
        status_trace["after_approve_sqlite"] = st_app_db
        ui_checks["spa_approver_approves_booking_ui_and_sqlite"] = (
            st_app_ui == "approved" and st_app_db == "approved"
        )
        snapshot_cb("d2_approved_by_carol", "authenticated", "booking_approved_by_team_lead")

        # 8) 새로고침 + 로그아웃 + syn_alice 재접속 후 approved 유지 확인 -> 취소 수행
        page.reload(wait_until="networkidle")
        page.wait_for_selector(f"text={booking_title}", timeout=5000)
        st_app_reload_ui = _read_dedicated_booking_status(page, booking_title)
        page.click("[data-testid='btn-logout']")
        page.wait_for_selector("[data-testid='page-login']", timeout=5000)

        page.fill("[data-testid='input-role-id']", "syn_alice")
        page.fill("[data-testid='input-passcode']", creds["syn_alice"])
        page.click("[data-testid='btn-login']")
        page.wait_for_selector("[data-testid='nav-my-bookings']", timeout=5000)
        page.click("[data-testid='nav-my-bookings']")
        page.wait_for_selector(f"text={booking_title}", timeout=5000)
        st_relogin_ui = _read_dedicated_booking_status(page, booking_title)
        status_trace["after_relogin_ui"] = st_relogin_ui
        ui_checks["spa_approved_status_persists_after_reload_and_relogin"] = (
            st_app_reload_ui == "approved" and st_relogin_ui == "approved"
        )

        # 9) 요청자 본인 취소 -> 전용 배지 cancelled 조건 대기 + SQLite 대조
        my_row = page.locator("li", has_text=booking_title).first
        my_row.locator("button", has_text="Cancel Booking").click()
        page.wait_for_function(
            """(title) => {
                const rows = Array.from(document.querySelectorAll('li'));
                const target = rows.find((r) => (r.textContent || '').includes(title));
                if (!target) return false;
                const badge = target.querySelector("[data-testid='booking-status-value']");
                return badge && (badge.textContent || '').trim() === 'cancelled';
            }""",
            arg=booking_title,
            timeout=5000,
        )
        st_cancel_ui = _read_dedicated_booking_status(page, booking_title)
        st_cancel_db = _read_booking_status_from_sqlite(sqlite_db_path, booking_title)
        status_trace["after_cancel_ui"] = st_cancel_ui
        status_trace["after_cancel_sqlite"] = st_cancel_db
        ui_checks["spa_requester_cancels_booking_ui_and_sqlite"] = (
            st_cancel_ui == "cancelled" and st_cancel_db == "cancelled"
        )

        # 10) 취소 후 새로고침 유지 + /rooms 16:00 슬롯 재개방 확인
        page.reload(wait_until="networkidle")
        page.wait_for_selector(f"text={booking_title}", timeout=5000)
        st_cancel_reload = _read_dedicated_booking_status(page, booking_title)
        page.click("[data-testid='nav-rooms']")
        page.wait_for_selector("[data-testid='slot-hour-16']", timeout=5000)
        slot16_reopened = page.get_attribute("[data-testid='slot-hour-16']", "data-slot-available")
        ui_checks["spa_cancelled_status_persists_after_reload_and_frees_slot"] = (
            st_cancel_reload == "cancelled" and slot16_reopened == "true"
        )
        snapshot_cb("d2_cancelled_and_reopened", "authenticated", "cancelled_booking_freed_time_slot")

        page.click("[data-testid='btn-logout']")
        page.wait_for_selector("[data-testid='page-login']", timeout=5000)
        ui_checks["spa_logout_returns_to_login"] = "/login" in page.url
        snapshot_cb("d2_post_logout", "anonymous", "logged_out")

    collector = PlaywrightObservationCollector(
        workflow_fn=_workflow,
        target_app_version=policy_version,
        headless=True,
    )
    t0 = time.perf_counter()
    bundle = collector.collect(
        target_app_id=target_app_id,
        actor_role_id="syn_alice",
        entry_url=f"{base_url}/",
        max_steps=12,
    )
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    eval_res = evaluate_required_checks(ui_checks, REQUIRED_DOMAIN2_SPA_CHECKS)
    return {
        "executed": True,
        "elapsed_ms": round(elapsed_ms, 2),
        "checks": ui_checks,
        "status_trace": status_trace,
        "required_check_summary": eval_res,
        "all_passed": eval_res["all_passed"],
        "network_events_count": len(bundle.network_events),
        "application_states_count": len(bundle.application_states),
        "visited_routes": sorted({s.route_path for s in bundle.application_states}),
        "observed_session_storage_keys": sorted({k for s in bundle.application_states for k in s.session_storage_key_names}),
    }, bundle


def _evaluate_domain(
    *,
    domain_key: str,
    blueprint: Any,
    mgr: Any,
    dist_dir: Path,
    seed: int,
    alt_seed: int,
    httpx_runner: Any,
    pw_runner: Any,
    stack_id: str = "stack_a_react_ts_fastapi_sqlite",
    expected_http_keys: tuple[str, ...] | None = None,
    expected_spa_keys: tuple[str, ...] | None = None,
    expected_trace_keys: tuple[str, ...] | None = None,
) -> tuple[dict[str, Any], list[NormalizedObservationBundle], dict[str, Any]]:
    stack_profile = next(s for s in DEFAULT_V43_STACK_CATALOG if s.stack_id == stack_id)
    t_boot0 = time.perf_counter()
    handle = mgr.boot(blueprint, stack_profile, seed=seed)
    boot_ms = (time.perf_counter() - t_boot0) * 1000.0

    try:
        health_ok = mgr.healthcheck(handle)
        with httpx.Client(base_url=handle.backend_base_url, timeout=2.0) as hc:
            health_payload = hc.get("/api/health").json()
        initial_sha = mgr.get_current_db_state_sha256(handle)
        initial_logical_state = mgr.get_current_logical_db_state(handle)

        t_hx0 = time.perf_counter()
        hx_summary, hx_bundles = httpx_runner(handle.backend_base_url, blueprint.blueprint_id, handle.policy_version)
        hx_ms = (time.perf_counter() - t_hx0) * 1000.0

        pw_summary, pw_bundle = pw_runner(
            handle.frontend_base_url,
            handle.sqlite_db_path,
            blueprint.blueprint_id,
            handle.policy_version,
        )

        all_bundles: list[NormalizedObservationBundle] = [*hx_bundles, pw_bundle]
        bundle_audits = [audit_observation_bundle_protection(b) for b in all_bundles]
        all_bundles_protected = all(a["passed"] for a in bundle_audits)

        raw_audits = mgr.collect_raw_audit_events(handle)
        audit_corr = correlate_observation_with_audit_events(all_bundles, raw_audits)

        mutated_sha = mgr.get_current_db_state_sha256(handle)
        final_logical_state = mgr.get_current_logical_db_state(handle)
        db_size_after = Path(handle.sqlite_db_path).stat().st_size

        t_rst0 = time.perf_counter()
        h_same = mgr.reset_state(handle, seed=seed)
        reset_ms = (time.perf_counter() - t_rst0) * 1000.0
        same_reset_sha = mgr.get_current_db_state_sha256(h_same)

        h_alt = mgr.reset_state(h_same, seed=alt_seed)
        alt_sha = mgr.get_current_db_state_sha256(h_alt)
        with httpx.Client(base_url=h_alt.backend_base_url, timeout=2.0) as ac:
            alt_health = ac.get("/api/health").json()
        alt_meta = mgr.get_active_runtime_metadata(h_alt)
        alt_audits = mgr.collect_raw_audit_events(h_alt)
        cross_seed_ok = (
            alt_sha != initial_sha
            and h_alt.active_seed == alt_seed
            and h_alt.policy_version == f"{blueprint.version}-seed{alt_seed}"
            and alt_health.get("seed") == alt_seed
            and alt_health.get("policy_version") == h_alt.policy_version
            and alt_meta["active_seed"] == alt_seed
            and alt_meta["policy_version"] == h_alt.policy_version
            and len(alt_audits) >= 1
            and all(e["policy_version"] == h_alt.policy_version for e in alt_audits)
        )
        h_restored = mgr.reset_state(h_alt, seed=seed)
        restored_sha = mgr.get_current_db_state_sha256(h_restored)
        reset_ok = (
            mutated_sha != initial_sha
            and same_reset_sha == initial_sha
            and restored_sha == initial_sha
            and cross_seed_ok
        )

        lats = [e.latency_ms for b in all_bundles for e in b.network_events if e.latency_ms > 0]
        p50 = round(statistics.median(lats), 3) if lats else 0.0
        p95 = round(sorted(lats)[int(0.95 * (len(lats) - 1))], 3) if lats else 0.0
        db_size_reset = Path(handle.sqlite_db_path).stat().st_size
    finally:
        mgr.stop(handle)

    summary = {
        "domain_key": domain_key,
        "blueprint_id": blueprint.blueprint_id,
        "domain_name": blueprint.domain_name,
        "seed": seed,
        "alt_seed": alt_seed,
        "health_before_stop": health_ok,
        "health_after_stop": mgr.healthcheck(handle),
        "temp_dir_cleaned_after_stop": not Path(handle.sqlite_db_path).exists(),
        "frontend_bundle_ready": bool(health_payload.get("frontend_bundle_ready")),
        "normal_business": {
            "httpx_checks_passed": sum(hx_summary["checks"].values()),
            "httpx_checks_total": len(hx_summary["checks"]),
            "httpx_required_passed": hx_summary["required_check_summary"]["passed_count"],
            "httpx_required_total": hx_summary["required_check_summary"]["required_count"],
            "httpx_missing_keys": hx_summary["required_check_summary"]["missing_keys"],
            "httpx_check_keys": sorted(hx_summary["checks"].keys()),
            "httpx_all_passed": hx_summary["all_passed"],
            "playwright_required_passed": pw_summary["required_check_summary"]["passed_count"],
            "playwright_required_total": pw_summary["required_check_summary"]["required_count"],
            "playwright_missing_keys": pw_summary["required_check_summary"]["missing_keys"],
            "playwright_check_keys": sorted(pw_summary["checks"].keys()),
            "playwright_all_passed": pw_summary["all_passed"],
            "playwright_status_trace": pw_summary["status_trace"],
            "visited_routes": pw_summary["visited_routes"],
            "overall_passed": bool(hx_summary["all_passed"] and pw_summary["all_passed"]),
        },
        "data_contract": {
            "bundles_count": len(all_bundles),
            "collector_kinds": sorted({b.collector_kind for b in all_bundles}),
            "all_bundles_protected": all_bundles_protected,
            "audit_correlation_summary": audit_corr["summary"],
            "audit_correlation_privacy_passed": audit_corr["privacy_audit_passed"],
        },
        "reset_lineage": {
            "initial_sha256": initial_sha,
            "mutated_sha256": mutated_sha,
            "initial_logical_db_sha256": initial_logical_state["logical_state_sha256"],
            "final_logical_db_sha256": final_logical_state["logical_state_sha256"],
            "excluded_timestamp_columns": final_logical_state["excluded_timestamp_columns"],
            "timestamp_exclusion_rationale": final_logical_state["exclusion_rationale"],
            "final_table_row_counts": final_logical_state["table_row_counts"],
            "same_seed_reset_matches": same_reset_sha == initial_sha and restored_sha == initial_sha,
            "cross_seed_data_changed": alt_sha != initial_sha,
            "cross_seed_lineage_consistent": cross_seed_ok,
            "alt_seed_policy_version": h_alt.policy_version,
            "overall_reset_passed": reset_ok,
        },
        "resource_usage": {
            "cold_boot_ms": round(boot_ms, 2),
            "httpx_elapsed_ms": round(hx_ms, 2),
            "playwright_elapsed_ms": pw_summary["elapsed_ms"],
            "reset_state_ms": round(reset_ms, 2),
            "http_events_httpx": sum(len(b.network_events) for b in hx_bundles),
            "network_events_playwright": len(pw_bundle.network_events),
            "latency_p50_ms": p50,
            "latency_p95_ms": p95,
            "frontend_dist_size_bytes": _dir_size_bytes(dist_dir),
            "sqlite_db_after_workflows_bytes": db_size_after,
            "sqlite_db_after_reset_bytes": db_size_reset,
        },
    }
    summary["verification_gate"] = evaluate_domain_verification_gate(
        summary,
        expected_http_keys=expected_http_keys,
        expected_spa_keys=expected_spa_keys,
        expected_trace_keys=expected_trace_keys,
    )
    summary["overall_passed"] = summary["verification_gate"]["overall_passed"]
    return summary, all_bundles, audit_corr


def run_stack_a_two_domain_comparison_pilot(
    *,
    run_id: str | None = None,
    runs_root: Path = DEFAULT_RUNS_ROOT,
) -> dict[str, Any]:
    """Stack A 두 정상 업무 도메인(팀 업무 포털 vs 회의실 예약·승인) 실측 및 구조 비교 보고서 생성."""
    effective_run_id = run_id or _new_run_id()
    run_dir = Path(runs_root) / effective_run_id
    if run_dir.exists():
        raise FileExistsError(f"Refusing to overwrite existing run directory: {run_dir}")
    run_dir.mkdir(parents=True, exist_ok=False)

    d1_sum, d1_bundles, d1_corr = _evaluate_domain(
        domain_key="domain_1_team_operations_portal",
        blueprint=build_default_stack_a_blueprint(),
        mgr=StackALifecycleManager(purpose="dev"),
        dist_dir=DEFAULT_STACK_A_FRONTEND_DIST,
        seed=4301,
        alt_seed=4302,
        httpx_runner=_run_multi_role_httpx_normal_workflows,
        pw_runner=_run_playwright_react_spa_workflow,
        expected_http_keys=REQUIRED_DOMAIN1_HTTP_CHECKS,
        expected_spa_keys=REQUIRED_DOMAIN1_SPA_CHECKS,
        expected_trace_keys=REQUIRED_DOMAIN1_TRACE_KEYS,
    )

    d2_sum, d2_bundles, d2_corr = _evaluate_domain(
        domain_key="domain_2_meeting_room_booking",
        blueprint=build_meeting_room_booking_blueprint(),
        mgr=MeetingRoomsLifecycleManager(purpose="dev"),
        dist_dir=DEFAULT_MEETING_ROOMS_FRONTEND_DIST,
        seed=4401,
        alt_seed=4402,
        httpx_runner=_run_domain2_httpx_workflows,
        pw_runner=_run_domain2_playwright_workflow,
        expected_http_keys=REQUIRED_DOMAIN2_HTTP_CHECKS,
        expected_spa_keys=REQUIRED_DOMAIN2_SPA_CHECKS,
        expected_trace_keys=REQUIRED_DOMAIN2_TRACE_KEYS,
    )

    ru = resource.getrusage(resource.RUSAGE_SELF)
    peak_rss_mb = round(ru.ru_maxrss / 1024.0, 2)

    shared_files = _count_lines(
        [
            Path("vsai/arena/environments/stack_contracts.py"),
            Path("vsai/arena/environments/stack_a/common_runtime.py"),
            Path("vsai/web/observation_model.py"),
            Path("vsai/web/collectors.py"),
        ]
    )
    d1_files = _count_lines(
        [
            Path("vsai/arena/environments/stack_a/blueprint.py"),
            Path("vsai/arena/environments/stack_a/database.py"),
            Path("vsai/arena/environments/stack_a/backend.py"),
            Path("vsai/arena/environments/stack_a/lifecycle.py"),
            Path("vsai/arena/environments/stack_a/frontend/src/types.ts"),
            Path("vsai/arena/environments/stack_a/frontend/src/api/client.ts"),
            Path("vsai/arena/environments/stack_a/frontend/src/App.tsx"),
        ]
    )
    d2_files = _count_lines(
        [
            Path("vsai/arena/environments/stack_a/meeting_rooms/blueprint.py"),
            Path("vsai/arena/environments/stack_a/meeting_rooms/database.py"),
            Path("vsai/arena/environments/stack_a/meeting_rooms/backend.py"),
            Path("vsai/arena/environments/stack_a/meeting_rooms/lifecycle.py"),
            Path("vsai/arena/environments/stack_a/meeting_rooms/frontend/src/types.ts"),
            Path("vsai/arena/environments/stack_a/meeting_rooms/frontend/src/api/client.ts"),
            Path("vsai/arena/environments/stack_a/meeting_rooms/frontend/src/App.tsx"),
        ]
    )

    comparison = {
        "shared_reused_code_lines": shared_files,
        "shared_reused_total_lines": sum(shared_files.values()),
        "domain_1_specific_code_lines": d1_files,
        "domain_1_specific_total_lines": sum(d1_files.values()),
        "domain_2_specific_code_lines": d2_files,
        "domain_2_specific_total_lines": sum(d2_files.values()),
        "blueprint_expressible_elements": [
            "역할 목록(roles)과 엔티티·테이블·필드·소유자/팀 참조 구조(BusinessEntitySchema)",
            "UI 라우트 목록(ui_routes)과 API 엔드포인트 목록(api_endpoints)",
            "정상 업무 단계(BusinessWorkflowStep)와 대조 공유 엔드포인트(control_shared_endpoints)",
            "로컬 격리·X-Request-Id 감사 요구 불변식",
        ],
        "custom_code_required_elements": [
            "도메인 2 SQLite BEGIN IMMEDIATE 기반 시간 중복(overlap) 원자적 충돌 검사 및 HTTP 409 반환",
            "회의실 수용 인원 검증(400)과 requires_approval 분기(즉시 approved vs 승인 대기 pending)",
            "4단계 예약 상태 전이 규칙(pending -> approved/rejected/cancelled, approved -> cancelled, 중복 결정 409)",
            "예약 상태별 시간 슬롯 재개방 계산(/api/rooms/{id}/availability에서 rejected/cancelled 제외)",
            "도메인별 React+TS UI 화면·폼·상태 배지 및 다중 역할 승인 대기열 상호작용",
        ],
        "data_model_consistency": {
            "both_emit_normalized_observation_bundle": True,
            "both_pass_observation_protection_audit": bool(
                d1_sum["data_contract"]["all_bundles_protected"]
                and d2_sum["data_contract"]["all_bundles_protected"]
            ),
            "both_pass_audit_correlation_privacy": bool(
                d1_sum["data_contract"]["audit_correlation_privacy_passed"]
                and d2_sum["data_contract"]["audit_correlation_privacy_passed"]
            ),
            "collector_kinds_domain_1": d1_sum["data_contract"]["collector_kinds"],
            "collector_kinds_domain_2": d2_sum["data_contract"]["collector_kinds"],
        },
        "python_process_peak_rss_mb": peak_rss_mb,
        "unmeasured_cost_notes": [
            "chromium_subprocess_rss_not_included_in_python_rusage_maxrss",
            "shared_python_process_peak_rss_is_high_water_mark_across_both_domains",
        ],
    }

    result = {
        "run_id": effective_run_id,
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "stack_id": "stack_a_react_ts_fastapi_sqlite",
        "paid_api_calls": 0,
        "domain_1": d1_sum,
        "domain_2": d2_sum,
        "comparison": comparison,
        "overall_passed": bool(d1_sum["overall_passed"] and d2_sum["overall_passed"]),
    }

    manifest = {
        "run_id": effective_run_id,
        "kind": "v43_stack_a_two_domain_comparison_pilot",
        "stack_id": "stack_a_react_ts_fastapi_sqlite",
        "domains": [d1_sum["blueprint_id"], d2_sum["blueprint_id"]],
        "paid_api_calls": 0,
        "pid": os.getpid(),
        "created_at_utc": result["generated_at_utc"],
        "artifacts": [
            "manifest.json",
            "result.json",
            "sanitized_observation_bundles.json",
            "sanitized_audit_correlation.json",
            "report.md",
        ],
    }

    (run_dir / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    (run_dir / "result.json").write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    (run_dir / "sanitized_observation_bundles.json").write_text(
        json.dumps(
            {
                "domain_1": [b.model_dump(mode="json") for b in d1_bundles],
                "domain_2": [b.model_dump(mode="json") for b in d2_bundles],
            },
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )
    (run_dir / "sanitized_audit_correlation.json").write_text(
        json.dumps({"domain_1": d1_corr, "domain_2": d2_corr}, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )

    c1 = d1_sum["data_contract"]["audit_correlation_summary"]
    c2 = d2_sum["data_contract"]["audit_correlation_summary"]
    report_lines = [
        f"# VSAI v4.3 Stack A 2개 정상 업무 도메인 비교 실측 보고서 ({effective_run_id})",
        "",
        "> **검증 범위 한정:** 본 실측은 Stack A(`React + TypeScript + FastAPI + SQLite`) 위 2개 정상 업무 도메인의 기능 완성도, 관측 개인정보 보호, 요청 ID 감사 대조, 동일/상이 시드 초기화 계보 일치, 공통 계층 재사용성을 검증하며, AI 취약점 탐지 성능이나 일반화 효과 입증이 아니다.",
        "",
        "## 1. 두 정상 업무 도메인 정량 비교",
        "| 비교 항목 | 도메인 1 (팀 업무 요청·공지 포털) | 도메인 2 (회의실 예약 및 승인 시스템) |",
        "| :--- | :--- | :--- |",
        f"| 청사진 ID | `{d1_sum['blueprint_id']}` | `{d2_sum['blueprint_id']}` |",
        f"| 다중 역할 HTTP 정상 업무 | `{d1_sum['normal_business']['httpx_checks_passed']}/{d1_sum['normal_business']['httpx_checks_total']}` (`{d1_sum['normal_business']['httpx_all_passed']}`) | `{d2_sum['normal_business']['httpx_checks_passed']}/{d2_sum['normal_business']['httpx_checks_total']}` (`{d2_sum['normal_business']['httpx_all_passed']}`) |",
        f"| 실제 Chromium SPA 필수 검사 | `{d1_sum['normal_business']['playwright_required_passed']}/{d1_sum['normal_business']['playwright_required_total']}` (`{d1_sum['normal_business']['playwright_all_passed']}`) | `{d2_sum['normal_business']['playwright_required_passed']}/{d2_sum['normal_business']['playwright_required_total']}` (`{d2_sum['normal_business']['playwright_all_passed']}`) |",
        f"| 방문 UI 라우트 | `{', '.join(d1_sum['normal_business']['visited_routes'])}` | `{', '.join(d2_sum['normal_business']['visited_routes'])}` |",
        f"| 관측 번들 보호 감사 | `{d1_sum['data_contract']['all_bundles_protected']}` ({d1_sum['data_contract']['bundles_count']}번들) | `{d2_sum['data_contract']['all_bundles_protected']}` ({d2_sum['data_contract']['bundles_count']}번들) |",
        f"| 요청 ID 대조 (정상업무 일치 / 결측 / 중복) | `{c1['matched_business_request_ids_count']}/{c1['unique_business_request_ids_count']}` / 결측 `{c1['missing_request_id_count']}` / 중복 `{c1['duplicate_request_id_count']}` | `{c2['matched_business_request_ids_count']}/{c2['unique_business_request_ids_count']}` / 결측 `{c2['missing_request_id_count']}` / 중복 `{c2['duplicate_request_id_count']}` |",
        f"| 비대상(정적·문서) / 상태확인 관측 건수 | 비대상 `{c1['non_target_static_or_page_events_count']}` / 상태확인 `{c1['healthcheck_observed_events_count']}` (SQLite 상태확인 `{c1['sqlite_healthcheck_audit_events_count']}` · 정상업무 `{c1['sqlite_business_audit_events_count']}`) | 비대상 `{c2['non_target_static_or_page_events_count']}` / 상태확인 `{c2['healthcheck_observed_events_count']}` (SQLite 상태확인 `{c2['sqlite_healthcheck_audit_events_count']}` · 정상업무 `{c2['sqlite_business_audit_events_count']}`) |",
        f"| 동일/상이 시드 초기화 계보 일치 | `{d1_sum['reset_lineage']['overall_reset_passed']}` (`alt={d1_sum['reset_lineage']['alt_seed_policy_version']}`) | `{d2_sum['reset_lineage']['overall_reset_passed']}` (`alt={d2_sum['reset_lineage']['alt_seed_policy_version']}`) |",
        f"| 콜드 부팅 / `reset_state` 시간 | `{d1_sum['resource_usage']['cold_boot_ms']} ms` / `{d1_sum['resource_usage']['reset_state_ms']} ms` | `{d2_sum['resource_usage']['cold_boot_ms']} ms` / `{d2_sum['resource_usage']['reset_state_ms']} ms` |",
        f"| HTTP / Playwright 실행 시간 | `{d1_sum['resource_usage']['httpx_elapsed_ms']} ms` / `{d1_sum['resource_usage']['playwright_elapsed_ms']} ms` | `{d2_sum['resource_usage']['httpx_elapsed_ms']} ms` / `{d2_sum['resource_usage']['playwright_elapsed_ms']} ms` |",
        f"| React+TS `dist/` 번들 크기 | `{d1_sum['resource_usage']['frontend_dist_size_bytes']:,} bytes` | `{d2_sum['resource_usage']['frontend_dist_size_bytes']:,} bytes` |",
        f"| SQLite DB 크기 (업무 후 / 초기화 후) | `{d1_sum['resource_usage']['sqlite_db_after_workflows_bytes']:,}` / `{d1_sum['resource_usage']['sqlite_db_after_reset_bytes']:,} bytes` | `{d2_sum['resource_usage']['sqlite_db_after_workflows_bytes']:,}` / `{d2_sum['resource_usage']['sqlite_db_after_reset_bytes']:,} bytes` |",
        f"| 도메인 전용 신규 코드량 (Python+TS) | `{comparison['domain_1_specific_total_lines']:,} lines` | `{comparison['domain_2_specific_total_lines']:,} lines` |",
        "",
        "## 2. 공통 재사용 vs 도메인별 신규 구현 및 청사진 한계 분석",
        f"- **공통 재사용 계층 총 코드량:** `{comparison['shared_reused_total_lines']:,} lines` (`stack_contracts.py`, `common_runtime.py`, `observation_model.py`, `collectors.py` — 수명주기·HttpOnly 인증·X-Request-Id 감사·SPA 서빙·관측 보호·요청 ID 대조를 두 도메인이 100% 공유)",
        "- **청사진(`NormalBusinessAppBlueprint`)만으로 표현 가능한 요소:** 역할 목록, 엔티티/테이블/필드·소유자/팀 메타데이터, UI 라우트 및 API 엔드포인트 목록, 정상 업무 흐름 명세, 로컬 격리·감사 요구 불변식.",
        "- **별도 도메인 코드 구현이 필수였던 요소:**",
        "  1. SQLite `BEGIN IMMEDIATE` 트랜잭션 기반 시간 중복(overlap) 원자적 충돌 검사 및 `409 Conflict` 반환",
        "  2. 회의실 정원 초과 검증(`400`) 및 `requires_approval` 기반 초기 상태 분기(`pending` vs `approved`)",
        "  3. 4단계 상태 전이 규칙(`pending`→`approved`/`rejected`/`cancelled`, `approved`→`cancelled`, 재결정 차단 `409`)",
        "  4. 활성 예약(`pending`/`approved`)만 점유로 집계하고 취소/반려 시 시간 슬롯을 즉시 재개방하는 가용성 프로젝션",
        "  5. 도메인별 React+TS UI 폼·가용 시간 그리드·승인 대기열 상호작용",
        "",
        "## 3. 프로세스 메모리 및 미측정 항목",
        f"- **Python 프로세스 Peak RSS (두 도메인 연속 실행 고점):** `{peak_rss_mb} MB`",
        "- **미측정 항목:** Chromium 서브프로세스 RSS는 `resource.getrusage(RUSAGE_SELF)`에 미포함.",
        "",
    ]
    (run_dir / "report.md").write_text("\n".join(report_lines), encoding="utf-8")

    return {"run_dir": str(run_dir), "result": result}


if __name__ == "__main__":
    out = run_stack_a_two_domain_comparison_pilot()
    print(
        json.dumps(
            {
                "run_dir": out["run_dir"],
                "overall_passed": out["result"]["overall_passed"],
                "domain_1_passed": out["result"]["domain_1"]["normal_business"]["overall_passed"],
                "domain_2_passed": out["result"]["domain_2"]["normal_business"]["overall_passed"],
                "domain_1_reset_ok": out["result"]["domain_1"]["reset_lineage"]["overall_reset_passed"],
                "domain_2_reset_ok": out["result"]["domain_2"]["reset_lineage"]["overall_reset_passed"],
            },
            ensure_ascii=False,
            indent=2,
        )
    )
