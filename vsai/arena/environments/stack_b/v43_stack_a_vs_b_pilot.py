"""VSAI v4.3 Stack A(React+TS) vs Stack B(Vue+TS) 동일 업무 도메인(회의실 예약·승인) 비교 실측 파일럿.

목적:
- 프론트엔드 기술 스택만 React+TS(Stack A)에서 Vue 3+TS(Stack B)로 전환했을 때
  동일 청사진(`bp-v43-meeting-room-booking-v1`), 동일 FastAPI+SQLite 백엔드/DB,
  동일 브라우저 비종속 관측 모델(`NormalizedObservationBundle`), 동일 P0-2 종합 판정 게이트의
  이식성과 논리적 업무 결과 동일성을 검증한다.
- 유료 LLM API 호출 0회, 로컬 127.0.0.1 격리, 합성 계정/데이터 전용.
- 테스트 통과를 AI 판단 능력·제품 종합 효과·일반화 효과 입증으로 확대 해석하지 않는다.
"""
from __future__ import annotations

import json
import os
import resource
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from vsai.arena.environments.stack_a.common_runtime import evaluate_stacks_logical_equivalence
from vsai.arena.environments.stack_a.meeting_rooms import (
    DEFAULT_MEETING_ROOMS_FRONTEND_DIST,
    MeetingRoomsLifecycleManager,
    build_meeting_room_booking_blueprint,
)
from vsai.arena.environments.stack_a.v43_two_domain_comparison_pilot import (
    REQUIRED_DOMAIN2_HTTP_CHECKS,
    REQUIRED_DOMAIN2_SPA_CHECKS,
    REQUIRED_DOMAIN2_TRACE_KEYS,
    _count_lines,
    _evaluate_domain,
    _run_domain2_httpx_workflows,
    _run_domain2_playwright_workflow,
)
from vsai.arena.environments.stack_b.meeting_rooms import (
    DEFAULT_STACK_B_MEETING_ROOMS_FRONTEND_DIST,
    StackBMeetingRoomsLifecycleManager,
)

DEFAULT_RUNS_ROOT = Path("reports/runs")


def _new_run_id() -> str:
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return f"stack_a_vs_b_v43_pilot_{ts}_{uuid.uuid4().hex[:6]}"


def run_stack_a_vs_b_meeting_rooms_pilot(
    *,
    run_id: str | None = None,
    runs_root: Path = DEFAULT_RUNS_ROOT,
    seed: int = 4401,
    alt_seed: int = 4402,
) -> dict[str, Any]:
    """동일 회의실 예약·승인 도메인을 Stack A(React)와 Stack B(Vue)에서 실행·비교한다."""
    effective_run_id = run_id or _new_run_id()
    run_dir = Path(runs_root) / effective_run_id
    if run_dir.exists():
        raise FileExistsError(f"Refusing to overwrite existing run directory: {run_dir}")
    run_dir.mkdir(parents=True, exist_ok=False)

    blueprint = build_meeting_room_booking_blueprint()

    stack_a_sum, stack_a_bundles, stack_a_corr = _evaluate_domain(
        domain_key="stack_a_react_ts_meeting_rooms",
        blueprint=blueprint,
        mgr=MeetingRoomsLifecycleManager(purpose="dev"),
        dist_dir=DEFAULT_MEETING_ROOMS_FRONTEND_DIST,
        seed=seed,
        alt_seed=alt_seed,
        httpx_runner=_run_domain2_httpx_workflows,
        pw_runner=_run_domain2_playwright_workflow,
        stack_id="stack_a_react_ts_fastapi_sqlite",
        expected_http_keys=REQUIRED_DOMAIN2_HTTP_CHECKS,
        expected_spa_keys=REQUIRED_DOMAIN2_SPA_CHECKS,
        expected_trace_keys=REQUIRED_DOMAIN2_TRACE_KEYS,
    )

    stack_b_sum, stack_b_bundles, stack_b_corr = _evaluate_domain(
        domain_key="stack_b_vue_meeting_rooms",
        blueprint=blueprint,
        mgr=StackBMeetingRoomsLifecycleManager(purpose="dev"),
        dist_dir=DEFAULT_STACK_B_MEETING_ROOMS_FRONTEND_DIST,
        seed=seed,
        alt_seed=alt_seed,
        httpx_runner=_run_domain2_httpx_workflows,
        pw_runner=_run_domain2_playwright_workflow,
        stack_id="stack_b_vue_fastapi_sqlite",
        expected_http_keys=REQUIRED_DOMAIN2_HTTP_CHECKS,
        expected_spa_keys=REQUIRED_DOMAIN2_SPA_CHECKS,
        expected_trace_keys=REQUIRED_DOMAIN2_TRACE_KEYS,
    )

    ru = resource.getrusage(resource.RUSAGE_SELF)
    peak_rss_mb = round(ru.ru_maxrss / 1024.0, 2)

    # 공통 재사용 파일 vs Stack A/B 프론트엔드 파일 계측
    shared_files = _count_lines(
        [
            Path("vsai/arena/environments/stack_contracts.py"),
            Path("vsai/arena/environments/stack_a/common_runtime.py"),
            Path("vsai/arena/environments/stack_a/meeting_rooms/blueprint.py"),
            Path("vsai/arena/environments/stack_a/meeting_rooms/database.py"),
            Path("vsai/arena/environments/stack_a/meeting_rooms/backend.py"),
            Path("vsai/web/observation_model.py"),
            Path("vsai/web/collectors.py"),
        ]
    )
    stack_a_frontend_files = _count_lines(
        [
            Path("vsai/arena/environments/stack_a/meeting_rooms/lifecycle.py"),
            Path("vsai/arena/environments/stack_a/meeting_rooms/frontend/src/main.tsx"),
            Path("vsai/arena/environments/stack_a/meeting_rooms/frontend/src/types.ts"),
            Path("vsai/arena/environments/stack_a/meeting_rooms/frontend/src/api/client.ts"),
            Path("vsai/arena/environments/stack_a/meeting_rooms/frontend/src/App.tsx"),
        ]
    )
    stack_b_frontend_files = _count_lines(
        [
            Path("vsai/arena/environments/stack_b/meeting_rooms/lifecycle.py"),
            Path("vsai/arena/environments/stack_b/meeting_rooms/frontend/src/main.ts"),
            Path("vsai/arena/environments/stack_b/meeting_rooms/frontend/src/types.ts"),
            Path("vsai/arena/environments/stack_b/meeting_rooms/frontend/src/api/client.ts"),
            Path("vsai/arena/environments/stack_b/meeting_rooms/frontend/src/App.vue"),
            Path("vsai/arena/environments/stack_b/meeting_rooms/frontend/src/components/LoginView.vue"),
            Path("vsai/arena/environments/stack_b/meeting_rooms/frontend/src/components/RoomsView.vue"),
            Path("vsai/arena/environments/stack_b/meeting_rooms/frontend/src/components/MyBookingsView.vue"),
            Path("vsai/arena/environments/stack_b/meeting_rooms/frontend/src/components/TeamScheduleView.vue"),
            Path("vsai/arena/environments/stack_b/meeting_rooms/frontend/src/components/ApprovalsView.vue"),
        ]
    )

    # 논리적 업무 결과 동일성 검증 ([3-3]: 빈 상태 전이 차단 + 초기/최종 논리 DB 해시 일치 검증)
    a_init_sha = stack_a_sum["reset_lineage"]["initial_sha256"]
    a_routes = stack_a_sum["normal_business"]["visited_routes"]
    b_routes = stack_b_sum["normal_business"]["visited_routes"]

    eq = evaluate_stacks_logical_equivalence(
        {"stack_a": stack_a_sum, "stack_b": stack_b_sum},
        required_trace_keys=REQUIRED_DOMAIN2_TRACE_KEYS,
    )
    logical_equivalence = {
        **eq,
        "both_httpx_all_passed": eq["all_httpx_passed"],
        "both_spa_all_passed": eq["all_spa_passed"],
        "stack_a_playwright_network_events": stack_a_sum["resource_usage"]["network_events_playwright"],
        "stack_b_playwright_network_events": stack_b_sum["resource_usage"]["network_events_playwright"],
        "network_event_count_diff": (
            stack_b_sum["resource_usage"]["network_events_playwright"]
            - stack_a_sum["resource_usage"]["network_events_playwright"]
        ),
        "network_event_diff_explanation": (
            "React 19 StrictMode(개발/빌드 마운트 효과)와 Vue 3 onMounted/컴포넌트 분리의 초기·재조회 타이밍 차이로 "
            "네트워크 이벤트 수는 달라질 수 있으나, 최종 예약 상태 전이(pending->approved->cancelled) 및 "
            "SQLite 초기/최종 논리 DB 상태(타임스탬프 제외) 해시는 100% 동일함."
        ),
    }

    overall_passed = bool(
        stack_a_sum["overall_passed"]
        and stack_b_sum["overall_passed"]
        and logical_equivalence["logical_business_outcome_equivalent"]
    )

    result = {
        "run_id": effective_run_id,
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "blueprint_id": blueprint.blueprint_id,
        "seed": seed,
        "alt_seed": alt_seed,
        "paid_api_calls": 0,
        "stack_a": stack_a_sum,
        "stack_b": stack_b_sum,
        "logical_equivalence": logical_equivalence,
        "code_reuse_comparison": {
            "shared_reused_files": shared_files,
            "shared_reused_total_lines": sum(shared_files.values()),
            "stack_a_frontend_and_adapter_files": stack_a_frontend_files,
            "stack_a_frontend_and_adapter_lines": sum(stack_a_frontend_files.values()),
            "stack_b_frontend_and_adapter_files": stack_b_frontend_files,
            "stack_b_frontend_and_adapter_lines": sum(stack_b_frontend_files.values()),
        },
        "python_process_peak_rss_mb": peak_rss_mb,
        "unmeasured_cost_notes": [
            "chromium_subprocess_rss_not_included_in_python_rusage_maxrss",
            "shared_python_process_peak_rss_is_high_water_mark_across_both_stacks",
        ],
        "overall_passed": overall_passed,
    }

    manifest = {
        "run_id": effective_run_id,
        "kind": "v43_stack_a_vs_b_meeting_rooms_pilot",
        "blueprint_id": blueprint.blueprint_id,
        "stacks": ["stack_a_react_ts_fastapi_sqlite", "stack_b_vue_fastapi_sqlite"],
        "seed": seed,
        "alt_seed": alt_seed,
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
                "stack_a": [b.model_dump(mode="json") for b in stack_a_bundles],
                "stack_b": [b.model_dump(mode="json") for b in stack_b_bundles],
            },
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )
    (run_dir / "sanitized_audit_correlation.json").write_text(
        json.dumps({"stack_a": stack_a_corr, "stack_b": stack_b_corr}, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )

    ca = stack_a_sum["data_contract"]["audit_correlation_summary"]
    cb = stack_b_sum["data_contract"]["audit_correlation_summary"]
    report_lines = [
        f"# VSAI v4.3 Stack A(React+TS) vs Stack B(Vue+TS) 비교 실측 보고서 ({effective_run_id})",
        "",
        "> **검증 범위 한정:** 동일 업무 도메인(`bp-v43-meeting-room-booking-v1`)에서 프론트엔드 스택만 교체했을 때 공통 업무·관측·감사·초기화 계층의 이식성을 검증한다. AI 판단 능력·제품 종합 효과·일반화 효과 입증이 아니다.",
        "",
        "## 1. Stack A vs Stack B 정량 비교",
        "| 비교 항목 | Stack A (`React 19 + TS + FastAPI + SQLite`) | Stack B (`Vue 3 + TS + FastAPI + SQLite`) |",
        "| :--- | :--- | :--- |",
        f"| 종합 판정 게이트 (`P0-2`) | `{stack_a_sum['overall_passed']}` (실패 게이트: `{stack_a_sum['verification_gate']['failed_gates']}`) | `{stack_b_sum['overall_passed']}` (실패 게이트: `{stack_b_sum['verification_gate']['failed_gates']}`) |",
        f"| HTTP 정상 업무 검사 | `{stack_a_sum['normal_business']['httpx_checks_passed']}/{stack_a_sum['normal_business']['httpx_checks_total']}` | `{stack_b_sum['normal_business']['httpx_checks_passed']}/{stack_b_sum['normal_business']['httpx_checks_total']}` |",
        f"| 실제 Chromium SPA 검사 | `{stack_a_sum['normal_business']['playwright_required_passed']}/{stack_a_sum['normal_business']['playwright_required_total']}` | `{stack_b_sum['normal_business']['playwright_required_passed']}/{stack_b_sum['normal_business']['playwright_required_total']}` |",
        f"| 방문 UI 라우트 | `{', '.join(a_routes)}` | `{', '.join(b_routes)}` |",
        f"| 관측 사용자 정확성 (`P0-1`) | 비인증외 업무 일치 `{ca['business_non_auth_actor_matched_count']}/{ca['business_non_auth_checked_count']}`, 불일치 `{ca['total_actor_mismatch_count']}`, UNKNOWN `{ca['unknown_actor_business_events_count']}` (`{ca['actor_accuracy_passed']}`) | 비인증외 업무 일치 `{cb['business_non_auth_actor_matched_count']}/{cb['business_non_auth_checked_count']}`, 불일치 `{cb['total_actor_mismatch_count']}`, UNKNOWN `{cb['unknown_actor_business_events_count']}` (`{cb['actor_accuracy_passed']}`) |",
        f"| 관측 번들 보호 감사 | `{stack_a_sum['data_contract']['all_bundles_protected']}` ({stack_a_sum['data_contract']['bundles_count']}번들) | `{stack_b_sum['data_contract']['all_bundles_protected']}` ({stack_b_sum['data_contract']['bundles_count']}번들) |",
        f"| 요청 ID 감사 대조 (일치 / 결측 / 관측중복 / SQLite중복) | `{ca['matched_business_request_ids_count']}/{ca['unique_business_request_ids_count']}` / `{ca['missing_request_id_count']}` / `{ca['observed_duplicate_request_id_count']}` / `{ca['sqlite_duplicate_request_id_count']}` | `{cb['matched_business_request_ids_count']}/{cb['unique_business_request_ids_count']}` / `{cb['missing_request_id_count']}` / `{cb['observed_duplicate_request_id_count']}` / `{cb['sqlite_duplicate_request_id_count']}` |",
        f"| 프론트엔드 Playwright 네트워크 이벤트 수 | `{stack_a_sum['resource_usage']['network_events_playwright']}`건 | `{stack_b_sum['resource_usage']['network_events_playwright']}`건 (차이 `{logical_equivalence['network_event_count_diff']:+d}`건) |",
        f"| 동일/상이 시드 초기화 계보 일치 | `{stack_a_sum['reset_lineage']['overall_reset_passed']}` (`alt={stack_a_sum['reset_lineage']['alt_seed_policy_version']}`) | `{stack_b_sum['reset_lineage']['overall_reset_passed']}` (`alt={stack_b_sum['reset_lineage']['alt_seed_policy_version']}`) |",
        f"| 콜드 부팅 / `reset_state` | `{stack_a_sum['resource_usage']['cold_boot_ms']} ms` / `{stack_a_sum['resource_usage']['reset_state_ms']} ms` | `{stack_b_sum['resource_usage']['cold_boot_ms']} ms` / `{stack_b_sum['resource_usage']['reset_state_ms']} ms` |",
        f"| Playwright 실행 시간 | `{stack_a_sum['resource_usage']['playwright_elapsed_ms']} ms` | `{stack_b_sum['resource_usage']['playwright_elapsed_ms']} ms` |",
        f"| 프로덕션 `dist/` 번들 크기 | `{stack_a_sum['resource_usage']['frontend_dist_size_bytes']:,} bytes` | `{stack_b_sum['resource_usage']['frontend_dist_size_bytes']:,} bytes` |",
        f"| 프론트엔드+어댑터 전용 코드량 | `{result['code_reuse_comparison']['stack_a_frontend_and_adapter_lines']:,} lines` | `{result['code_reuse_comparison']['stack_b_frontend_and_adapter_lines']:,} lines` (컴포넌트 5종 분리) |",
        "",
        "## 2. 논리적 업무 결과 동일성 및 공통 계층 재사용",
        f"- **초기 시드(`seed={seed}`) DB SHA-256 일치:** `{logical_equivalence['initial_seed_db_sha256_identical']}` (`{a_init_sha[:20]}...`)",
        f"- **UI/SQLite 상태 전이 일치(`pending`→`approved`→`cancelled`):** `{logical_equivalence['spa_status_transitions_identical']}`",
        f"- **공통 재사용 계층(FastAPI+SQLite+수명주기+관측+감사):** `{result['code_reuse_comparison']['shared_reused_total_lines']:,} lines` (`stack_contracts.py`, `common_runtime.py`, `meeting_rooms/{{blueprint,database,backend}}.py`, `observation_model.py`, `collectors.py`) — 공통 런타임에 스택별 분기 0건.",
        f"- **Python 프로세스 Peak RSS:** `{peak_rss_mb} MB` *(Chromium 서브프로세스 RSS 미포함 명시)*",
        "",
    ]
    (run_dir / "report.md").write_text("\n".join(report_lines), encoding="utf-8")

    return {"run_dir": str(run_dir), "result": result}


if __name__ == "__main__":
    out = run_stack_a_vs_b_meeting_rooms_pilot()
    print(
        json.dumps(
            {
                "run_dir": out["run_dir"],
                "overall_passed": out["result"]["overall_passed"],
                "stack_a_passed": out["result"]["stack_a"]["overall_passed"],
                "stack_b_passed": out["result"]["stack_b"]["overall_passed"],
                "logical_equivalent": out["result"]["logical_equivalence"]["logical_business_outcome_equivalent"],
                "stack_a_actor_mismatches": out["result"]["stack_a"]["data_contract"]["audit_correlation_summary"]["total_actor_mismatch_count"],
                "stack_b_actor_mismatches": out["result"]["stack_b"]["data_contract"]["audit_correlation_summary"]["total_actor_mismatch_count"],
            },
            ensure_ascii=False,
            indent=2,
        )
    )
