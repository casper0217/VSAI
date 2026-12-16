"""VSAI v4.3 Stack A(React+FastAPI) vs Stack B(Vue+FastAPI) vs Stack C(React+Express) 동일 업무 도메인 3중 스택 비교 파일럿.

목적:
- 동일 청사진(`bp-v43-meeting-room-booking-v1`), 동일 SQLite 시드(`seed=4401`, `alt_seed=4402`),
  동일 HTTP/Playwright 정상 업무 워크플로, 동일 비식별 관측 모델(`NormalizedObservationBundle`),
  동일 v4.3 보완 종합 판정 게이트(양방향 요청 ID 완전성 + 필수 HTTP/SPA 키 집합 + 비어있지 않은 상태 전이 +
  초기·최종 논리 DB 상태 일치)에서 프론트엔드(React vs Vue)와 백엔드(FastAPI vs Express) 교체의
  이식성과 논리적 업무 결과 동일성을 검증한다.
- 유료 LLM API 호출 0회, 로컬 127.0.0.1 격리, 합성 계정/데이터 전용.
- Stack D(`vue + express + sqlite`)는 평가 전용 격리를 유지하며 이 파일럿에서 실행하지 않는다.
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
from vsai.arena.environments.stack_c.meeting_rooms import StackCMeetingRoomsLifecycleManager

DEFAULT_RUNS_ROOT = Path("reports/runs")


def _new_run_id() -> str:
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return f"stack_abc_v43_pilot_{ts}_{uuid.uuid4().hex[:6]}"


def run_stack_abc_meeting_rooms_pilot(
    *,
    run_id: str | None = None,
    runs_root: Path = DEFAULT_RUNS_ROOT,
    seed: int = 4401,
    alt_seed: int = 4402,
) -> dict[str, Any]:
    """동일 회의실 예약·승인 도메인을 Stack A(React+FastAPI), B(Vue+FastAPI), C(React+Express)에서 비교 실측한다."""
    effective_run_id = run_id or _new_run_id()
    run_dir = Path(runs_root) / effective_run_id
    if run_dir.exists():
        raise FileExistsError(f"Refusing to overwrite existing run directory: {run_dir}")
    run_dir.mkdir(parents=True, exist_ok=False)

    blueprint = build_meeting_room_booking_blueprint()

    stack_a_sum, stack_a_bundles, stack_a_corr = _evaluate_domain(
        domain_key="stack_a_react_ts_fastapi_meeting_rooms",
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
        domain_key="stack_b_vue_fastapi_meeting_rooms",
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

    stack_c_sum, stack_c_bundles, stack_c_corr = _evaluate_domain(
        domain_key="stack_c_react_ts_express_meeting_rooms",
        blueprint=blueprint,
        mgr=StackCMeetingRoomsLifecycleManager(purpose="dev"),
        dist_dir=DEFAULT_MEETING_ROOMS_FRONTEND_DIST,
        seed=seed,
        alt_seed=alt_seed,
        httpx_runner=_run_domain2_httpx_workflows,
        pw_runner=_run_domain2_playwright_workflow,
        stack_id="stack_c_react_express_sqlite",
        expected_http_keys=REQUIRED_DOMAIN2_HTTP_CHECKS,
        expected_spa_keys=REQUIRED_DOMAIN2_SPA_CHECKS,
        expected_trace_keys=REQUIRED_DOMAIN2_TRACE_KEYS,
    )

    ru = resource.getrusage(resource.RUSAGE_SELF)
    peak_rss_mb = round(ru.ru_maxrss / 1024.0, 2)

    eq = evaluate_stacks_logical_equivalence(
        {"stack_a": stack_a_sum, "stack_b": stack_b_sum, "stack_c": stack_c_sum},
        required_trace_keys=REQUIRED_DOMAIN2_TRACE_KEYS,
    )

    stack_c_files = _count_lines(
        [
            Path("vsai/arena/environments/stack_c/meeting_rooms/server/server.mjs"),
            Path("vsai/arena/environments/stack_c/meeting_rooms/lifecycle.py"),
        ]
    )

    overall_passed = bool(
        stack_a_sum["overall_passed"]
        and stack_b_sum["overall_passed"]
        and stack_c_sum["overall_passed"]
        and eq["logical_business_outcome_equivalent"]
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
        "stack_c": stack_c_sum,
        "logical_equivalence": eq,
        "stack_c_implementation_lines": stack_c_files,
        "stack_c_implementation_total_lines": sum(stack_c_files.values()),
        "python_process_peak_rss_mb": peak_rss_mb,
        "unmeasured_cost_notes": [
            "chromium_and_node_subprocess_rss_not_included_in_python_rusage_maxrss",
            "shared_python_process_peak_rss_is_high_water_mark_across_all_three_stacks",
        ],
        "overall_passed": overall_passed,
    }

    manifest = {
        "run_id": effective_run_id,
        "kind": "v43_stack_abc_meeting_rooms_comparison_pilot",
        "blueprint_id": blueprint.blueprint_id,
        "stacks": [
            "stack_a_react_ts_fastapi_sqlite",
            "stack_b_vue_fastapi_sqlite",
            "stack_c_react_express_sqlite",
        ],
        "stack_d_status": "heldout_generalization_eval_only_NOT_EXECUTED",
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
                "stack_c": [b.model_dump(mode="json") for b in stack_c_bundles],
            },
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )
    (run_dir / "sanitized_audit_correlation.json").write_text(
        json.dumps(
            {"stack_a": stack_a_corr, "stack_b": stack_b_corr, "stack_c": stack_c_corr},
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )

    ca = stack_a_sum["data_contract"]["audit_correlation_summary"]
    cb = stack_b_sum["data_contract"]["audit_correlation_summary"]
    cc = stack_c_sum["data_contract"]["audit_correlation_summary"]
    report_lines = [
        f"# VSAI v4.3 Stack A / B / C 3중 기술 스택 비교 실측 보고서 ({effective_run_id})",
        "",
        "> **검증 범위 한정:** 동일 회의실 예약·승인 도메인(`bp-v43-meeting-room-booking-v1`)에서 프론트엔드(React vs Vue)와 백엔드(FastAPI vs Express) 교체 시 관측·감사·초기화·최종 논리 DB 상태 동일성을 검증한다. AI 판단 능력·제품 종합 효과·일반화 효과 입증이 아니다. Stack D(`vue + express + sqlite`)는 평가 전용 격리를 유지한다.",
        "",
        "## 1. Stack A vs Stack B vs Stack C 정량 비교",
        "| 비교 항목 | Stack A (`React + FastAPI`) | Stack B (`Vue + FastAPI`) | Stack C (`React + Express`) |",
        "| :--- | :--- | :--- | :--- |",
        f"| 종합 판정 게이트 | `{stack_a_sum['overall_passed']}` (`{stack_a_sum['verification_gate']['failed_gates']}`) | `{stack_b_sum['overall_passed']}` (`{stack_b_sum['verification_gate']['failed_gates']}`) | `{stack_c_sum['overall_passed']}` (`{stack_c_sum['verification_gate']['failed_gates']}`) |",
        f"| HTTP 필수 업무 검사 | `{stack_a_sum['normal_business']['httpx_required_passed']}/{stack_a_sum['normal_business']['httpx_required_total']}` | `{stack_b_sum['normal_business']['httpx_required_passed']}/{stack_b_sum['normal_business']['httpx_required_total']}` | `{stack_c_sum['normal_business']['httpx_required_passed']}/{stack_c_sum['normal_business']['httpx_required_total']}` |",
        f"| Chromium SPA 필수 검사 | `{stack_a_sum['normal_business']['playwright_required_passed']}/{stack_a_sum['normal_business']['playwright_required_total']}` | `{stack_b_sum['normal_business']['playwright_required_passed']}/{stack_b_sum['normal_business']['playwright_required_total']}` | `{stack_c_sum['normal_business']['playwright_required_passed']}/{stack_c_sum['normal_business']['playwright_required_total']}` |",
        f"| 양방향 요청 ID 완전성 (`obs_only/sql_only`) | `{ca['matched_business_request_ids_count']}/{ca['sqlite_unique_business_request_ids_count']}` (`{ca['observed_only_business_request_ids_count']}/{ca['sqlite_only_business_request_ids_count']}`) | `{cb['matched_business_request_ids_count']}/{cb['sqlite_unique_business_request_ids_count']}` (`{cb['observed_only_business_request_ids_count']}/{cb['sqlite_only_business_request_ids_count']}`) | `{cc['matched_business_request_ids_count']}/{cc['sqlite_unique_business_request_ids_count']}` (`{cc['observed_only_business_request_ids_count']}/{cc['sqlite_only_business_request_ids_count']}`) |",
        f"| 관측 사용자 정확성 (`mismatch/UNKNOWN`) | `{ca['total_actor_mismatch_count']}/{ca['unknown_actor_business_events_count']}` (`{ca['actor_accuracy_passed']}`) | `{cb['total_actor_mismatch_count']}/{cb['unknown_actor_business_events_count']}` (`{cb['actor_accuracy_passed']}`) | `{cc['total_actor_mismatch_count']}/{cc['unknown_actor_business_events_count']}` (`{cc['actor_accuracy_passed']}`) |",
        f"| 초기 논리 DB SHA-256 | `{stack_a_sum['reset_lineage']['initial_logical_db_sha256'][:16]}...` | `{stack_b_sum['reset_lineage']['initial_logical_db_sha256'][:16]}...` | `{stack_c_sum['reset_lineage']['initial_logical_db_sha256'][:16]}...` |",
        f"| 최종 논리 DB SHA-256 | `{stack_a_sum['reset_lineage']['final_logical_db_sha256'][:16]}...` | `{stack_b_sum['reset_lineage']['final_logical_db_sha256'][:16]}...` | `{stack_c_sum['reset_lineage']['final_logical_db_sha256'][:16]}...` |",
        f"| 콜드 부팅 / `reset_state` | `{stack_a_sum['resource_usage']['cold_boot_ms']} ms` / `{stack_a_sum['resource_usage']['reset_state_ms']} ms` | `{stack_b_sum['resource_usage']['cold_boot_ms']} ms` / `{stack_b_sum['resource_usage']['reset_state_ms']} ms` | `{stack_c_sum['resource_usage']['cold_boot_ms']} ms` / `{stack_c_sum['resource_usage']['reset_state_ms']} ms` |",
        f"| Playwright 실행 시간 / 이벤트 | `{stack_a_sum['resource_usage']['playwright_elapsed_ms']} ms` / `{stack_a_sum['resource_usage']['network_events_playwright']}`건 | `{stack_b_sum['resource_usage']['playwright_elapsed_ms']} ms` / `{stack_b_sum['resource_usage']['network_events_playwright']}`건 | `{stack_c_sum['resource_usage']['playwright_elapsed_ms']} ms` / `{stack_c_sum['resource_usage']['network_events_playwright']}`건 |",
        "",
        "## 2. 3중 스택 논리적 업무 결과 동일성 ([3-3])",
        f"- **최종 논리 동일성 판정:** `{eq['logical_business_outcome_equivalent']}` (실패 사유: `{eq['failed_reasons']}`)",
        f"- **초기/최종 논리 DB SHA-256 3스택 완전 일치:** 초기 `{eq['initial_logical_db_sha256_identical']}`, 최종 `{eq['final_logical_db_sha256_identical']}`",
        f"- **제외된 타임스탬프 열 및 사유:** `{eq['excluded_timestamp_columns']}` — {eq['timestamp_exclusion_rationale']}",
        f"- **Stack C 신규 백엔드/어댑터 코드량:** `{result['stack_c_implementation_total_lines']:,}` lines (React+TS 프론트엔드 100% 재사용)",
        f"- **Python 프로세스 Peak RSS:** `{peak_rss_mb} MB` *(Chromium 및 Node 서브프로세스 RSS 미포함)*",
        "",
    ]
    (run_dir / "report.md").write_text("\n".join(report_lines), encoding="utf-8")
    return {"run_dir": str(run_dir), "result": result}


if __name__ == "__main__":
    out = run_stack_abc_meeting_rooms_pilot()
    print(
        json.dumps(
            {
                "run_dir": out["run_dir"],
                "overall_passed": out["result"]["overall_passed"],
                "stack_a_passed": out["result"]["stack_a"]["overall_passed"],
                "stack_b_passed": out["result"]["stack_b"]["overall_passed"],
                "stack_c_passed": out["result"]["stack_c"]["overall_passed"],
                "logical_equivalent": out["result"]["logical_equivalence"]["logical_business_outcome_equivalent"],
                "final_logical_db_sha256_identical": out["result"]["logical_equivalence"]["final_logical_db_sha256_identical"],
            },
            ensure_ascii=False,
            indent=2,
        )
    )
