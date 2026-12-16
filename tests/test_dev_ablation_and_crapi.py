from __future__ import annotations

import json
from pathlib import Path

import pytest

from vsai.core.explorer import ExplorationEngine
from vsai.research.blind_review import (
    BlindKeyEntry,
    BlindReviewItem,
    aggregate_blind_review_scores,
    record_human_review_answer,
    save_blind_workbook_and_views,
)
from vsai.research.crapi_eval import build_crapi_blind_review_from_pool
from vsai.research.triage_benchmark import CollectedPoolItem
from vsai.research.triage_schemas import ExpectedPolicy, ObservedFact


def test_two_stage_blind_review_hides_stage2_and_preserves_human_answers_on_regen(tmp_path: Path) -> None:
    """2단계 블라인드 검토: 1차 화면 설명·체크리스트 비노출, 1차 선행 강제, 재생성 시 사람 답 보존, 분모 정밀 집계."""
    items = [
        BlindReviewItem(
            blind_id="B-01",
            app_name="TestApp",
            request_url="http://127.0.0.1:8888/api/orders/1",
            method="GET",
            http_status=200,
            role_traces_summary="anonymous:401→401; user_a:200→200",
            observed_markers=["json:order_id", "json:email"],
            benign_explanation="SECRET_BENIGN_EXPLANATION_TOKEN",
            verification_checklist=["SECRET_CHECKLIST_STEP_ONE"],
        ),
        BlindReviewItem(
            blind_id="B-02",
            app_name="TestApp",
            request_url="http://127.0.0.1:8888/about",
            method="GET",
            http_status=200,
            role_traces_summary="anonymous:200→200; user_a:200→200",
            observed_markers=[],
            benign_explanation="일반 안내 페이지",
            verification_checklist=["경량 확인"],
        ),
    ]
    keys = [
        BlindKeyEntry(
            blind_id="B-01",
            app_name="TestApp",
            fact_id="f-1",
            request_url="http://127.0.0.1:8888/api/orders/1",
            in_legacy_top5=False,
            in_new_top5=True,
            new_rank=1,
            new_score=7.5,
            extra_http_legacy=0,
            extra_http_new=4,
        ),
        BlindKeyEntry(
            blind_id="B-02",
            app_name="TestApp",
            fact_id="f-2",
            request_url="http://127.0.0.1:8888/about",
            in_legacy_top5=True,
            legacy_rank=1,
            in_new_top5=False,
            extra_http_legacy=0,
            extra_http_new=4,
        ),
    ]

    jp = tmp_path / "wb.json"
    kp = tmp_path / "key.json"
    s1 = tmp_path / "s1.md"
    s2 = tmp_path / "s2.md"

    save_blind_workbook_and_views("WB-TEST", items, keys, jp, kp, s1, s2, sampling_seed=42)

    # 1차 화면에는 정상 설명·체크리스트·전략명·점수가 절대 노출되지 않음
    s1_text = s1.read_text(encoding="utf-8")
    assert "SECRET_BENIGN_EXPLANATION_TOKEN" not in s1_text
    assert "SECRET_CHECKLIST_STEP_ONE" not in s1_text
    assert "legacy_rule" not in s1_text
    assert "new_triage" not in s1_text
    assert "7.5" not in s1_text
    assert "검토 대기" in s1_text

    # 2차 화면에는 정상 설명·체크리스트가 공개되지만 전략명·점수는 여전히 비공개
    s2_text = s2.read_text(encoding="utf-8")
    assert "SECRET_BENIGN_EXPLANATION_TOKEN" in s2_text
    assert "SECRET_CHECKLIST_STEP_ONE" in s2_text
    assert "legacy_rule" not in s2_text

    # 1차 답 없이 2차 답 기록 시 예외 발생
    with pytest.raises(ValueError, match="1차 판단"):
        record_human_review_answer(jp, s1, s2, "B-01", 2, "가치 있음", reviewer_id="jy")

    # 1차 -> 2차 순서로 사람 채점 기록
    record_human_review_answer(jp, s1, s2, "B-01", 1, "가치 있음", reviewer_id="jy", notes="IDOR 의심")
    record_human_review_answer(jp, s1, s2, "B-02", 1, "가치 낮음", reviewer_id="jy")
    record_human_review_answer(
        jp, s1, s2, "B-01", 2, "정보 부족", reviewer_id="jy", notes="정상 설명 확인 후 추가 검증 필요"
    )

    # 재생성 시 사람이 입력한 1차/2차 답이 덮어써지지 않고 100% 보존되는지 검증
    wb_after = save_blind_workbook_and_views("WB-TEST", items, keys, jp, kp, s1, s2, sampling_seed=42)
    b1 = [x for x in wb_after.items if x.blind_id == "B-01"][0]
    assert b1.stage1_review_value == "가치 있음"
    assert b1.stage2_review_value == "정보 부족"
    assert b1.stage2_changed_from_stage1 is True
    assert b1.human_reviewer_id == "jy"
    assert b1.confirmed_vulnerability_status == "검토 대기"

    # 집계: 실제 분모(1건) 사용, 전략 차이 항목 기록, 취약점 확정 미환산
    agg = aggregate_blind_review_scores(jp, kp, stage=1)
    assert agg["human_review_completed"] is True
    assert agg["new_triage"]["valuable_ratio_label"] == "가치 있음 1/1"
    assert agg["legacy_rule"]["valuable_ratio_label"] == "가치 있음 0/1"
    assert agg["new_triage"]["confirmed_vulnerabilities_not_inferred"] is True
    assert len(agg["strategy_disagreements"]) == 2


def test_query_dedup_preserves_distinct_business_queries_encoded_and_spa_routes(tmp_path: Path) -> None:
    """쿼리 중복 억제: 동일 키 값 반복만 절약하고 서로 다른 업무 쿼리·인코딩·쿼리 내 URL·SPA 해시 보존."""
    ex = ExplorationEngine(
        allowed_hosts=["127.0.0.1"],
        db_path=tmp_path / "q.db",
        target_netloc="127.0.0.1:8081",
        strategy="deterministic",
        filter_malformed_syntax=True,
        dedup_query_params=True,
        max_per_query_signature=1,
    )

    # 1) 같은 경로의 중복 doc 값 3건 -> 1건만 등록, 2건 절약
    assert ex.add_candidate("http://127.0.0.1:8081/instructions.php?doc=readme", depth=1) is True
    assert ex.add_candidate("http://127.0.0.1:8081/instructions.php?doc=changelog", depth=1) is False
    assert ex.add_candidate("http://127.0.0.1:8081/instructions.php?doc=PDF", depth=1) is False
    assert len(ex.deduped_query_urls) == 2

    # 2) 같은 경로의 서로 다른 업무 라우팅 쿼리(action=profile vs action=orders) -> 둘 다 보존!
    assert ex.add_candidate("http://127.0.0.1:8081/app.php?action=profile", depth=1) is True
    assert ex.add_candidate("http://127.0.0.1:8081/app.php?action=orders", depth=1) is True

    # 3) 같은 경로의 서로 다른 파라미터 키 조합(?q= vs ?category=) -> 둘 다 보존!
    assert ex.add_candidate("http://127.0.0.1:8081/search?q=apple", depth=1) is True
    assert ex.add_candidate("http://127.0.0.1:8081/search?category=books", depth=1) is True

    # 4) 정상 인코딩 URL, 쿼리 값 안의 URL, SPA 해시 라우트 -> 모두 보존!
    assert ex.add_candidate("http://127.0.0.1:8081/docs/%EA%B3%B5%EC%A7%80.pdf", depth=1) is True
    assert ex.add_candidate("http://127.0.0.1:8081/redirect?to=https://owasp.org/crapi", depth=1) is True
    assert ex.add_candidate("http://127.0.0.1:8081/#/photo-wall", depth=1) is True


def test_crapi_blind_pack_handles_union_and_small_pool_denominator(tmp_path: Path) -> None:
    """후보가 5개 미만인 풀에서도 실제 분모를 사용하고 두 전략의 Top-K를 모두 블라인드 팩에 포함."""
    pool = [
        CollectedPoolItem(
            fact=ObservedFact(
                fact_id=f"c-{i}",
                target_app="OWASP crAPI",
                path=f"/api/v2/ep{i}",
                url=f"http://127.0.0.1:8888/api/v2/ep{i}",
                request_url=f"http://127.0.0.1:8888/api/v2/ep{i}",
                http_status=200,
                observed_json_keys=["email"] if i == 1 else [],
            ),
            expected_policy=ExpectedPolicy(decision="UNKNOWN"),
            depth=1,
            norm_path=f"/api/v2/ep{i}",
        )
        for i in range(1, 4)  # 3개(<5)
    ]
    summary = build_crapi_blind_review_from_pool(pool, extra_http_new=6, output_dir=tmp_path, sampling_seed=42)
    assert summary["top_k_denominator"] == 3
    assert summary["blind_pack_total_items"] == 3
    assert summary["human_review_status"] == "검토 대기 (사람 채점 전)"
    s1_text = Path(summary["blind_pack_stage1_md"]).read_text(encoding="utf-8")
    assert "legacy_rule" not in s1_text
    assert "정상 설명" not in s1_text or "모두 숨겼습니다" in s1_text
