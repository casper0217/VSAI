from __future__ import annotations

import asyncio
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import httpx
import pytest

from vsai.core.explorer import ExplorationEngine
from vsai.research.triage_benchmark import CollectedPoolItem, ReferenceReviewTarget
from vsai.research.triage_experiments_ab import (
    collect_app_with_metrics,
    compare_role_traces,
    evaluate_experiment_a_on_pool,
    export_blind_human_review_pack,
    probe_role_with_trace,
)
from vsai.research.triage_schemas import (
    EvidenceTriageScorer,
    ExpectedPolicy,
    HttpCostBreakdown,
    ObservedFact,
    extract_common_features_from_observed_fact,
)


def test_identical_condition_role_diff_trailing_slash_query_and_size_similar() -> None:
    """실험 A 불변식: 끝 슬래시·쿼리 차이, 동일 주체 301→200 무오탐, 크기 유사 vs 바이트 일치 구분."""

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            pass

        def do_GET(self) -> None:
            is_auth = self.headers.get("Authorization") == "Bearer syn-user-a"
            if self.path == "/dir":
                self.send_response(301)
                self.send_header("Location", "/dir/")
                self.end_headers()
            elif self.path == "/dir/":
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(b"<html><body>Public Dir Page</body></html>")
            elif self.path == "/protected/":
                if not is_auth:
                    self.send_response(302)
                    self.send_header("Location", "/login")
                    self.end_headers()
                else:
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.end_headers()
                    self.wfile.write(b"<html><body>Protected Feature</body></html>")
            elif self.path == "/login":
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(b"<html><form><input type='password' name='pw'></form>Login</html>")
            elif self.path == "/item?id=1":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"item":"alpha_one"}')
            elif self.path == "/item?id=2":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"item":"beta_two_different_body"}')
            elif self.path == "/similar-size":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                if is_auth:
                    self.wfile.write(b'{"user":"alice","msg":"hello_12345"}')
                else:
                    self.wfile.write(b'{"user":"guest","msg":"world_67890"}')
            else:
                self.send_response(404)
                self.end_headers()

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{port}"

    async def _run() -> None:
        async with httpx.AsyncClient(timeout=5.0, follow_redirects=False) as client:
            # 1) 같은 주체(또는 동일 권한 역할)가 /dir (301→/dir/→200) 2회 요청: 권한 차이 False
            t1 = await probe_role_with_trace(client, "user_a", f"{base}/dir", redirect_policy="follow_same_host")
            t2 = await probe_role_with_trace(client, "user_a_repeat", f"{base}/dir", redirect_policy="follow_same_host")
            assert t1.first_status == 301 and t1.final_status == 200
            assert t1.final_path == "/dir/"
            assert t1.http_requests_sent == 2
            cmp_same = compare_role_traces(t1, t2)
            assert cmp_same["role_outcome_diff"] is False
            assert cmp_same["body_comparison_level"] == "byte_identical_unverified_resource"

            # 2) 끝 슬래시(/dir vs /dir/) 또는 쿼리(/item?id=1 vs /item?id=2)가 다른 요청 비교 시 예외
            t_slash = await probe_role_with_trace(client, "user_a", f"{base}/dir/", redirect_policy="follow_same_host")
            assert t_slash.first_status == 200 and t_slash.http_requests_sent == 1
            with pytest.raises(ValueError, match="일치하지 않습니다"):
                compare_role_traces(t1, t_slash)

            t_q1 = await probe_role_with_trace(client, "anon", f"{base}/item?id=1", redirect_policy="follow_same_host")
            t_q2 = await probe_role_with_trace(client, "anon", f"{base}/item?id=2", redirect_policy="follow_same_host")
            assert t_q1.final_path == "/item?id=1"
            assert t_q2.final_path == "/item?id=2"
            with pytest.raises(ValueError, match="일치하지 않습니다"):
                compare_role_traces(t_q1, t_q2)

            # 3) 리다이렉트 정책 불일치(follow_same_host vs no_follow) 비교 시 예외
            t_nf = await probe_role_with_trace(client, "anon", f"{base}/dir", redirect_policy="no_follow")
            with pytest.raises(ValueError, match="일치하지 않습니다"):
                compare_role_traces(t1, t_nf)

            # 4) /protected/: anonymous는 302→/login→200(2 HTTP), user_a는 200→/protected/(1 HTTP)
            t_p_anon = await probe_role_with_trace(client, "anonymous", f"{base}/protected/", redirect_policy="follow_same_host")
            t_p_auth = await probe_role_with_trace(
                client,
                "user_a",
                f"{base}/protected/",
                headers={"Authorization": "Bearer syn-user-a"},
                redirect_policy="follow_same_host",
            )
            assert t_p_anon.first_status == 302 and t_p_anon.final_status == 200 and t_p_anon.final_path == "/login"
            assert t_p_anon.http_requests_sent == 2
            assert t_p_auth.first_status == 200 and t_p_auth.final_path == "/protected/"
            assert t_p_auth.http_requests_sent == 1
            cmp_prot = compare_role_traces(t_p_anon, t_p_auth)
            assert cmp_prot["role_outcome_diff"] is True

            # 5) /similar-size: 길이만 같고 본문은 다름 -> size_similar(응답 크기 유사), 동일 본문 표현 금지
            t_s_anon = await probe_role_with_trace(client, "anonymous", f"{base}/similar-size", redirect_policy="follow_same_host")
            t_s_auth = await probe_role_with_trace(
                client,
                "user_a",
                f"{base}/similar-size",
                headers={"Authorization": "Bearer syn-user-a"},
                redirect_policy="follow_same_host",
            )
            cmp_sim = compare_role_traces(t_s_anon, t_s_auth)
            assert cmp_sim["role_outcome_diff"] is False
            assert cmp_sim["body_comparison_level"] == "size_similar"

            fact = ObservedFact(
                fact_id="f-sim",
                target_app=base,
                path="/similar-size",
                url=f"{base}/similar-size",
                request_url=f"{base}/similar-size",
                http_status=200,
                content_type="application/json",
                observed_json_keys=["user", "msg"],
                role_traces={"anonymous": t_s_anon, "user_a": t_s_auth},
                role_outcome_diff_verified=False,
                anon_vs_auth_body_level="size_similar",
            )
            rec = EvidenceTriageScorer().score_and_explain(
                fact, extract_common_features_from_observed_fact(fact), ExpectedPolicy(decision="UNKNOWN")
            )
            joined = " ".join(rec.observed_evidence_reasons)
            assert "응답 크기 유사" in joined
            assert "동일한 본문" not in joined
            assert rec.expected_policy_decision == "UNKNOWN"

    try:
        asyncio.run(_run())
    finally:
        server.shutdown()


def test_http_cost_accounting_separates_page_visits_from_actual_httpx_sent(tmp_path: Path) -> None:
    """수집 작업 수(페이지 방문)와 실제 httpx 송신 수(리다이렉트 홉·메타데이터 포함) 엄격 분리 검증."""

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            pass

        def do_GET(self) -> None:
            if self.path == "/":
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(b"<html><body><a href='/redir'>R</a></body></html>")
            elif self.path == "/redir":
                self.send_response(301)
                self.send_header("Location", "/redir/")
                self.end_headers()
            elif self.path == "/redir/":
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(b"<html><body>Landed</body></html>")
            else:
                self.send_response(404)
                self.end_headers()

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        res = asyncio.run(
            collect_app_with_metrics(
                app_name="CostTestApp",
                base_url=f"http://127.0.0.1:{port}",
                crawl_budget=10,
                use_browser=False,
                filter_malformed_syntax=False,
                db_path=tmp_path / "cost.db",
                audit_log_path=tmp_path / "cost_audit.jsonl",
            )
        )
        c = res.http_costs
        assert c.collection_page_visits == 2  # /, /redir
        assert c.soft404_http_sent == 1
        assert c.metadata_http_sent == 5  # robots, sitemap, swagger, openapi, api-docs
        assert c.page_get_http_sent == 2
        assert c.redirect_hop_http_sent == 1  # /redir -> /redir/
        assert c.httpx_collection_requests_sent == (
            c.soft404_http_sent + c.metadata_http_sent + c.page_get_http_sent + c.redirect_hop_http_sent + c.js_bundle_http_sent
        )
        assert c.httpx_collection_requests_sent > c.collection_page_visits
        assert "미계측" in c.browser_subresource_http_note
    finally:
        server.shutdown()


def test_experiment_b_syntax_filter_keeps_valid_spa_encoded_and_query_urls(tmp_path: Path) -> None:
    """실험 B 회귀 테스트: 구문 잡음만 제거하고 SPA 해시·인코딩 정상 경로·쿼리 내 URL은 보존."""
    ex = ExplorationEngine(
        allowed_hosts=["127.0.0.1"],
        db_path=tmp_path / "ex.db",
        target_netloc="127.0.0.1:3000",
        strategy="deterministic",
        filter_malformed_syntax=True,
    )

    valid_urls = [
        "http://127.0.0.1:3000/#/photo-wall",
        "http://127.0.0.1:3000/#/search?q=apple",
        "http://127.0.0.1:3000/ftp/package%202026.json",
        "http://127.0.0.1:3000/docs/%EA%B3%B5%EC%A7%80.pdf",
        "http://127.0.0.1:3000/redirect?to=https://owasp.org/www-project-juice-shop/",
    ]
    malformed_urls = [
        'http://127.0.0.1:3000/rest/admin/"https:/steamcommunity.com/sharedfiles/filedetails',
        'http://127.0.0.1:3000/rest/admin/"',
        "http://127.0.0.1:3000/rest/admin/%22https:/example.org%22",
        "http://127.0.0.1:3000/api/{template_var}",
    ]

    for u in valid_urls:
        assert ex.add_candidate(u, depth=1) is True, f"정상 URL이 잘못 제거됨: {u}"
    for u in malformed_urls:
        assert ex.add_candidate(u, depth=1) is False, f"구문 잡음이 걸러지지 않음: {u}"

    assert len(ex.filtered_malformed_urls) == len(malformed_urls)
    assert len(ex.nodes) == len(valid_urls)


def test_blind_human_review_pack_hides_scores_strategies_and_keeps_pending(tmp_path: Path) -> None:
    """독립 검토 3단계 분리: 전략명·점수·카탈로그 라벨 비노출 및 미등재 항목 자동 정상/오탐 확정 금지."""
    pool = [
        CollectedPoolItem(
            fact=ObservedFact(
                fact_id="b-1",
                target_app="Demo",
                path="/phpinfo.php",
                url="http://127.0.0.1:8081/phpinfo.php",
                request_url="http://127.0.0.1:8081/phpinfo.php",
                http_status=200,
                observed_sensitive_markers=["phpinfo_diag"],
            ),
            depth=1,
            norm_path="/phpinfo.php",
        ),
        CollectedPoolItem(
            fact=ObservedFact(
                fact_id="b-2",
                target_app="Demo",
                path="/custom-page",
                url="http://127.0.0.1:8081/custom-page",
                request_url="http://127.0.0.1:8081/custom-page",
                http_status=200,
                forms_count=1,
            ),
            depth=1,
            norm_path="/custom-page",
        ),
    ]
    refs = (ReferenceReviewTarget("/phpinfo.php", "info_disclosure", "G-PHP", "phpinfo"),)
    res = evaluate_experiment_a_on_pool(
        app_name="Demo",
        base_url="http://127.0.0.1:8081",
        base_pool=pool,
        enriched_pool=pool,
        reference_targets=refs,
        crawl_budget=10,
        role_diff_http_budget=10,
        redirect_policy="follow_same_host",
        http_costs=HttpCostBreakdown(),
        baseline_pool_diff_note="test",
    )

    # 카탈로그 밖 항목을 자동으로 정상/오탐으로 확정하지 않음
    assert res.three_tier_outcomes["b-2"].catalog_path_status == "카탈로그 미등재(자동 정상·오탐 확정 금지)"
    assert res.three_tier_outcomes["b-2"].tester_review_value == "검토 대기"
    assert res.three_tier_outcomes["b-2"].confirmed_vulnerability_status == "검토 대기"

    md_p, json_p, key_p = export_blind_human_review_pack([(res, pool)], output_dir=tmp_path)
    md_text = md_p.read_text(encoding="utf-8")
    blind_data = json.loads(json_p.read_text(encoding="utf-8"))
    key_data = json.loads(key_p.read_text(encoding="utf-8"))

    # 블라인드 팩에는 전략명·점수·카탈로그 라벨이 절대 노출되지 않음
    for forbidden in ("legacy_rule", "with_roles", "collector_only", "triage_score", "카탈로그 경로 적중"):
        assert forbidden not in md_text
        assert forbidden not in json_p.read_text(encoding="utf-8")

    assert len(blind_data) == 2 and len(key_data) == 2
    assert all(item["tester_review_value"] == "검토 대기" for item in blind_data)
    assert all(item["confirmed_vulnerability_status"] == "검토 대기" for item in blind_data)
