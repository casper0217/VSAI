"""Dashboard reporting tests use synthetic files and never launch the scanner."""
import json
import subprocess
import threading
import time
from contextlib import contextmanager

import httpx
import pytest

from vsai.dashboard.server import create_dashboard_server


def sample():
    return {"snapshots": [{"url": "local-example", "status_code": 200}],
            "findings": [], "role_comparisons": []}


@contextmanager
def dashboard(root):
    server = create_dashboard_server(root, host="127.0.0.1", port=0)
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
    thread.start()
    try:
        with httpx.Client(base_url=f"http://127.0.0.1:{server.server_port}", trust_env=False) as client:
            yield client
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def wait_result(client):
    deadline = time.monotonic() + 3
    while client.get("/api/overview").json()["scan_running"]:
        assert time.monotonic() < deadline
        time.sleep(0.01)
    return client.get("/api/latest-scan").json()


def test_previous_results_never_look_current_after_failure(tmp_path, monkeypatch):
    folder = tmp_path / "reports"
    folder.mkdir()
    previous = folder / "latest_scan.json"
    previous.write_text(json.dumps(sample()))
    original = previous.read_bytes()
    monkeypatch.setattr(subprocess, "run", lambda *a, **kw: subprocess.CompletedProcess([], 1))
    with dashboard(tmp_path) as client:
        assert len(client.get("/api/latest-scan").json()["snapshots"]) == 1
        assert client.post("/api/scan", json={"url": "http://127.0.0.1"}).status_code == 202
        result = wait_result(client)
        assert len(result["snapshots"]) == 0
        assert result["result_info"]["state"] == "failed"
        assert previous.read_bytes() == original


@pytest.mark.fast
@pytest.mark.parametrize("phase", ["running", "failed", "timeout"])
def test_unfinished_results_do_not_read_prior_rows(tmp_path, phase):
    from vsai.dashboard.results import read_result

    (tmp_path / "latest_scan.json").write_text(json.dumps(sample()))
    result = read_result(tmp_path, phase, "new")
    assert result["result_info"] == {"state": phase}
    assert not any(result[k] for k in ("snapshots", "findings", "role_comparisons"))


@pytest.mark.fast
def test_publication_matches_this_report_and_run_only(tmp_path, monkeypatch):
    from vsai.dashboard.results import publish_result, read_result

    assert read_result(tmp_path)["result_info"]["state"] == "empty"
    assert read_result(tmp_path, "finished", "new")["result_info"]["state"] == "unverified"
    report = tmp_path / "sample.md"
    report.write_text("local test")
    monkeypatch.setenv("VSAI_DASHBOARD_RUN_ID", "new")
    publish_result(report, sample(), ai_requested=False, analysis_count=0)
    current = read_result(tmp_path, "finished", "new")
    assert current["result_info"]["state"] == "current"
    assert current["ai_requested"] is False and current["analysis_count"] == 0
    assert read_result(tmp_path)["result_info"]["state"] == "saved"
    assert read_result(tmp_path, "finished", "other")["result_info"]["state"] == "unverified"
    report.write_text("changed")
    assert read_result(tmp_path, "finished", "new")["result_info"]["state"] == "unverified"
    assert not read_result(tmp_path)["snapshots"]


@pytest.mark.fast
@pytest.mark.parametrize("body", ["{", "[]", "{}", '{"snapshots":"wrong"}'])
def test_incomplete_files_are_not_empty_successes(tmp_path, body):
    from vsai.dashboard.results import read_result

    (tmp_path / "latest_scan.json").write_text(body)
    assert read_result(tmp_path)["result_info"]["state"] == "invalid"


@pytest.mark.fast
@pytest.mark.parametrize("rows", [[], [{}], [{"url": "local", "status_code": 0}],
                                  [{"url": "local", "status_code": 200, "is_soft_404": True}]])
def test_no_pages_is_not_a_clean_bill_of_health(tmp_path, rows):
    from vsai.dashboard.results import read_result

    (tmp_path / "latest_scan.json").write_text(json.dumps({**sample(), "snapshots": rows}))
    assert read_result(tmp_path)["result_info"]["state"] == "no_data"


@pytest.mark.fast
def test_publication_failure_preserves_last_saved_file(tmp_path, monkeypatch):
    from pathlib import Path
    from vsai.dashboard.results import publish_result

    previous = tmp_path / "latest_scan.json"
    previous.write_text("previous")
    report = tmp_path / "new.md"
    report.write_text("synthetic")

    def fail(*args):
        raise OSError("unavailable")

    monkeypatch.setattr(Path, "replace", fail)
    with pytest.raises(OSError):
        publish_result(report, sample(), ai_requested=True, analysis_count=0)
    assert previous.read_text() == "previous"
    assert set(tmp_path.iterdir()) == {previous, report}


@pytest.mark.parametrize("state", ["timeout", "failed", "unverified", "current"])
def test_worker_result_lifecycle(tmp_path, monkeypatch, state):
    from vsai.dashboard.results import publish_result

    folder = tmp_path / "reports"
    folder.mkdir()
    (folder / "latest_scan.json").write_text(json.dumps(sample()))
    release = threading.Event()

    def worker(*args, env, **kwargs):
        assert release.wait(4)
        if state == "timeout":
            raise subprocess.TimeoutExpired("mock", 180)
        if state == "failed":
            raise OSError("synthetic exception")
        if state == "current":
            report = folder / "new.md"
            report.write_text("new synthetic report")
            with monkeypatch.context() as child:
                child.setenv("VSAI_DASHBOARD_RUN_ID", env["VSAI_DASHBOARD_RUN_ID"])
                publish_result(report, sample(), ai_requested=False, analysis_count=0)
        return subprocess.CompletedProcess([], 0)

    monkeypatch.setattr(subprocess, "run", worker)
    with dashboard(tmp_path) as client:
        try:
            assert client.post("/api/scan", json={"url": "http://127.0.0.1"}).status_code == 202
            combined = client.get("/api/dashboard-result").json()
            assert combined["scan"]["result_info"]["state"] == "running"
            assert not combined["scan"]["snapshots"] and not combined["brief"]["findings"]
        finally:
            release.set()
        result = wait_result(client)
        assert result["result_info"]["state"] == state
        assert len(result["snapshots"]) == int(state == "current")
        assert "synthetic exception" not in json.dumps(result)


@pytest.mark.parametrize("success", [True, False])
def test_dashboard_browser_shows_only_current_totals(tmp_path, monkeypatch, success):
    from playwright.sync_api import expect, sync_playwright
    from vsai.core.reporter import MarkdownReporter
    from vsai.core.ingestor import PageSnapshot
    from vsai.dashboard.results import publish_result

    folder = tmp_path / "reports"
    folder.mkdir()
    (folder / "latest_scan.json").write_text(json.dumps(sample()))
    release = threading.Event()

    def worker(*args, env, **kwargs):
        assert release.wait(8)
        if success:
            data = sample()
            data["snapshots"] = [{"url": "new-example", "status_code": 200}]
            report = MarkdownReporter(folder).generate([PageSnapshot(**data["snapshots"][0])], [], [])
            with monkeypatch.context() as child:
                child.setenv("VSAI_DASHBOARD_RUN_ID", env["VSAI_DASHBOARD_RUN_ID"])
                publish_result(report, data, ai_requested=False, analysis_count=0)
            return subprocess.CompletedProcess([], 0)
        return subprocess.CompletedProcess([], 1)

    with dashboard(tmp_path) as client, sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True)
        try:
            page = browser.new_page(viewport={"width": 1200, "height": 730})
            errors = []
            page.on("pageerror", lambda exc: errors.append(type(exc).__name__))
            page.route("**/*", lambda route: route.continue_() if
                       route.request.url.startswith(str(client.base_url).rstrip("/") + "/") else route.abort())
            page.goto(str(client.base_url))
            expect(page.locator("#result-title")).to_contain_text("이전에 저장")
            expect(page.locator("#k-urls")).to_have_text("1")
            expect(page.locator("#result-ai")).to_contain_text("미기록")
            expect(page.locator("#reference-summary")).to_contain_text("기록되지 않았습니다")
            monkeypatch.setattr(subprocess, "run", worker)
            page.get_by_role("button", name="스캔 시작").click()
            expect(page.locator("#result-title")).to_have_text("점검 중입니다")
            expect(page.locator("#k-urls")).to_have_text("—")
            expect(page.locator("#reference-panel")).to_be_hidden()
            expect(page.locator("#tb-sitemap")).not_to_contain_text("local-example")
            release.set()
            if success:
                expect(page.locator("#result-title")).to_contain_text("이번 점검 보고서")
                expect(page.locator("#k-findings")).to_have_text("0")
                expect(page.locator("#result-detail")).to_contain_text("안전 여부는 알 수 없습니다")
                expect(page.locator("#result-ai")).to_contain_text("AI 분석 생략")
                expect(page.locator("#tb-sitemap")).to_contain_text("new-example")
                page.screenshot(path=tmp_path / "current.png")
                page.get_by_role("button", name="4. 리포트", exact=False).click()
                page.locator("#report-list button").first.click()
                expect(page.locator("#report-view")).to_contain_text("new-example")
            else:
                expect(page.locator("#result-title")).to_have_text("점검을 완료하지 못했습니다")
                expect(page.locator("#k-findings")).to_have_text("—")
                expect(page.locator("#result-detail")).to_contain_text("보류")
                page.screenshot(path=tmp_path / "failed.png")
            page.set_viewport_size({"width": 390, "height": 844})
            assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
            assert not errors
        finally:
            release.set()
            browser.close()


def test_partial_report_matches_the_browser_and_displays_actions(tmp_path):
    from playwright.sync_api import expect, sync_playwright

    from vsai.acip.schemas import Evidence, Finding, FindingStatus
    from vsai.core.report_references import ReferenceReport, PageReferences, Reference, page_digest
    from vsai.core.skill_loader import Skill
    from vsai.core.ingestor import PageSnapshot
    from vsai.core.report_summary import describe_result
    from vsai.core.reporter import MarkdownReporter
    from vsai.dashboard.results import publish_result

    folder = tmp_path / "reports"
    snap = PageSnapshot(url="http://127.0.0.1/example", status_code=200)
    claim = "필수 항목의 확인 기록이 없습니다."
    action = "담당자에게 원본 기록을 요청하세요."
    finding = Finding(id="sample", asset_id="예시 페이지", cwe_id="미분류", evidence_ids=["ev"],
                      status=FindingStatus.INCONCLUSIVE, remediation=action)
    evidence = Evidence(id="ev", observation_id="sample", source_ref="sample", claim=claim,
                        method="synthetic", provenance="synthetic", redacted_summary=claim)
    data = dict(snapshots=[{"url": snap.url, "status_code": 200}],
                findings=[{**finding.model_dump(mode="json"), "claim": claim}], role_comparisons=[],
                ai_requested=True, analysis_count=0, report_counts=dict(
                    page_attempts=2, page_failures=1, duplicates=0, comparison_failures=0,
                    limit_reached=False, ai_selected=1, ai_failures=1, ai_refusals=0))
    skill = Skill(id="mitre_cwe_123", owasp="General", title="예시", body="private-marker", source_path="local")
    trace = ReferenceReport.build([skill], [PageReferences(
        page=1, page_sha256=page_digest(data["snapshots"][0]), candidates=2, excluded=1,
        selected=[Reference.from_skill(skill)], request_built=True, outcome="failed")])
    data["references"] = trace.model_dump()
    summary = describe_result(data)
    report = MarkdownReporter(folder).generate([snap], [], [skill], references=trace, acip_findings=[finding],
                                               acip_evidences={"ev": evidence}, summary=summary)
    publish_result(report, data, ai_requested=True, analysis_count=0)
    text = report.read_text()
    assert summary.markdown() in text and action in text and "생략" not in text
    with dashboard(tmp_path) as client, sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True)
        try:
            page = browser.new_page(viewport={"width": 1200, "height": 760})
            page.route("**/*", lambda route: route.continue_() if
                       route.request.url.startswith(str(client.base_url).rstrip("/") + "/") else route.abort())
            page.goto(str(client.base_url))
            for name, sentence in vars(summary).items():
                field = "detail" if name == "findings" else name
                expect(page.locator("#result-" + field)).to_have_text(sentence)
            expect(page.locator("#reference-summary")).to_have_text(trace.display()["summary"])
            expect(page.locator("#tb-sitemap")).to_contain_text("#1")
            page.locator("#reference-details summary").click()
            line = trace.display()["details"][0]
            expect(page.locator("#reference-lines")).to_have_text(line)
            assert line in text and "private-marker" not in text
            page.get_by_role("button", name="2. 판정과 근거").click()
            for value in ("판단 보류", claim, action):
                expect(page.locator("#tb-findings")).to_contain_text(value)
            page.screenshot(path=tmp_path / "partial.png")
            page.set_viewport_size({"width": 390, "height": 844})
            assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
            expect(page.locator("#result-action")).to_be_visible()
            page.screenshot(path=tmp_path / "partial-mobile.png", full_page=True)
        finally:
            browser.close()


def test_group_filter_retains_original_numbers_and_all_targets(tmp_path):
    from playwright.sync_api import expect, sync_playwright

    folder = tmp_path / "reports"
    folder.mkdir()
    common = dict(status="OBSERVED", cwe_id="분류", severity="HIGH", claim="기록 대조", remediation="원본 확인")
    data = sample()
    data["findings"] = [dict(common, id=str(i), asset_id=f"page-{i}", evidence_ids=[f"ev-{i}"])
                        for i in range(3)]
    data["findings"][1].update(status="INCONCLUSIVE", severity="CRITICAL", claim="다른 근거")
    (folder / "latest_scan.json").write_text(json.dumps(data))
    with dashboard(tmp_path) as client, sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True)
        try:
            page = browser.new_page(viewport={"width": 1200, "height": 760})
            page.route("**/*", lambda route: route.continue_() if
                       route.request.url.startswith(str(client.base_url).rstrip("/") + "/") else route.abort())
            page.goto(str(client.base_url))
            page.get_by_role("button", name="2. 판정과 근거").click()
            expect(page.locator("#finding-count")).to_have_text("판정 기록 3건 · 검토 묶음 2개")
            rows = page.locator("#tb-findings tr")
            expect(rows).to_have_count(2)
            expect(rows.first).to_contain_text("다른 근거")
            rows.last.locator("summary").click()
            expect(rows.last).to_contain_text("#1 · page-0")
            expect(rows.last).to_contain_text("#3 · page-2")
            expect(rows.last).to_contain_text("ev-2")
            page.locator("#f-cwe").fill("page-2")
            expect(rows).to_have_count(1)
            expect(rows.first).to_contain_text("#2 · 분류")
            expect(rows.first).to_contain_text("원본 2건 중 1건")
            expect(rows.first).not_to_contain_text("page-0")
            expect(rows.first).to_contain_text("#3 · page-2")
            page.set_viewport_size({"width": 390, "height": 844})
            assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
            page.locator("#f-status").select_option("INCONCLUSIVE")
            expect(rows.first).to_contain_text("조건에 맞는 판정 결과가 없습니다")
            page.locator("#f-cwe").fill("")
            expect(rows.first).to_contain_text("#2 · page-1")
            expect(page.locator("#k-findings")).to_have_text("3")
        finally:
            browser.close()
