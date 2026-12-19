"""Product reporting only. Page collection, model, and assessment are synthetic."""
import asyncio
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest

from vsai.core.report_summary import describe_result
from vsai.dashboard.results import read_result

pytestmark = pytest.mark.fast


def record(**changes):
    counts = dict(page_attempts=1, page_failures=0, duplicates=0, comparison_failures=0,
                  limit_reached=False, ai_selected=0, ai_failures=0, ai_refusals=0)
    counts.update(changes)
    return dict(snapshots=[{"url": "private-marker", "status_code": 200}], findings=[],
                role_comparisons=[], report_counts=counts, ai_requested=True, analysis_count=0)


@pytest.mark.parametrize("enabled,selected,failed,refused,expected", [
    (False, 0, 0, 0, "생략을 선택"),
    (True, 0, 0, 0, "요청하지 않았습니다"),
    (True, 1, 1, 0, "요청 실패 1건"),
    (True, 1, 0, 1, "응답 거절 1건"),
    (True, 1, 0, 0, "결과 1건"),
])
def test_ai_outcomes_do_not_change_the_verdict(enabled, selected, failed, refused, expected):
    data = record(ai_selected=selected, ai_failures=failed, ai_refusals=refused)
    data.update(ai_requested=enabled, analysis_count=selected - failed - refused)
    summary = describe_result(data)
    assert expected in summary.ai
    assert "기록된 판정이 없습니다" in summary.findings
    assert "private-marker" not in summary.markdown()


@pytest.mark.parametrize("change", [
    {"page_attempts": 0}, {"page_failures": 1}, {"duplicates": -1}, {"ai_selected": 1},
    {"ai_refusals": True}, {"ai_failures": 2}, {"limit_reached": "true"}, {"comparison_failures": 2},
])
def test_contradictory_progress_never_describes_success(change):
    with pytest.raises(ValueError):
        describe_result(record(**change))


def test_previous_format_cannot_reconstruct_failure_reason():
    data = record()
    del data["report_counts"]
    assert "사유는 미확인" in describe_result(data).ai
    del data["ai_requested"]
    summary = describe_result(data)
    assert "미기록" in summary.ai and "미기록" in summary.limits


def test_unsubstantiated_status_does_not_become_a_recommendation_to_fix():
    data = record()
    data["findings"] = [{"status": "CONFIRMED", "claim": " "}, {"status": "SUSPECTED"},
                        {"status": "OBSERVED", "claim": "private-marker"}, {"status": "RESOLVED"}]
    summary = describe_result(data)
    assert "확정 표시 1건, 관찰 1건, 확인 필요 1건, 기타 1건" in summary.findings
    assert "근거 요약이 없는 항목 1건" in summary.limits
    assert "판단을 보류" in summary.action
    assert "private-marker" not in summary.markdown()


def test_no_usable_pages_retains_failures_and_withholds_judgment():
    data = record(page_attempts=2, page_failures=1)
    data["snapshots"][0]["is_soft_404"] = True
    summary = describe_result(data)
    assert "보류" in summary.findings
    assert "수집 실패 1건" in summary.limits and "제외한 기록 1건" in summary.limits


def test_product_report_uses_actual_recorded_outcomes(tmp_path, monkeypatch):
    from vsai import main

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(main, "load_dotenv", lambda: None)
    from vsai.core.skill_loader import Skill
    from vsai.core.report_references import Reference

    skill = Skill(id="a02_security_misconfig", owasp="General", title="예시", body="private-marker",
                  source_path="/private-marker")
    monkeypatch.setattr(main, "SkillLoader", Mock(return_value=Mock(load_all=lambda **kw: [skill])))
    router = main.SkillRouter([skill])
    monkeypatch.setattr(router.store, "search", lambda **kw: [("stale-id", 1.0), (skill.id, 0.5)])
    monkeypatch.setattr(main, "SkillRouter", Mock(return_value=router))
    monkeypatch.setattr(main, "SessionManager", Mock(return_value=Mock(
        roles=[], compare_access=AsyncMock(side_effect=ValueError("private-marker")))))
    monkeypatch.setattr(main, "ASMDiffScanner", Mock(return_value=Mock(record_and_diff=lambda **kw: {"has_previous": False})))
    monkeypatch.setattr(main, "analyze_web_observation", lambda *args: (None, []))
    monkeypatch.setattr(main, "snapshot_to_observation", lambda *a, **kw: None)
    monkeypatch.setattr(main, "Guardrail", Mock())
    nodes = [SimpleNamespace(url=f"http://127.0.0.1/{i}", depth=0, arm="mock") for i in range(6)]
    explorer = Mock(select_next=Mock(side_effect=nodes), contextual_prior=lambda _: 0,
                    normalize_url=lambda u: u, compute_reward=lambda **kw: (0, ""))
    monkeypatch.setattr(main, "ExplorationEngine", Mock(return_value=explorer))
    pages = [main.PageSnapshot(url=node.url, status_code=200) for node in nodes]
    pages[4].is_soft_404 = True
    source = Mock(calibrate_soft_404=AsyncMock(return_value=False), fetch_standard_metadata=AsyncMock(return_value=[]),
                  fetch_url=AsyncMock(side_effect=[*pages[:3], pages[0], pages[4], OSError("private-marker")]),
                  check_soft_404=lambda p: p.is_soft_404, close_browser=AsyncMock())
    monkeypatch.setattr(main, "WebIngestor", Mock(return_value=source))
    # Keep the actual request builder, replacing only the SDK boundary.
    provider = object.__new__(main.OpenAIProvider)
    provider.config = SimpleNamespace(model="mock", temperature=None)
    provider.client = Mock()
    def reply(parsed=None, refusal=None):
        return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(parsed=parsed, refusal=refusal))])

    parse = AsyncMock(side_effect=[reply(main.PageAnalysisResult(url=pages[0].url, summary="모의 설명")),
                                   reply(refusal="private-marker"), RuntimeError("private-marker")])
    provider.client.beta.chat.completions.parse = parse
    monkeypatch.setattr(main, "OpenAIProvider", Mock(return_value=provider))
    asyncio.run(main.run(nodes[0].url, None, None, None, 6, 3, False, False, False))
    folder = tmp_path / "reports"
    data = read_result(folder)
    assert data["result_info"]["state"] == "saved"
    summary = data["result_info"]["summary"]
    text = (folder / data["report_name"]).read_text()
    assert all(value in text for value in summary.values())
    assert "6회 중 응답 기록 3건" in summary["scope"]
    for part in ["수집 실패 1건", "중복 제외 1건", "권한 비교 실패 3건", "한도 도달", "제외한 기록 1건"]:
        assert part in summary["limits"]
    assert "결과 1건, 요청 실패 1건, 응답 거절 1건" in summary["ai"]
    assert "private-marker" not in text and "생략되었습니다" not in text
    trace = data["references"]
    assert trace["internal"] == 1 and len(trace["pages"]) == parse.await_count == 3
    assert "private-marker" not in json.dumps(trace) and "stale-id" not in json.dumps(trace)
    assert [p["outcome"] for p in trace["pages"]] == ["result", "refused", "failed"]
    assert [p["page"] for p in trace["pages"]] == [1, 2, 3]
    for request, page in zip(parse.await_args_list, trace["pages"]):
        assert page["request_built"] and page["selected"] == [Reference.from_skill(skill).model_dump()]
        assert "private-marker" in request.kwargs["messages"][0]["content"]
        assert page["candidates"] == 2 and page["excluded"] == 1
    assert "검색 후보 6건, AI 요청에 포함 3건(1종)" in text
    assert all(line in text for line in data["result_info"]["references"]["details"])
    path = folder / "latest_scan.json"
    original = json.loads(path.read_bytes())
    original["report_counts"].update(ai_failures=0, ai_refusals=2)
    path.write_text(json.dumps(original))
    assert read_result(folder)["result_info"]["state"] == "unverified"
    del original["report_counts"]
    path.write_text(json.dumps(original))
    assert read_result(folder)["result_info"]["state"] == "unverified"
