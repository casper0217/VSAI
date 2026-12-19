"""The evidence verdict and optional AI context have separate sources of truth."""
import json

import pytest

from vsai.core.ingestor import PageSnapshot
from vsai.core.report_references import PageReferences, Reference, ReferenceReport, page_digest
from vsai.core.report_summary import describe_result
from vsai.core.reporter import MarkdownReporter
from vsai.core.skill_loader import Skill
from vsai.dashboard.results import publish_result, read_result

pytestmark = pytest.mark.fast


def material(key="mitre_cwe_123"):
    return Skill(id=key, title="local", body="private-marker", source_path="/private-marker", owasp="General")


def attempt(**changes):
    values = dict(page=1, page_sha256=page_digest({"url": "example", "status_code": 200}),
                  candidates=2, excluded=1, selected=[Reference.from_skill(material())],
                  request_built=True, outcome="result")
    return PageReferences(**{**values, **changes})


def document(pages, enabled=True):
    return dict(snapshots=[{"url": "example", "status_code": 200}], findings=[], role_comparisons=[],
                references=ReferenceReport.build([material()], pages).model_dump(),
                ai_requested=enabled, analysis_count=sum(p.outcome == "result" for p in pages),
                report_counts=dict(page_attempts=1, page_failures=0, duplicates=0, limit_reached=False,
                                   comparison_failures=0, ai_selected=len(pages),
                                   ai_failures=sum(p.outcome == "failed" for p in pages),
                                   ai_refusals=sum(p.outcome == "refused" for p in pages)))


@pytest.mark.parametrize("enabled", [False, True])
def test_no_requests_and_missing_legacy_data_are_distinct(enabled):
    data = document([], enabled)
    report = ReferenceReport.checked(data)
    assert "로드 1종" in report.display()["summary"]
    assert "실행하지 않았습니다" in report.display()["summary"]
    assert ("생략" if not enabled else "선택된 페이지가 없어") in describe_result(data).ai
    del data["references"]
    assert "참고 자료" not in describe_result(data).markdown()


@pytest.mark.parametrize("changes", [
    dict(candidates=0), dict(candidates=None), dict(excluded=True), dict(request_built=False),
    dict(selected=[Reference.from_skill(material())] * 2, candidates=3),
])
def test_invalid_combinations_are_rejected(changes):
    with pytest.raises(ValueError):
        attempt(**changes)


def test_search_failure_does_not_imply_a_request():
    page = attempt(candidates=None, excluded=0, selected=[], request_built=False, outcome="failed")
    view = ReferenceReport.checked(document([page])).display()
    assert "검색 미확인 1페이지" in view["summary"]
    assert "요청 구성 전 중단" in view["details"][0]
    prepared = attempt(outcome="failed", request_built=False)
    assert "AI 요청에 포함 0건" in ReferenceReport.checked(document([prepared])).display()["summary"]


def test_catalog_and_private_reference_validation():
    with pytest.raises(ValueError):
        ReferenceReport.build([material("mitre_cwe_999")], [attempt()])
    item = Reference.from_skill(material("private-marker@example.test"))
    assert "private-marker" not in item.model_dump_json()
    assert item.key.startswith("custom_")
    trace = ReferenceReport.build([material(), material("cisa_kev_cve_2020_1234"),
                                   material("a02_security_misconfig")], [attempt()])
    assert "내부 1 · CWE 1 · KEV 1" in trace.markdown()
    assert "private-marker" not in trace.markdown()


@pytest.mark.parametrize("change", ["page", "swap", "hash", "outcome", "remove", "source", "candidate"])
def test_mismatched_records_are_not_shown_as_current(tmp_path, change):
    data = document([attempt(outcome="refused")])
    report = MarkdownReporter(tmp_path).generate(
        [PageSnapshot(**data["snapshots"][0])], [], [material()],
        summary=describe_result(data), references=ReferenceReport.checked(data))
    publish_result(report, data, ai_requested=True, analysis_count=0)
    path = tmp_path / "latest_scan.json"
    saved = json.loads(path.read_bytes())
    assert read_result(tmp_path, "finished", saved["run_id"])["result_info"]["state"] == "current"
    page = saved["references"]["pages"][0]
    if change == "page":
        page["page"] = 2
    elif change == "swap":
        saved["snapshots"][0]["url"] = "other"
    elif change == "hash":
        page["selected"][0]["sha256"] = "0" * 64
    elif change == "outcome":
        page["outcome"] = "failed"
    elif change == "source":
        saved["references"].update(internal=1, cwe=0)
    elif change == "candidate":
        page["candidates"] += 1
    else:
        del saved["references"]
    path.write_text(json.dumps(saved))
    assert read_result(tmp_path, "finished", saved["run_id"])["result_info"]["state"] == "unverified"
