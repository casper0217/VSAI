"""Product presentation only. No service calls or saved business records."""
import json
from copy import deepcopy

import pytest

from vsai.acip.schemas import Evidence, Finding, FindingStatus
from vsai.core.finding_groups import finding_rows, finding_section, group_indices
from vsai.core.report_summary import describe_result
from vsai.core.reporter import MarkdownReporter
from vsai.dashboard.results import publish_result, read_result

pytestmark = pytest.mark.fast


def row(**changes):
    values = dict(id="same", cwe_id="sample", status="OBSERVED", severity="HIGH",
                  asset_id="page-a", claim="기록 확인", remediation="원본 대조")
    return {**values, **changes}


@pytest.mark.parametrize("field", ["claim", "remediation", "status", "severity", "cwe_id"])
def test_only_equivalent_descriptions_merge(field):
    items = [row(), row(asset_id="page-b"), row(**{field: "other"}), row(), row(**{field: ""}),
             row(**{field: ""})]
    before = deepcopy(items)
    groups = group_indices(items)
    assert [0, 1, 3] in groups and [2] in groups and [4] in groups and [5] in groups
    assert sorted(i for group in groups for i in group) == list(range(len(items)))
    assert before == items


def test_open_severity_order_and_legacy_claims():
    rows = [row(severity="CRITICAL", status="RESOLVED"), row(severity="LOW"),
            row(severity="CRITICAL"), row(severity="LOW", asset_id="page-b")]
    assert group_indices(rows) == [[2], [1, 3], [0]]
    assert "판정 기록 0건 · 검토 묶음 0개" in finding_section([])


def test_no_js_claim_disappears_and_all_references_survive(tmp_path):
    evidence = {name: Evidence(id=name, observation_id="example", source_ref="sample", claim=claim,
                               method="synthetic", provenance="synthetic", redacted_summary=claim)
                for name, claim in (("ev1", "JS 번들 검토"), ("ev2", "추가 근거"), ("ev3", "JS 번들 검토"))}
    findings = [
        Finding(id=str(i), asset_id=f"page{i}", cwe_id="CWE-79", status=state,
                remediation=action, evidence_ids=ids)
        for i, (state, action, ids) in enumerate([
            (FindingStatus.OBSERVED, "검토", ["ev1"]),
            (FindingStatus.OBSERVED, "검토", ["ev3"]),
            (FindingStatus.INCONCLUSIVE, "검토", ["ev1"]),
            (FindingStatus.OBSERVED, "대조", ["ev1"]),
            (FindingStatus.OBSERVED, "검토", ["ev1", "ev2"]),
            (FindingStatus.CONFIRMED, "검토", ["ev1", "missing"]),
        ])
    ]
    records = finding_rows(findings, evidence)
    data = dict(snapshots=[dict(url="page0", status_code=200)], findings=records, role_comparisons=[])
    assert "판단을 보류" in describe_result(data).action
    report = MarkdownReporter(tmp_path).generate([], [], [], acip_findings=findings, acip_evidences=evidence)
    text = report.read_text()
    assert "판정 기록 6건 · 검토 묶음 5개" in text
    assert "JS 번들 검토 / 추가 근거" in text and "JS 번들 검토 / 미기록" in text
    for i, f in enumerate(findings):
        assert text.count(f"| {i+1} | {f.asset_id} | {f.id} | {', '.join(f.evidence_ids)} |") == 1
    publish_result(report, data, ai_requested=False, analysis_count=0)
    loaded = read_result(tmp_path)
    assert loaded["result_info"]["finding_groups"] == [[0, 1], [2], [3], [4], [5]]
    assert loaded["findings"] == records
    data["findings"][0]["remediation"] = "다른 조치"
    with pytest.raises(ValueError, match="summary"):
        publish_result(report, data, ai_requested=False, analysis_count=0)
    saved = tmp_path / "latest_scan.json"
    document = json.loads(saved.read_bytes())
    document["findings"][1]["asset_id"] = "changed"
    saved.write_text(json.dumps(document))
    assert read_result(tmp_path)["result_info"]["state"] == "unverified"


@pytest.mark.parametrize("bad", [dict(claim={}), dict(evidence_ids="ev"), dict(additional_claims=["x"]),
                                  dict(asset_id=17), dict(status=[])])
def test_invalid_saved_records_do_not_crash_dashboard(tmp_path, bad):
    data = dict(snapshots=[dict(url="sample", status_code=200)], findings=[row(**bad)], role_comparisons=[])
    (tmp_path / "latest_scan.json").write_text(json.dumps(data))
    assert read_result(tmp_path)["result_info"]["state"] == "invalid"


def test_table_text_cannot_add_a_row_or_image():
    text = finding_section([row(asset_id="a|b\n![x](example)", claim="<tag>")])
    assert "a&#124;b" in text and "![" not in text and "<tag>" not in text


def test_new_publication_requires_group_section_but_reads_old_summary(tmp_path):
    import hashlib

    data = dict(snapshots=[dict(url="sample", status_code=200)], findings=[row()], role_comparisons=[],
                report_counts=dict(page_attempts=1, page_failures=0, duplicates=0, limit_reached=False,
                                   comparison_failures=0, ai_selected=0, ai_failures=0, ai_refusals=0),
                ai_requested=False, analysis_count=0)
    report = tmp_path / "earlier.md"
    report.write_text("# VSAI\n\n" + describe_result(data).markdown() + "\n\n- **생성 시각**")
    with pytest.raises(ValueError, match="summary"):
        publish_result(report, data, ai_requested=False, analysis_count=0)
    data.update(report_name=report.name, report_sha256=hashlib.sha256(report.read_bytes()).hexdigest())
    (tmp_path / "latest_scan.json").write_text(json.dumps(data))
    assert read_result(tmp_path)["result_info"]["state"] == "saved"
