"""One lossless presentation order for the product report and dashboard."""
from __future__ import annotations

from html import escape

from vsai.acip.schemas import Evidence, Finding

HEADING = "## 1. 판정과 근거"
_PRIORITY = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
_CLOSED = {"FALSE_POSITIVE", "REMEDIATED", "RESOLVED"}


def finding_rows(findings: list[Finding], evidences: dict[str, Evidence]) -> list[dict]:
    rows = []
    for f in findings:
        claims = [evidences[key].claim if key in evidences else "" for key in f.evidence_ids]
        rows.append({
            "id": f.id, "cwe_id": f.cwe_id, "status": f.status.value, "severity": f.severity,
            "asset_id": f.asset_id, "remediation": f.remediation, "evidence_ids": list(f.evidence_ids),
            "claim": claims[0] if claims else "", "additional_claims": claims[1:],
        })
    return rows


def group_indices(rows: list[dict]) -> list[list[int]]:
    """Group only complete, identical descriptions. Keep every source index, even repeated IDs."""
    groups = {}
    for index, row in enumerate(rows):
        fields = tuple(row.get(k, "") for k in ("cwe_id", "status", "severity", "remediation", "claim"))
        extra, ids = row.get("additional_claims", []), row.get("evidence_ids", [])
        if (not isinstance(extra, list) or not isinstance(ids, list)
                or not all(isinstance(v, str) for v in (*fields, *extra, *ids,
                                                         row.get("asset_id", ""), row.get("id", "")))):
            raise ValueError("Invalid finding fields")
        if "additional_claims" in row and len(extra) != max(0, len(ids) - 1):
            raise ValueError("Incomplete evidence list")
        key = (*fields, *extra)
        # Historical records may have only a primary claim. Never merge a known gap.
        if not all(v.strip() for v in key) or len(ids) > 1 + len(extra):
            key = (index,)
        groups.setdefault(key, []).append(index)

    def priority(indices):
        row = rows[indices[0]]
        return row.get("status") in _CLOSED, _PRIORITY.get(row.get("severity"), 5)

    return sorted(groups.values(), key=priority)


def _cell(value: str) -> str:
    # Disable Markdown links, inline images and table delimiters in recorded text.
    text = escape(" ".join(value.split()), quote=False)
    return "".join(f"&#{ord(c)};" if c in r"\|`[]*~_" else c for c in text) or "미기록"


def finding_section(rows: list[dict]) -> str:
    groups = group_indices(rows)
    lines = [HEADING, "", f"판정 기록 {len(rows)}건 · 검토 묶음 {len(groups)}개"]
    if groups:
        lines.extend(["", "같은 분류·상태·심각도·근거·권장 조치를 묶었습니다. 묶음 수로 실제 문제 수를 알 수 없습니다.",
                      "미해결 항목부터 심각도 순으로 표시합니다. 원본 번호는 저장 순서입니다."])
    for number, indices in enumerate(groups, 1):
        first = rows[indices[0]]
        claims = [first.get("claim", ""), *first.get("additional_claims", [])]
        lines.extend(["", f"### 묶음 {number} · {_cell(first.get('cwe_id', ''))} · {len(indices)}건", "",
                      f"- 상태와 심각도 · {_cell(first.get('status', ''))} / {_cell(first.get('severity', ''))}",
                      "- 근거 요약 · " + " / ".join(map(_cell, claims)),
                      "- 권장 조치 · " + _cell(first.get("remediation", "")), "",
                      "| 원본 번호 | 대상 | 판정 ID | 근거 ID (요약 순서) |", "| --- | --- | --- | --- |"])
        for index in indices:
            row = rows[index]
            refs = ", ".join(map(_cell, row.get("evidence_ids", []))) or "미기록"
            lines.append(f"| {index + 1} | {_cell(row.get('asset_id', ''))} | {_cell(row.get('id', ''))} | {refs} |")
    return "\n".join(lines)
