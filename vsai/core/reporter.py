from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from vsai.acip.schemas import Evidence, Finding
from vsai.core.ingestor import PageSnapshot
from vsai.core.llm_client import PageAnalysisResult
from vsai.core.report_summary import ReportSummary
from vsai.core.session import RoleComparisonResult
from vsai.core.skill_loader import Skill


def _cell(value: str) -> str:
    return " ".join(value.split()).replace("|", "&#124;").replace("<", "&lt;").replace(">", "&gt;") or "미기록"


class MarkdownReporter:
    """컨설팅 스타일의 Markdown 보안 점검 리포트 생성기 (사이트 맵 + ACIP 증거 판정 + 선별 LLM 심층 분석)."""

    def __init__(self, output_dir: str | Path = "reports") -> None:
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)

    def generate(
        self,
        snapshots: list[PageSnapshot],
        analyses: list[PageAnalysisResult],
        skills: list[Skill],
        role_comparisons: list[RoleComparisonResult] | None = None,
        discovery_scores: dict[str, float] | None = None,
        acip_findings: list[Finding] | None = None,
        acip_evidences: dict[str, Evidence] | None = None,
        asm_diff: dict | None = None,
        summary: ReportSummary | None = None,
    ) -> Path:
        now = datetime.now(timezone.utc)
        filename = f"vsai_report_{now.strftime('%Y%m%d_%H%M%S_%f')}.md"
        report_path = self.output_dir / filename
        scores = discovery_scores or {}
        findings = acip_findings or []
        evidences = acip_evidences or {}

        curated_ids = [s.id for s in skills if not s.id.startswith(("mitre_cwe_", "cisa_kev_"))]
        kb_count = len(skills) - len(curated_ids)
        skill_summary = ", ".join(curated_ids[:10]) or "없음"
        if len(curated_ids) > 10:
            skill_summary += f" 외 핵심 {len(curated_ids) - 10}개"
        if kb_count > 0:
            skill_summary += f" + 공식 KB {kb_count}건 (MITRE CWE + CISA KEV)"

        lines: list[str] = [
            "# VSAI / ACIP v3.1 웹 보안 점검 리포트",
            "",
            *([summary.markdown(), ""] if summary else []),
            f"- **생성 시각 (UTC):** {now.isoformat()}",
            f"- **저장된 페이지 기록:** {len(snapshots)}건",
            f"- **전체 판정 기록:** {len(findings)}건",
            f"- **AI 분석 결과 수:** {len(analyses)}건",
            f"- **로드된 Skill 모듈 (총 {len(skills)}개):** {skill_summary}",
            "",
            "---",
            "",
            "## 1. 페이지별 응답 기록",
            "",
            "| URL | HTTP | 누락 헤더 수 | 폼 수 | Discovery 점수 | 비고 |",
            "| :--- | :---: | :---: | :---: | :---: | :--- |",
        ]

        for snap in snapshots:
            score_val = scores.get(snap.url, 0.0)
            note = "Soft 404 (제외)" if snap.is_soft_404 else (snap.title[:30] or "-")
            lines.append(
                f"| `{snap.url}` | `{snap.status_code}` | {len(snap.missing_security_headers)} "
                f"| {len(snap.forms)} | {score_val:+.1f} | {note} |"
            )

        if findings:
            # 사이트 전역 공통 헤더 이슈(CWE-693, CWE-942) 및 동일 JS 번들 중복(CWE-79/CWE-798)은 그룹으로 묶고,
            # 개별 엔드포인트 고유 취약점을 최상단에 강조
            global_cwes = {"CWE-693", "CWE-942"}
            endpoint_findings: list[Finding] = []
            seen_js_claims: set[tuple[str, str]] = set()
            grouped_global: dict[tuple[str, str, str, str], list[str]] = {}
            for f in findings:
                claim = (
                    evidences[f.evidence_ids[0]].claim
                    if f.evidence_ids and f.evidence_ids[0] in evidences
                    else ""
                )
                if f.cwe_id in global_cwes:
                    key = (f.cwe_id, f.status.value, claim, f.remediation)
                    grouped_global.setdefault(key, []).append(f.asset_id)
                elif f.cwe_id in ("CWE-79", "CWE-798") and "JS 번들" in claim:
                    js_key = (f.cwe_id, claim)
                    if js_key not in seen_js_claims:
                        seen_js_claims.add(js_key)
                        endpoint_findings.append(f)
                else:
                    endpoint_findings.append(f)

            lines.extend(
                [
                    "",
                    "---",
                    "",
                    "## 2. 판정과 근거",
                    "",
                    "### 2.1 개별 엔드포인트 고유 이슈 (우선 검토)",
                    "",
                    "| CWE | 상태 | 심각도 | 대상 URL | 근거 요약 | 권장 조치 |",
                    "| :--- | :---: | :---: | :--- | :--- | :--- |",
                ]
            )
            if not endpoint_findings:
                lines.append("| - | - | - | - | 발견된 개별 엔드포인트 고유 이슈 없음 | - |")
            else:
                for f in endpoint_findings:
                    ev_summary = ""
                    if f.evidence_ids and f.evidence_ids[0] in evidences:
                        ev_summary = evidences[f.evidence_ids[0]].claim
                    lines.append(
                        f"| `{f.cwe_id}` | `{f.status.value}` | `{f.severity}` | `{f.asset_id}` | {_cell(ev_summary)} | {_cell(f.remediation)} |"
                    )

            if grouped_global:
                lines.extend(
                    [
                        "",
                        "### 2.2 사이트 전역 공통 설정 이슈 (중복 요약)",
                        "",
                        "| CWE | 상태 | 영향 경로 수 | 근거 요약 | 권장 조치 |",
                        "| :--- | :---: | :---: | :--- | :--- |",
                    ]
                )
                for (cwe_id, status_val, claim, remediation), urls in grouped_global.items():
                    lines.append(
                        f"| `{cwe_id}` | `{status_val}` | {len(urls)}건 | {_cell(claim)} | {_cell(remediation)} |"
                    )

        lines.extend(
            [
                "",
                "---",
                "",
                "## 3. AI 분석 결과",
                "",
            ]
        )

        if not analyses:
            lines.append(summary.ai if summary else "AI 분석 결과가 없습니다. 사유는 미확인입니다.")
            lines.append("")
        else:
            snap_by_url = {s.url: s for s in snapshots}
            for idx, analysis in enumerate(analyses, start=1):
                snap = snap_by_url.get(analysis.url)
                method = snap.method if snap else "GET"
                status = snap.status_code if snap else 0
                missing = snap.missing_security_headers if snap else []
                lines.extend(
                    [
                        f"### {idx}. `{method} {analysis.url}` (HTTP {status})",
                        f"- **페이지 요약:** {analysis.summary}",
                        f"- **추정 기술 스택:** {', '.join(analysis.tech_stack) or '식별되지 않음'}",
                        f"- **누락된 보안 헤더 (A02:2025):** {', '.join(missing) or '없음'}",
                        f"- **주요 파라미터/입력 필드:** {', '.join(analysis.interesting_parameters) or '없음'}",
                        f"- **OWASP Top 10:2025 검토 영역:** {', '.join(analysis.owasp_review_areas) or '없음'}",
                        "",
                        "**권장 후속 점검 항목:**",
                    ]
                )
                for item in analysis.recommended_next_checks:
                    lines.append(f"- {item}")
                lines.append("")

        if role_comparisons:
            lines.extend(
                [
                    "---",
                    "",
                    "## 4. 다중 권한 접근 제어 비교 (A01:2025)",
                    "",
                ]
            )
            for comp in role_comparisons:
                lines.append(f"### 대상: `{comp.url}`")
                lines.append(f"- **관찰 결과:** {comp.observation}")
                lines.append("| 권한 (Role) | HTTP 상태 코드 | 응답 크기 (Bytes) |")
                lines.append("| :--- | :---: | :---: |")
                for role_name, info in comp.results.items():
                    lines.append(
                        f"| `{role_name}` | `{info['status_code']}` | `{info['content_length']}` |"
                    )
                lines.append("")

        if asm_diff and asm_diff.get("has_previous"):
            lines.extend(
                [
                    "---",
                    "",
                    "## 5. 공격 표면 변화 탐지 (ASM Diff — 이전 스캔 대비)",
                    "",
                    f"- **이전 스캔 시각 (UTC):** `{asm_diff.get('previous_timestamp')}`",
                    f"- **신규 발견 경로 ({len(asm_diff.get('new_urls', []))}건):** {', '.join(asm_diff.get('new_urls', [])[:10]) or '없음'}",
                    f"- **신규 발생 이슈 ({len(asm_diff.get('new_findings', []))}건):** {len(asm_diff.get('new_findings', []))}건",
                    f"- **해결된 이슈 ({len(asm_diff.get('resolved_findings', []))}건):** {len(asm_diff.get('resolved_findings', []))}건",
                    "",
                ]
            )

        with report_path.open("x", encoding="utf-8") as stream:
            stream.write("\n".join(lines))
        return report_path
