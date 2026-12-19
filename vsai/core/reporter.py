from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from vsai.acip.schemas import Evidence, Finding
from vsai.core.finding_groups import finding_rows, finding_section
from vsai.core.ingestor import PageSnapshot
from vsai.core.llm_client import PageAnalysisResult
from vsai.core.report_references import ReferenceReport
from vsai.core.report_summary import ReportSummary
from vsai.core.session import RoleComparisonResult
from vsai.core.skill_loader import Skill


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
        references: ReferenceReport | None = None,
    ) -> Path:
        now = datetime.now(timezone.utc)
        filename = f"vsai_report_{now.strftime('%Y%m%d_%H%M%S_%f')}.md"
        report_path = self.output_dir / filename
        scores = discovery_scores or {}
        findings = acip_findings or []
        evidences = acip_evidences or {}

        if references is not None and references != ReferenceReport.build(skills, references.pages):
            raise ValueError("Reference counts differ from loaded catalog")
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
            *([references.markdown(), ""] if references else []),
            finding_section(finding_rows(findings, evidences)),
            "",
            "## 2. 페이지별 응답 기록",
            "",
            f"- **생성 시각 (UTC):** {now.isoformat()}",
            f"- **저장된 페이지 기록:** {len(snapshots)}건",
            f"- **전체 판정 기록:** {len(findings)}건",
            f"- **AI 분석 결과 수:** {len(analyses)}건",
            *([] if references else [f"- **로드된 Skill 모듈 (총 {len(skills)}개):** {skill_summary}"]),
            "",
            "---",
            "",
            "| 번호 | URL | HTTP | 누락 헤더 수 | 폼 수 | Discovery 점수 | 비고 |",
            "| ---: | :--- | :---: | :---: | :---: | :---: | :--- |",
        ]

        for number, snap in enumerate(snapshots, 1):
            score_val = scores.get(snap.url, 0.0)
            note = "Soft 404 (제외)" if snap.is_soft_404 else (snap.title[:30] or "-")
            lines.append(
                f"| #{number} | `{snap.url}` | `{snap.status_code}` | {len(snap.missing_security_headers)} "
                f"| {len(snap.forms)} | {score_val:+.1f} | {note} |"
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
