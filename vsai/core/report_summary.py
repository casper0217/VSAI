"""Plain-language scope and limitations shared by the product report and dashboard."""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass

from pydantic import BaseModel, ConfigDict, NonNegativeInt


class ReportCounts(BaseModel):
    """Events omitted from the final lists. A missing attempt count means file input."""
    model_config = ConfigDict(strict=True, frozen=True, extra="forbid")
    page_attempts: NonNegativeInt | None
    page_failures: NonNegativeInt
    duplicates: NonNegativeInt
    limit_reached: bool
    comparison_failures: NonNegativeInt
    ai_selected: NonNegativeInt
    ai_failures: NonNegativeInt
    ai_refusals: NonNegativeInt


@dataclass(frozen=True)
class ReportSummary:
    scope: str
    findings: str
    limits: str
    ai: str
    action: str

    def markdown(self) -> str:
        return "\n".join([
            "## 한눈에 보는 점검 결과", "",
            f"- **점검 범위** · {self.scope}",
            f"- **판정 기록** · {self.findings}",
            f"- **판단의 한계** · {self.limits}",
            f"- **AI 분석** · {self.ai}",
            f"- **다음 조치** · {self.action}",
        ])


def usable_page(row: dict) -> bool:
    return (isinstance(row.get("url"), str) and bool(row["url"].strip())
            and type(row.get("status_code")) is int and 100 <= row["status_code"] <= 599
            and not row.get("is_soft_404"))


def describe_result(data: dict) -> ReportSummary:
    """Use only counts and recorded statuses. Never quote URLs, exceptions or model output."""
    pages, findings = data["snapshots"], data["findings"]
    usable = sum(map(usable_page, pages))
    excluded = len(pages) - usable
    enabled, completed = data.get("ai_requested"), data.get("analysis_count")
    counts = ReportCounts.model_validate(data["report_counts"]) if "report_counts" in data else None
    limits = []
    if counts is not None:
        if (type(enabled) is not bool or type(completed) is not int or completed < 0
                or counts.ai_selected != completed + counts.ai_failures + counts.ai_refusals
                or counts.ai_selected > len(pages) or (not enabled and counts.ai_selected)
                or counts.comparison_failures > len(pages)):
            raise ValueError("Inconsistent analysis counts")
        if counts.page_attempts is not None:
            if counts.page_attempts != len(pages) + counts.page_failures + counts.duplicates:
                raise ValueError("Inconsistent page counts")
            scope = f"페이지 수집 {counts.page_attempts}회 중 응답 기록 {usable}건을 검토할 수 있습니다."
        else:
            if counts.page_failures or counts.duplicates or counts.limit_reached or counts.comparison_failures:
                raise ValueError("Unexpected collection counts for file input")
            scope = f"파일에서 읽은 기록 {len(pages)}건 중 {usable}건을 검토할 수 있습니다."
        if counts.page_failures:
            limits.append(f"페이지 수집 실패 {counts.page_failures}건")
        if counts.duplicates:
            limits.append(f"중복 제외 {counts.duplicates}건")
        if counts.comparison_failures:
            limits.append(f"권한 비교 실패 {counts.comparison_failures}건")
        if counts.limit_reached:
            limits.append("설정한 수집 한도 도달")
    else:
        scope = f"저장된 페이지 기록 {len(pages)}건 중 {usable}건을 검토할 수 있습니다."
        limits.append("수집 실패와 중복 제외 건수 미기록")
    if excluded:
        limits.append(f"응답 정보가 없거나 오류 안내 화면으로 분류해 제외한 기록 {excluded}건")
    if not usable:
        limits.append("판단할 페이지 없음")

    statuses = Counter(f.get("status") for f in findings if isinstance(f.get("status"), str))
    confirmed = statuses["CONFIRMED"]
    pending = statuses["SUSPECTED"] + statuses["INCONCLUSIVE"] + statuses["UNKNOWN"]
    observed = statuses["OBSERVED"]
    other = len(findings) - confirmed - observed - pending
    missing = sum(any(not isinstance(claim, str) or not claim.strip()
                      for claim in (f.get("claim"), *f.get("additional_claims", [])))
                  for f in findings if f.get("status") == "CONFIRMED")
    if missing:
        limits.append(f"확정으로 기록됐지만 근거 요약이 없는 항목 {missing}건")
    if pending:
        limits.append(f"추가 근거가 필요한 항목 {pending}건")
    if not usable:
        verdict = "페이지에 대한 판단을 보류합니다."
    elif not findings:
        verdict = "기록된 판정이 없습니다. 점검한 범위 밖의 안전 여부는 알 수 없습니다."
    else:
        verdict = f"확정 표시 {confirmed}건, 관찰 {observed}건, 확인 필요 {pending}건"
        if other:
            verdict += f", 기타 {other}건"
        verdict += "입니다."
        if len(findings) > 1:
            verdict += " 같은 문제가 여러 번 기록될 수 있습니다."

    if enabled is False:
        ai = "AI 분석 생략을 선택했습니다."
    elif counts is None:
        if enabled is True and type(completed) is int and completed > 0:
            ai = f"결과 {completed}건이 있습니다. 실패와 거절 건수는 미기록입니다."
        elif enabled is True:
            ai = "분석을 켰지만 결과가 없습니다. 사유는 미확인입니다."
        else:
            ai = "AI 사용 여부 미기록. 요청 여부나 실패 사유는 알 수 없습니다."
    elif not counts.ai_selected:
        ai = "분석 대상으로 선택된 페이지가 없어 요청하지 않았습니다."
    else:
        outcomes = [f"결과 {completed}건"]
        if counts.ai_failures:
            outcomes.append(f"요청 실패 {counts.ai_failures}건")
        if counts.ai_refusals:
            outcomes.append(f"응답 거절 {counts.ai_refusals}건")
        ai = f"선택한 {counts.ai_selected}건 중 " + ", ".join(outcomes) + "입니다."
    if not usable:
        action = "페이지 기록을 확보한 뒤 다시 검토하세요."
    elif missing:
        action = "근거 요약이 빠진 항목은 담당자가 원본 기록과 대조할 때까지 판단을 보류하세요."
    elif confirmed:
        action = "확정 표시 항목의 근거와 권장 조치를 담당자와 함께 확인하세요."
    elif pending or observed:
        action = "‘판정과 근거’에서 부족한 기록을 확인해 담당자에게 요청하세요."
    elif counts and (counts.page_failures or counts.comparison_failures or counts.limit_reached or excluded):
        action = "담당자와 함께 누락되거나 제외된 범위를 확인하세요."
    elif counts and (counts.ai_failures or counts.ai_refusals):
        action = "AI 설명이 없는 항목은 원본 기록을 기준으로 검토하세요."
    else:
        action = "점검하려던 페이지가 기록에 포함됐는지 확인하세요."
    return ReportSummary(scope, verdict, " · ".join(limits) or "기록된 범위에 한정한 결과입니다.", ai, action)
