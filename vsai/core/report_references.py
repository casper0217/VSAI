"""Minimal provenance for the product's optional model context.

The catalog is not a list of citations. Record each selected page separately,
without copying the search query, URLs, paths, prompt, model output or errors.
"""
from __future__ import annotations

from collections import Counter
import hashlib
import json
import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, NonNegativeInt, PositiveInt, model_validator

from vsai.core.skill_loader import Skill

HEADING = "## AI 참고 자료"
_LABEL = {"result": "분석 완료", "refused": "응답 거절", "failed": "분석 실패"}


def reference_block(skill: Skill) -> str:
    return f"### [{skill.id}] {skill.owasp} — {skill.title}\n{skill.body}"


def page_digest(snapshot: dict) -> str:
    identity = [snapshot.get(k) for k in ("url", "method", "status_code", "title", "missing_security_headers")]
    return hashlib.sha256(json.dumps(identity, separators=(",", ":")).encode()).hexdigest()


class _Record(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", frozen=True, hide_input_in_errors=True)


class Reference(_Record):
    key: str = Field(pattern=r"^[a-zA-Z0-9_-]{1,96}$")
    sha256: str = Field(pattern=r"^[a-f0-9]{64}$")

    @classmethod
    def from_skill(cls, skill: Skill) -> Reference:
        fingerprint = hashlib.sha256(reference_block(skill).encode()).hexdigest()
        # Keep only public catalog identifiers. Never print arbitrary custom IDs.
        known = re.fullmatch(r"(?:a[0-9]{2}_[a-z0-9_]+|cwe[0-9]+_[a-z0-9_]+|mitre_cwe_[0-9]+|"
                             r"cisa_kev_cve_[0-9]{4}_[0-9]{4,})", skill.id)
        key = skill.id if known and len(skill.id) <= 96 else "custom_" + fingerprint[:12]
        return cls(key=key, sha256=fingerprint)


class PageReferences(_Record):
    page: PositiveInt
    page_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    candidates: NonNegativeInt | None
    excluded: NonNegativeInt
    selected: list[Reference]
    request_built: bool
    outcome: Literal["result", "refused", "failed"]

    @model_validator(mode="after")
    def check_delivery(self):
        if self.candidates is None:
            if self.selected or self.excluded or self.request_built:
                raise ValueError("Unknown search cannot have delivered references")
        elif self.candidates != self.excluded + len(self.selected):
            raise ValueError("Candidate counts disagree")
        if len({ref.key for ref in self.selected}) != len(self.selected):
            raise ValueError("Duplicate reference within one page")
        if not self.request_built and self.outcome != "failed":
            raise ValueError("Response without a request")
        return self


class ReferenceReport(_Record):
    internal: NonNegativeInt
    cwe: NonNegativeInt
    kev: NonNegativeInt
    pages: list[PageReferences]

    @classmethod
    def build(cls, skills: list[Skill], pages: list[PageReferences]) -> ReferenceReport:
        selected = {ref for page in pages for ref in page.selected}
        if selected:
            keys = {ref.key for ref in selected}
            custom = any(k.startswith("custom_") for k in keys)
            if not selected.issubset(Reference.from_skill(s) for s in skills if custom or s.id in keys):
                raise ValueError("Selected material absent from loaded catalog")
        cwe = sum(s.id.startswith("mitre_cwe_") for s in skills)
        kev = sum(s.id.startswith("cisa_kev_") for s in skills)
        return cls(internal=len(skills) - cwe - kev, cwe=cwe, kev=kev, pages=pages)

    @classmethod
    def checked(cls, data: dict) -> ReferenceReport:
        report = cls.model_validate(data["references"])
        counts = data.get("report_counts")
        outcomes = Counter(p.outcome for p in report.pages)
        indices = {p.page for p in report.pages}
        snapshots = data["snapshots"]
        keys = {ref.key for page in report.pages for ref in page.selected}
        cwe = sum(k.startswith("mitre_cwe_") for k in keys)
        kev = sum(k.startswith("cisa_kev_") for k in keys)
        if (cwe > report.cwe or kev > report.kev or len(keys) - cwe - kev > report.internal
                or not isinstance(counts, dict) or len(report.pages) != counts.get("ai_selected")
                or outcomes["result"] != data.get("analysis_count")
                or outcomes["failed"] != counts.get("ai_failures")
                or outcomes["refused"] != counts.get("ai_refusals")
                or len(indices) != len(report.pages)
                or any(i > len(snapshots) or snapshots[i - 1].get("is_soft_404") for i in indices)
                or any(page_digest(snapshots[p.page - 1]) != p.page_sha256 for p in report.pages)
                or len({ref for p in report.pages for ref in p.selected}) != len(keys)):
            raise ValueError("Reference records disagree with the report")
        return report

    @property
    def loaded(self):
        return self.internal + self.cwe + self.kev

    def display(self) -> dict:
        known = sum(p.candidates or 0 for p in self.pages)
        missing = sum(p.candidates is None for p in self.pages)
        included = sum(len(p.selected) for p in self.pages if p.request_built)
        distinct = len({r.sha256 for p in self.pages if p.request_built for r in p.selected})
        summary = f"로드 {self.loaded}종 (내부 {self.internal} · CWE {self.cwe} · KEV {self.kev}). "
        if not self.pages:
            summary += "검색과 AI 요청을 실행하지 않았습니다."
        else:
            summary += f"검색 후보 {known}건, AI 요청에 포함 {included}건({distinct}종)."
            if missing:
                summary += f" 검색 미확인 {missing}페이지."
            summary += " 요청을 구성한 기록이며 모델의 수신이나 판단 근거를 입증하지 않습니다."
        details = []
        for p in self.pages:
            search = "검색 미확인" if p.candidates is None else f"후보 {p.candidates}건, 제외 {p.excluded}건"
            stage = "요청 구성" if p.request_built else "요청 구성 전 중단"
            refs = ", ".join(r.key for r in p.selected) or "없음"
            details.append(f"페이지 기록 #{p.page} · {_LABEL[p.outcome]} · {search} · {stage} · 선택 자료 {refs}")
        return {"summary": summary, "details": details}

    def markdown(self) -> str:
        view = self.display()
        digest = hashlib.sha256(self.model_dump_json().encode()).hexdigest()
        return "\n".join([HEADING, "", view["summary"], "", *("- " + line for line in view["details"]),
                          f"<!-- references-sha256={digest} -->"])
