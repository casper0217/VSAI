"""Summarize completed observation records without modifying the original run."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sqlite3
from pathlib import Path
from time import perf_counter
from typing import Literal

import httpx
from pydantic import BaseModel, ConfigDict, Field, model_validator

from vsai.web.observation_model import BrowserApiCounts
from vsai.web.report_evidence import ReportEvidenceError
from vsai.web.report_run import HAR_REPORT, LOCAL_REPORT, VM_REPORT, ReportFormat, load_report_with_digest
from vsai.web.summary_usage import OUTPUT_LIMIT, SummaryBudget, UsageTotals, reserve, settle


REQUEST_TIMEOUT = 30
SYSTEM_PROMPT = (
    "한국어로 운영 기록을 읽는 담당자에게 관측 범위와 누락이 해석에 미치는 영향을 "
    "두 문장 이내로 설명하세요. 제공된 집계만 사용하고 원인이나 보안 판정을 추측하지 마세요."
)


class SummarySettingsError(ValueError):
    """The request does not match the pre-registered summary settings."""


class OfflineOnlyError(SummarySettingsError):
    """The report may only be reviewed without a model."""


class SummaryConfig(BaseModel):
    """Independent of the page analysis client. Credentials are never serialized."""

    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)
    provider: Literal["offline", "local", "openai"] = "offline"
    model: str | None = Field(default=None, pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_./:-]{0,127}$")
    port: int = Field(default=11434, ge=1, le=65535)
    budget: SummaryBudget = Field(default_factory=SummaryBudget.from_env)

    @model_validator(mode="after")
    def check_model(self) -> SummaryConfig:
        if self.provider != "offline" and not self.model:
            raise ValueError("A summary model is required")
        if self.provider == "offline" and self.model is not None:
            raise ValueError("Offline summaries do not use a model")
        return self

    def request_template(self) -> tuple[str, dict]:
        """Build the case-independent request before attaching facts or credentials."""
        if self.provider == "offline":
            raise ValueError("Offline summaries have no model request")
        if self.provider == "openai":
            url = "https://api.openai.com/v1/chat/completions"
            limit = {"max_completion_tokens": OUTPUT_LIMIT}
        else:
            url = f"http://127.0.0.1:{self.port}/v1/chat/completions"
            limit = {"max_tokens": OUTPUT_LIMIT}
        return url, {"model": self.model, "messages": [{"role": "system", "content": SYSTEM_PROMPT}], **limit}

    def settings_sha256(self) -> str | None:
        if self.provider == "offline":
            return None
        url, payload = self.request_template()
        return _settings_digest(self, url, payload)

    @classmethod
    def from_env(cls) -> SummaryConfig:
        provider = os.getenv("VSAI_SUMMARY_PROVIDER", "offline")
        if provider == "offline":
            return cls(budget=SummaryBudget())
        model = os.getenv("VSAI_SUMMARY_MODEL")
        if provider == "openai":
            return cls(provider="openai", model=model or os.getenv("OPENAI_MODEL"))
        return cls(provider=provider, model=model, port=os.getenv("VSAI_SUMMARY_PORT", "11434"))


def _settings_digest(config: SummaryConfig, url: str, template: dict) -> str:
    settings = {
        "provider": config.provider, "url": url, "template": template, "timeout": REQUEST_TIMEOUT,
        "budget": config.budget.model_dump(mode="json", exclude={"ledger"}),
    }
    raw = json.dumps(settings, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(raw.encode()).hexdigest()


class RunSummary(BaseModel):
    provider: str
    model: str | None
    facts: str
    case_sha256: str | None = None
    settings_sha256: str | None = None
    evidence_check: Literal["saved_observations_consistent", "saved_vm_record_consistent", "vm_review_held"] | None = None
    commentary: str | None = None
    status: Literal["ok", "no_data", "refused", "invalid_response", "timeout", "request_failed",
                    "budget_blocked", "held"] = "ok"
    blocked_by: str | None = None
    cumulative: UsageTotals | None = None
    request_limit: int = 0
    attempts: int = 0
    input_tokens: int | None = 0
    output_tokens: int | None = 0
    cost_usd: float | Literal["UNKNOWN"] = 0.0
    elapsed_ms: float = 0.0


def _count(record: dict, key: str) -> int:
    value = record.get(key)
    if type(value) is not int or value < 0:
        raise ValueError("Invalid observation count")
    return value


def _facts(layout: ReportFormat, result: dict) -> tuple[str, int]:
    # Only typed counters and booleans enter the prompt, never stored text or identifiers.
    if layout == HAR_REPORT:
        data = result["completeness"]
        total = _count(data, "total_raw_entries")
        parsed = _count(data, "parsed_events_count")
        skipped = _count(data, "skipped_malformed_entries_count")
        truncated = _count(data, "truncated_by_max_steps_count")
        missing = _count(data, "missing_request_id_count")
        if parsed + skipped + truncated != total or missing > parsed:
            raise ValueError("Inconsistent HAR counts")
        if not total:
            return "HAR에 기록된 항목이 없습니다.", 0
        facts = (f"HAR 기록 {total}건 중 {parsed}건을 읽었습니다. 형식 오류로 {skipped}건을 건너뛰었고 "
                 f"처리 한도로 {truncated}건이 제외됐습니다. 읽은 기록 중 요청 ID가 없는 항목은 {missing}건입니다.")
        unknown = _count(data, "missing_status_count")
        if unknown:
            facts += f" 읽은 기록 중 응답 상태를 확인할 수 없는 항목은 {unknown}건입니다."
        return facts, parsed
    data = result["data_contract_consistency"]["audit_correlation_summary"]
    observed = _count(data, "business_api_observed_events_count")
    matched = _count(data, "matched_business_request_ids_count")
    missing = _count(data, "missing_request_id_count")
    passed = result["overall_passed"]
    if type(passed) is not bool or matched + missing > observed:
        raise ValueError("Inconsistent local counts")
    detail = "메서드·경로·응답 상태 대조는 미측정입니다."
    if "audit_fields_matched_count" in data:
        detail = (f"메서드·경로·응답 상태 대조는 일치 {_count(data, 'audit_fields_matched_count')}건, "
                  f"불일치 {_count(data, 'audit_fields_mismatch_count')}건, "
                  f"확인 불가 {_count(data, 'audit_fields_unverified_count')}건입니다.")
    facts = (f"응답이 기록된 업무 요청 {observed}건 중 감사 기록과 일치한 고유 요청 ID는 {matched}개입니다. "
             f"감사 기록에만 있는 요청 ID는 {_count(data, 'sqlite_only_business_request_ids_count')}개입니다. "
             f"요청 ID 누락은 {missing}건입니다. {detail} 저장 당시 종합 검사 결과는 {'통과' if passed else '실패'}입니다.")
    if "business_api_5xx_count" in data:
        facts += f" 전체 업무 API 5xx {_count(data, 'business_api_5xx_count')}건입니다."
    else:
        facts += " 저장 당시에는 업무 API 5xx를 검사하지 않았습니다."
    business = result.get("normal_business_completeness", {})
    updates = business.get("work_item_updates")
    if updates is not None:
        results = list(updates.values())
        facts += (f" 업무 상태 변경 {len(results)}건 중 일치 {results.count('matched')}건, "
                  f"불일치 {results.count('mismatch')}건, 확인 불가 {results.count('unverified')}건입니다.")
    elif "httpx_multi_role" in business:
        facts += " 저장 당시 HTTP 업무 변경의 SQLite 반영 여부는 별도로 확인하지 않았습니다."
    browser = business.get("playwright_react_spa", {})
    if browser.get("browser_api") is not None:
        facts += " " + BrowserApiCounts.model_validate(browser["browser_api"]).describe() + "입니다."
    elif browser:
        facts += " 브라우저의 응답 전 실패는 측정하지 않았습니다. 전체 요청의 성공 여부는 확인할 수 없습니다."
    health = browser.get("browser_health")
    if health is not None:
        if "browser_business_api_4xx_count" in data:
            facts += (f" 브라우저 업무 API 응답은 4xx {_count(data, 'browser_business_api_4xx_count')}건, "
                      f"5xx {_count(data, 'browser_business_api_5xx_count')}건입니다.")
        facts += (f" 브라우저에서 콘솔 경고 {_count(health, 'console_warnings')}건, "
                  f"콘솔 오류 {_count(health, 'console_errors')}건, "
                  f"미처리 예외 {_count(health, 'uncaught_page_errors')}건이 기록됐습니다.")
    return facts, observed


def _usage_count(value: object) -> int | None:
    return value if type(value) is int and 0 <= value <= 2**31 - 1 else None


def _parse_response(response: httpx.Response, summary: RunSummary) -> None:
    try:
        body = response.json()
        usage = body.get("usage") or {}
        summary.input_tokens = _usage_count(usage.get("prompt_tokens"))
        summary.output_tokens = _usage_count(usage.get("completion_tokens"))
        if not response.is_success:
            summary.status = "request_failed"
            return
        choice = body["choices"][0]
        message = choice.get("message") or {}
        if message.get("refusal") or choice.get("finish_reason") == "content_filter":
            summary.status = "refused"
            return
        content = message.get("content")
        if (choice.get("finish_reason") != "stop" or message.get("tool_calls")
                or not isinstance(content, str) or not content.strip() or len(content) > 1500):
            raise ValueError("Invalid summary")
        summary.commentary = content.strip()
    except (ValueError, AttributeError, KeyError, IndexError, TypeError):
        summary.status = "invalid_response" if response.is_success else "request_failed"


def summarize_run(directory: str | Path, config: SummaryConfig | None = None,
                  *, transport: httpx.BaseTransport | None = None,
                  expected_settings_sha256: str | None = None) -> RunSummary:
    """Post-process one completed report. Never retry or switch providers on errors."""
    config = config or SummaryConfig.from_env()
    layout, result, digest = load_report_with_digest(directory)
    if layout == VM_REPORT:
        if config.provider != "offline" or expected_settings_sha256 is not None:
            raise OfflineOnlyError("VM reviews are offline only")
        from vsai.web.vm_report import scope_limit
        ok = result["state"] == "consistent"
        return RunSummary(provider="offline", model=None, facts=result["facts"] + " " + scope_limit(result),
                          case_sha256=digest, status="ok" if ok else "held", blocked_by=result["reason"],
                          evidence_check="saved_vm_record_consistent" if ok else "vm_review_held")
    if layout == LOCAL_REPORT and config.provider == "openai":
        raise ValueError("Local lab reports cannot use external providers")
    facts, observed = _facts(layout, result)
    summary = RunSummary(provider=config.provider, model=config.model, facts=facts,
                         case_sha256=digest if layout == HAR_REPORT else None,
                         evidence_check="saved_observations_consistent")
    if config.provider != "offline":
        url, payload = config.request_template()
        summary.settings_sha256 = _settings_digest(config, url, payload)
    if expected_settings_sha256 is not None and expected_settings_sha256 != summary.settings_sha256:
        raise SummarySettingsError("Summary settings differ from the frozen plan")
    if not observed:
        summary.status = "no_data"
        return summary
    if config.provider == "offline":
        return summary

    headers = {}
    if config.provider == "openai":
        key = os.getenv("OPENAI_API_KEY", "").strip()
        if not key or not key.isascii() or not key.isprintable():
            raise ValueError("OPENAI_API_KEY is missing or invalid")
        headers["Authorization"] = f"Bearer {key}"
    payload["messages"].append({"role": "user", "content": summary.facts})
    input_bytes = sum(len(m["content"].encode("utf-8")) for m in payload["messages"])
    if config.budget.ledger.resolve().is_relative_to(Path(directory).resolve()):
        raise ValueError("The usage ledger must be outside the original run")
    call_id, reason, totals = reserve(config.budget, result["run_id"], config.provider,
                                      config.model, input_bytes)
    if call_id is None:
        summary.status = "budget_blocked"
        summary.blocked_by = reason
        summary.cumulative = totals
        return summary
    summary.request_limit = 1
    summary.input_tokens = summary.output_tokens = None
    start = perf_counter()
    try:
        with httpx.Client(transport=transport, timeout=REQUEST_TIMEOUT, follow_redirects=False, trust_env=False) as client:
            summary.attempts = 1
            response = client.post(url, headers=headers, json=payload)
            _parse_response(response, summary)
    except httpx.TimeoutException:
        summary.status = "timeout"
    except httpx.HTTPError:
        summary.status = "request_failed"
    finally:
        summary.elapsed_ms = round((perf_counter() - start) * 1000, 2)
    cost, summary.cumulative = settle(config.budget, call_id, config.provider, summary.status,
                                      summary.elapsed_ms, summary.input_tokens, summary.output_tokens)
    summary.cost_usd = cost if cost is not None else "UNKNOWN"
    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, nargs="?", help="완료된 실행 폴더")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--settings-sha256", action="store_true", help="모델 호출 없이 설정 해시만 출력합니다.")
    mode.add_argument("--expect-settings-sha256", help="고정한 설정과 다르면 호출 전에 중단합니다.")
    args = parser.parse_args()
    if args.settings_sha256 != (args.directory is None):
        parser.error("설정 해시 조회에는 폴더를 생략하고 요약할 때는 실행 폴더를 지정하세요.")
    try:
        config = SummaryConfig.from_env()
    except ValueError:
        parser.error("요약 제공자와 모델, 포트, 예산 및 단가 설정을 확인하세요.")
    try:
        if args.settings_sha256:
            digest = config.settings_sha256()
            if digest is None:
                parser.error("모델 설정을 확인하려면 local 또는 openai를 선택하세요.")
            print(digest)
            return 0
        summary = summarize_run(args.directory, config, expected_settings_sha256=args.expect_settings_sha256)
    except OfflineOnlyError:
        parser.error("VM 검산은 오프라인에서만 가능합니다. VSAI_SUMMARY_PROVIDER=offline으로 설정하세요.")
    except SummarySettingsError:
        parser.error("요약 설정 해시가 일치하지 않아 예산 예약과 모델 요청 전에 중단했습니다.")
    except ReportEvidenceError:
        parser.error("저장된 관측 기록과 집계 또는 파일 해시를 확인할 수 없어 요약을 중단했습니다.")
    except sqlite3.Error:
        parser.error("요약 사용량 장부를 읽거나 기록할 수 없습니다. 재실행 전 장부를 확인하세요.")
    except (ValueError, KeyError, TypeError, AttributeError, OSError, RuntimeError):
        parser.error("완료된 실행 기록과 제공자 설정을 확인하세요. 격리 랩 기록은 외부로 전송할 수 없습니다.")
    print(summary.model_dump_json(indent=2))
    return 0 if summary.status in {"ok", "no_data"} else 1


if __name__ == "__main__":
    raise SystemExit(main())
