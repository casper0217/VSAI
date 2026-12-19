"""Account-free coverage of the normal workflow's browser observations."""
from __future__ import annotations

from vsai.web.observation_model import BrowserPageCounts, NormalizedObservationBundle

HEADING = "### 브라우저 관측 범위"
LEGACY_FORMAT = "browser-counts-v1"
FORMAT = "browser-counts-v2"


def storage_snapshots(bundle: NormalizedObservationBundle) -> list:
    return [state.storage_counts.model_dump() if state.storage_counts is not None else None
            for state in bundle.application_states]


def storage_summary(rows: list, name: str) -> dict:
    # Count snapshots, not unique stored items. The same item can persist across pages.
    values = [row[name] for row in rows if row is not None]
    return dict(empty=values.count(0), nonempty=sum(v is not None and v > 0 for v in values),
                unavailable=values.count(None), unrecorded=len(rows) - len(values))


def page_summary(rows: list[BrowserPageCounts | None]) -> dict:
    """Sum occurrences only over observed snapshots, preserving unavailable channels."""
    pages = [r for r in rows if r is not None]
    summary = dict(snapshots=len(rows), unrecorded=len(rows) - len(pages))
    complete = bool(rows) and len(pages) == len(rows)
    for channel, unknown in (("document", "unclassified"), ("cookies", "unknown")):
        measured = [v.model_dump() for row in pages if (v := getattr(row, channel)) is not None]
        totals = {k: sum(row[k] for row in measured) for k in measured[0]} if measured else None
        summary[channel] = dict(measured=len(measured), unavailable=len(pages) - len(measured), totals=totals)
        if len(measured) != len(pages) or not totals or totals[unknown]:
            complete = False
    summary["status"] = "complete" if complete else "partial"
    return summary


def describe_pages(summary: dict) -> list[str]:
    document, cookies = summary["document"], summary["cookies"]
    scope = "측정 완료" if summary["status"] == "complete" else "일부 미확인"
    lines = [f"화면 요소와 쿠키 속성은 {scope}입니다. 화면 {summary['snapshots']}회 중 "
             f"미기록 {summary['unrecorded']}회입니다. 같은 항목도 화면마다 다시 셉니다."]
    for label, group in (("주 문서", document), ("현재 주소의 쿠키", cookies)):
        lines.append(f"{label} 측정 {group['measured']}회, 접근 불가 {group['unavailable']}회입니다.")
        counts = group["totals"]
        if counts is None:
            continue
        if group is document:
            lines.append(f"측정한 화면에서 폼 {counts['forms']}개, 숨김 입력 {counts['hidden_inputs']}개, "
                         f"스크립트 태그 {counts['scripts']}개를 관측했습니다. 문서 내 {counts['inline']}개, "
                         f"같은 출처 {counts['same_origin']}개, 다른 출처 {counts['other_origin']}개, "
                         f"분류 보류 {counts['unclassified']}개입니다. 로드나 실행 여부는 확인하지 않았습니다.")
        else:
            lines.append(f"브라우저가 보고한 쿠키는 누적 {counts['total']}개입니다. "
                         f"HttpOnly {counts['http_only']}개, Secure {counts['secure']}개이며 "
                         f"SameSite는 Strict {counts['strict']}개, Lax {counts['lax']}개, "
                         f"None {counts['none']}개, 미확인 {counts['unknown']}개입니다.")
    lines.append("하위 프레임과 Shadow DOM, JWT 메타데이터는 측정하지 않았습니다.")
    return lines


def coverage(bundle: NormalizedObservationBundle, *, legacy: bool = False) -> dict:
    if bundle.collector_kind != "playwright_cdp":
        raise ValueError("Expected a browser observation")
    rows = storage_snapshots(bundle)
    health = ("unavailable" if bundle.browser_health_unavailable else
              "measured" if bundle.browser_health is not None else "unrecorded")
    local, session = (storage_summary(rows, name) for name in ("local", "session"))
    complete = (bool(rows) and health == "measured" and bundle.skipped_snapshots == 0
                and not any(store["unavailable"] or store["unrecorded"] for store in (local, session)))
    info = dict(status="complete" if complete else "partial", console=health, snapshots=len(rows),
                skipped=bundle.skipped_snapshots, local=local, session=session)
    pages = [state.page_counts for state in bundle.application_states]
    if legacy:
        if any(page is not None for page in pages):
            raise ValueError("Page measurements require the current browser format")
        info["snapshots_with_forms"] = sum(bool(s.visible_form_actions) for s in bundle.application_states)
    else:
        info["pages"] = page_summary(pages)
        if info["pages"]["status"] != "complete":
            info["status"] = "partial"
    return info


def describe(workflow: dict) -> list[str]:
    """Use only independently checked counters. Never expose route, form, key or console text."""
    info = workflow.get("browser_coverage")
    health = workflow.get("browser_health")
    lines = []
    if info is not None:
        scope = "측정 완료" if info["status"] == "complete" else "일부 미확인"
        skipped = "미기록" if info["skipped"] is None else f"{info['skipped']}회"
        if "pages" in info:
            lines.append(f"관측 범위는 {scope}입니다. 수집 한도에 따른 생략은 {skipped}입니다.")
            lines.extend(describe_pages(info["pages"]))
        else:
            lines.append(f"관측 범위는 {scope}입니다. 화면 기록 {info['snapshots']}회 중 폼 식별자가 있는 시점은 "
                         f"{info['snapshots_with_forms']}회입니다. 수집 한도에 따른 생략은 {skipped}입니다.")
        if info["status"] == "partial":
            lines.append("확인하지 못한 항목의 판단은 보류합니다. 빈 값으로 간주하지 않습니다.")
    if health is not None:
        lines.append(f"브라우저에서 콘솔 경고 {health['console_warnings']}건, 콘솔 오류 {health['console_errors']}건, "
                     f"미처리 예외 {health['uncaught_page_errors']}건이 기록됐습니다.")
    elif info and info["console"] == "unavailable":
        lines.append("콘솔과 페이지 오류 수집을 시작하지 못해 건수를 확인할 수 없습니다.")
    else:
        lines.append("콘솔과 페이지 오류 건수는 미기록입니다.")
    rows = workflow.get("storage_counts_by_snapshot")
    if not rows:
        lines.append("브라우저 저장소의 항목 수는 미기록입니다.")
    else:
        for name, label in (("local", "로컬"), ("session", "세션")):
            c = info[name] if info else storage_summary(rows, name)
            lines.append(f"{label} 저장소는 비어 있음 {c['empty']}회, 항목 있음 {c['nonempty']}회, "
                         f"접근 불가 {c['unavailable']}회, 미기록 {c['unrecorded']}회입니다.")
    return lines


def markdown(workflow: dict) -> str:
    return "\n".join([HEADING, "", *("- " + line for line in describe(workflow)),
                      "- 화면별 집계입니다. 전체 DOM, 콘솔 본문, 저장소 키와 값은 포함하지 않습니다.",
                      "- 업무 결과와 관측 범위는 별도입니다. 오류 건수만으로 원인을 판단할 수 없습니다."])
