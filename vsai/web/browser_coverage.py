"""Account-free coverage of the normal workflow's browser observations."""
from __future__ import annotations

from vsai.web.observation_model import NormalizedObservationBundle

HEADING = "### 브라우저 관측 범위"
FORMAT = "browser-counts-v1"


def storage_snapshots(bundle: NormalizedObservationBundle) -> list:
    return [state.storage_counts.model_dump() if state.storage_counts is not None else None
            for state in bundle.application_states]


def storage_summary(rows: list, name: str) -> dict:
    # Count snapshots, not unique stored items. The same item can persist across pages.
    values = [row[name] for row in rows if row is not None]
    return dict(empty=values.count(0), nonempty=sum(v is not None and v > 0 for v in values),
                unavailable=values.count(None), unrecorded=len(rows) - len(values))


def coverage(bundle: NormalizedObservationBundle) -> dict:
    if bundle.collector_kind != "playwright_cdp":
        raise ValueError("Expected a browser observation")
    rows = storage_snapshots(bundle)
    health = ("unavailable" if bundle.browser_health_unavailable else
              "measured" if bundle.browser_health is not None else "unrecorded")
    local, session = (storage_summary(rows, name) for name in ("local", "session"))
    complete = (bool(rows) and health == "measured" and bundle.skipped_snapshots == 0
                and not any(store["unavailable"] or store["unrecorded"] for store in (local, session)))
    return dict(status="complete" if complete else "partial", console=health, snapshots=len(rows),
                skipped=bundle.skipped_snapshots,
                snapshots_with_forms=sum(bool(s.visible_form_actions) for s in bundle.application_states),
                local=local, session=session)


def describe(workflow: dict) -> list[str]:
    """Use only independently checked counters. Never expose route, form, key or console text."""
    info = workflow.get("browser_coverage")
    health = workflow.get("browser_health")
    lines = []
    if info is not None:
        scope = "측정 완료" if info["status"] == "complete" else "일부 미확인"
        skipped = "미기록" if info["skipped"] is None else f"{info['skipped']}회"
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
