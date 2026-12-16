from __future__ import annotations

import argparse
import json
import random
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field


ReviewValueChoice = Literal["검토 대기", "가치 있음", "가치 낮음", "정보 부족"]
VulnConfirmChoice = Literal["검토 대기", "독립 확인됨", "재현 불가/정상"]

UNIFIED_REVIEW_QUESTION = "이 증거만 보고 테스터가 5분 더 검토할 가치가 있는가?"


class BlindReviewItem(BaseModel):
    """2단계 블라인드 검토 단일 항목 (JSON 단일 원본).

    설계 불변식:
    - 1차(Stage 1) 화면에는 실제 관측(URL, 메서드, 역할별 응답, 폼·JSON 흔적)만 노출한다.
      전략명, 순위, 점수, 카탈로그 라벨, 정상 설명, 체크리스트는 1차 화면에 포함하지 않는다.
    - 2차(Stage 2) 화면에서 정상 설명과 체크리스트를 공개하되, 1차 답(stage1_review_value)은
      절대 덮어쓰지 않고 변화 여부만 별도 기록한다.
    - '검토 가치'와 '독립 확인된 취약점'은 별도 필드다.
    - 재생성 시 사람이 이미 입력한 필드는 보존한다.
    """

    blind_id: str
    app_name: str
    request_url: str
    method: str = "GET"
    http_status: int | None = None
    role_traces_summary: str = ""
    observed_markers: list[str] = Field(default_factory=list)

    # 1차 인간 검토 (관측 사실만 보고 답변)
    stage1_review_value: ReviewValueChoice = "검토 대기"
    stage1_notes: str = ""

    # 2차 공개 자료 (1차 화면에는 절대 렌더링하지 않음)
    benign_explanation: str = ""
    verification_checklist: list[str] = Field(default_factory=list)

    # 2차 인간 검토 (정상 설명·체크리스트 확인 후 판단 변화만 별도 기록)
    stage2_review_value: ReviewValueChoice = "검토 대기"
    stage2_changed_from_stage1: bool | None = None
    stage2_change_reason: str = ""

    # 독립 확인된 취약점 여부 (검토 가치와 완전 분리)
    confirmed_vulnerability_status: VulnConfirmChoice = "검토 대기"
    human_reviewer_id: str | None = None
    reviewed_at_utc: str | None = None


class BlindReviewWorkbook(BaseModel):
    """JSON 단일 원본 블라인드 검토 워크북."""

    workbook_id: str
    created_at_utc: str
    updated_at_utc: str
    question: str = UNIFIED_REVIEW_QUESTION
    allowed_answers: list[str] = Field(
        default_factory=lambda: ["가치 있음", "가치 낮음", "정보 부족"]
    )
    sampling_seed: int = 42
    items: list[BlindReviewItem] = Field(default_factory=list)


class BlindKeyEntry(BaseModel):
    """비공개 채점 키 항목 (검토자 화면과 분리 보관)."""

    blind_id: str
    app_name: str
    fact_id: str
    request_url: str
    origin: Literal["auto_discovered", "tester_supplemented"] | None = None
    in_legacy_top5: bool = False
    legacy_rank: int | None = None
    in_new_top5: bool = False
    new_rank: int | None = None
    new_score: float | None = None
    extra_http_legacy: int = 0
    extra_http_new: int = 0
    catalog_path_status: str | None = None

    def resolved_origin(self) -> Literal["auto_discovered", "tester_supplemented"]:
        if self.origin is not None:
            return self.origin
        if "-supp-" in self.fact_id or self.fact_id.startswith("supp-"):
            return "tester_supplemented"
        return "auto_discovered"


def _preserve_human_answers(
    existing_path: Path, new_items: list[BlindReviewItem]
) -> list[BlindReviewItem]:
    """기존 JSON 파일에 사람이 입력한 채점 결과가 있으면 재생성 시 절대 덮어쓰지 않고 보존."""
    if not existing_path.exists():
        return new_items
    try:
        raw = json.loads(existing_path.read_text(encoding="utf-8"))
        old_wb = BlindReviewWorkbook.model_validate(raw)
    except Exception:
        return new_items

    # (app_name, request_url, method) 또는 blind_id 기준으로 기존 인간 입력 매칭
    by_sig: dict[tuple[str, str, str], BlindReviewItem] = {
        (it.app_name, it.request_url, it.method): it for it in old_wb.items
    }
    by_id: dict[str, BlindReviewItem] = {it.blind_id: it for it in old_wb.items}

    merged: list[BlindReviewItem] = []
    for item in new_items:
        prev = by_sig.get((item.app_name, item.request_url, item.method)) or by_id.get(item.blind_id)
        if prev is not None and (
            prev.stage1_review_value != "검토 대기"
            or prev.stage2_review_value != "검토 대기"
            or prev.confirmed_vulnerability_status != "검토 대기"
            or prev.human_reviewer_id is not None
            or prev.stage1_notes
            or prev.stage2_change_reason
        ):
            merged.append(
                item.model_copy(
                    update={
                        "stage1_review_value": prev.stage1_review_value,
                        "stage1_notes": prev.stage1_notes,
                        "stage2_review_value": prev.stage2_review_value,
                        "stage2_changed_from_stage1": prev.stage2_changed_from_stage1,
                        "stage2_change_reason": prev.stage2_change_reason,
                        "confirmed_vulnerability_status": prev.confirmed_vulnerability_status,
                        "human_reviewer_id": prev.human_reviewer_id,
                        "reviewed_at_utc": prev.reviewed_at_utc,
                    }
                )
            )
        else:
            merged.append(item)
    return merged


def render_stage1_markdown(wb: BlindReviewWorkbook) -> str:
    """1차 블라인드 화면 렌더링: 실제 관측만 표시 (전략명·순위·점수·라벨·정상설명·체크리스트 비노출)."""
    lines = [
        f"# 블라인드 검토 1차 화면 — 실제 관측 전용 (`{wb.workbook_id}`)",
        "",
        f"- **원본 JSON:** 이 문서는 JSON 원본에서 자동 생성되며, 채점 입력은 JSON에 기록됩니다.",
        f"- **통일 질문:** **{wb.question}**",
        f"- **선택지:** `가치 있음` / `가치 낮음` / `정보 부족` (미채점 시 `검토 대기`)",
        "- **비공개 원칙:** 전략명, 순위, 점수, 카탈로그 라벨, 정상 설명, 체크리스트를 모두 숨겼습니다.",
        "- **분리 원칙:** ‘검토 가치’와 ‘독립 확인된 취약점’은 별개 항목입니다.",
        "",
        "| ID | 대상 앱 | 메서드 · 요청 URL | 역할별 응답 흔적 | 폼·JSON·관측 흔적 | 1차 판단 (관측만) | 독립 확인 취약점 |",
        "| :---: | :--- | :--- | :--- | :--- | :---: | :---: |",
    ]
    for it in wb.items:
        markers = ", ".join(it.observed_markers[:6]) if it.observed_markers else "특이 마커 없음"
        lines.append(
            f"| `{it.blind_id}` | {it.app_name} | `{it.method}` `{it.request_url}` "
            f"| {it.role_traces_summary or f'HTTP {it.http_status}'} | {markers} "
            f"| **{it.stage1_review_value}** | {it.confirmed_vulnerability_status} |"
        )
    return "\n".join(lines) + "\n"


def render_stage2_markdown(wb: BlindReviewWorkbook) -> str:
    """2차 검토 화면 렌더링: 1차 답을 그대로 보존한 상태에서 정상 설명·체크리스트만 추가 공개."""
    lines = [
        f"# 블라인드 검토 2차 화면 — 정상 설명·체크리스트 공개 (`{wb.workbook_id}`)",
        "",
        "- **사용 절차:** 반드시 1차 판단을 먼저 완료한 뒤 이 화면을 열고, 1차 답은 보존한 채 2차 판단 변화 여부만 기록합니다.",
        f"- **통일 질문:** **{wb.question}**",
        "- **비공개 유지:** 전략명, 순위, 점수, 카탈로그 라벨은 2차에서도 계속 비공개입니다.",
        "",
        "| ID | 요청 URL | 1차 판단(보존) | 정상 설명 | 추가 확인 사항 | 2차 판단 | 판단 변화 | 독립 확인 취약점 |",
        "| :---: | :--- | :---: | :--- | :--- | :---: | :---: | :---: |",
    ]
    for it in wb.items:
        changed = (
            "-"
            if it.stage2_changed_from_stage1 is None
            else ("변화 있음" if it.stage2_changed_from_stage1 else "유지")
        )
        chk = " / ".join(it.verification_checklist[:2]) if it.verification_checklist else "-"
        lines.append(
            f"| `{it.blind_id}` | `{it.request_url}` | **{it.stage1_review_value}** "
            f"| {it.benign_explanation or '-'} | {chk} | **{it.stage2_review_value}** | {changed} "
            f"| {it.confirmed_vulnerability_status} |"
        )
    return "\n".join(lines) + "\n"


def save_blind_workbook_and_views(
    workbook_id: str,
    items: list[BlindReviewItem],
    key_entries: list[BlindKeyEntry],
    json_path: Path,
    key_path: Path,
    stage1_md_path: Path,
    stage2_md_path: Path,
    sampling_seed: int = 42,
) -> BlindReviewWorkbook:
    """JSON 단일 원본을 인간 입력 보존 방식으로 저장하고 1차/2차 Markdown과 채점 키를 생성."""
    json_path.parent.mkdir(parents=True, exist_ok=True)
    preserved_items = _preserve_human_answers(json_path, items)
    now = datetime.now(timezone.utc).isoformat()
    created = now
    if json_path.exists():
        try:
            created = json.loads(json_path.read_text(encoding="utf-8")).get("created_at_utc", now)
        except Exception:
            created = now

    wb = BlindReviewWorkbook(
        workbook_id=workbook_id,
        created_at_utc=created,
        updated_at_utc=now,
        sampling_seed=sampling_seed,
        items=preserved_items,
    )
    json_path.write_text(wb.model_dump_json(indent=2), encoding="utf-8")
    stage1_md_path.write_text(render_stage1_markdown(wb), encoding="utf-8")
    stage2_md_path.write_text(render_stage2_markdown(wb), encoding="utf-8")
    key_path.write_text(
        json.dumps([k.model_dump(mode="json") for k in key_entries], ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    return wb


def record_human_review_answer(
    json_path: Path,
    stage1_md_path: Path,
    stage2_md_path: Path,
    blind_id: str,
    stage: Literal[1, 2],
    value: ReviewValueChoice,
    reviewer_id: str,
    notes: str = "",
    confirmed_vuln: VulnConfirmChoice | None = None,
) -> BlindReviewWorkbook:
    """단일 항목의 사람 채점 결과를 JSON 원본에 안전하게 기록하고 Markdown을 동기화."""
    wb = BlindReviewWorkbook.model_validate_json(json_path.read_text(encoding="utf-8"))
    now = datetime.now(timezone.utc).isoformat()
    found = False
    for it in wb.items:
        if it.blind_id != blind_id:
            continue
        found = True
        if stage == 1:
            it.stage1_review_value = value
            if notes:
                it.stage1_notes = notes
        else:
            if it.stage1_review_value == "검토 대기":
                raise ValueError(f"{blind_id}: 1차 판단을 먼저 완료해야 2차 판단을 기록할 수 있습니다.")
            it.stage2_review_value = value
            it.stage2_changed_from_stage1 = value != it.stage1_review_value
            if notes:
                it.stage2_change_reason = notes
        if confirmed_vuln is not None:
            it.confirmed_vulnerability_status = confirmed_vuln
        it.human_reviewer_id = reviewer_id
        it.reviewed_at_utc = now
        break
    if not found:
        raise KeyError(f"존재하지 않는 blind_id입니다: {blind_id}")

    wb.updated_at_utc = now
    json_path.write_text(wb.model_dump_json(indent=2), encoding="utf-8")
    stage1_md_path.write_text(render_stage1_markdown(wb), encoding="utf-8")
    stage2_md_path.write_text(render_stage2_markdown(wb), encoding="utf-8")
    return wb


def aggregate_blind_review_scores(
    workbook_path: Path, key_path: Path, stage: Literal[1, 2] = 1
) -> dict[str, Any]:
    """사람 채점 완료 후 전략별 '가치 있음 x/N', '정보 부족 y/N', 추천 차이 항목, 추가 HTTP 비용 집계.

    주의: 검토 가치 점수를 실제 취약점 확정 건수나 전체 앱 탐지율로 환산하지 않는다.
    """
    wb = BlindReviewWorkbook.model_validate_json(workbook_path.read_text(encoding="utf-8"))
    keys = [BlindKeyEntry.model_validate(x) for x in json.loads(key_path.read_text(encoding="utf-8"))]
    key_by_id = {k.blind_id: k for k in keys}
    item_by_id = {it.blind_id: it for it in wb.items}

    def _val(it: BlindReviewItem) -> ReviewValueChoice:
        return it.stage1_review_value if stage == 1 else it.stage2_review_value

    def _summarize(selected_ids: list[str], extra_http: int) -> dict[str, Any]:
        denom = len(selected_ids)
        vals = [_val(item_by_id[bid]) for bid in selected_ids if bid in item_by_id]
        valuable = sum(1 for v in vals if v == "가치 있음")
        low_val = sum(1 for v in vals if v == "가치 낮음")
        insufficient = sum(1 for v in vals if v == "정보 부족")
        pending = sum(1 for v in vals if v == "검토 대기")
        auto_cnt = sum(
            1
            for bid in selected_ids
            if bid in key_by_id and key_by_id[bid].resolved_origin() == "auto_discovered"
        )
        supp_cnt = sum(
            1
            for bid in selected_ids
            if bid in key_by_id and key_by_id[bid].resolved_origin() == "tester_supplemented"
        )
        return {
            "denominator": denom,
            "valuable_count": valuable,
            "valuable_ratio_label": f"가치 있음 {valuable}/{denom}",
            "insufficient_info_count": insufficient,
            "insufficient_ratio_label": f"정보 부족 {insufficient}/{denom}",
            "low_value_count": low_val,
            "pending_count": pending,
            "origin_breakdown": {
                "auto_discovered": auto_cnt,
                "tester_supplemented": supp_cnt,
            },
            "origin_breakdown_label": f"자동 출처 {auto_cnt}건 / 보완 출처 {supp_cnt}건",
            "extra_http_requests": extra_http,
            "confirmed_vulnerabilities_not_inferred": True,
        }

    legacy_ids = [k.blind_id for k in keys if k.in_legacy_top5]
    new_ids = [k.blind_id for k in keys if k.in_new_top5]
    legacy_http = max((k.extra_http_legacy for k in keys), default=0)
    new_http = max((k.extra_http_new for k in keys), default=0)

    total_auto_in_pack = sum(1 for k in keys if k.resolved_origin() == "auto_discovered")
    total_supp_in_pack = sum(1 for k in keys if k.resolved_origin() == "tester_supplemented")
    top_k_label_n = max(len(legacy_ids), len(new_ids))
    if total_auto_in_pack > 0 and total_supp_in_pack > 0:
        pool_context_label = f"자동+보완 후보 {len(wb.items)}건에서의 Top-{top_k_label_n}"
    else:
        pool_context_label = f"후보 {len(wb.items)}건에서의 Top-{top_k_label_n}"

    disagreements = []
    for k in keys:
        if k.in_legacy_top5 != k.in_new_top5:
            it = item_by_id.get(k.blind_id)
            disagreements.append(
                {
                    "blind_id": k.blind_id,
                    "request_url": k.request_url,
                    "origin": k.resolved_origin(),
                    "recommended_by": "new_triage_only" if k.in_new_top5 else "legacy_rule_only",
                    "legacy_rank": k.legacy_rank,
                    "new_rank": k.new_rank,
                    "human_stage1_value": it.stage1_review_value if it else "검토 대기",
                    "human_stage2_value": it.stage2_review_value if it else "검토 대기",
                }
            )

    stage2_shifts = [
        {
            "blind_id": it.blind_id,
            "stage1": it.stage1_review_value,
            "stage2": it.stage2_review_value,
            "reason": it.stage2_change_reason,
        }
        for it in wb.items
        if it.stage2_changed_from_stage1 is True
    ]

    total_pending = sum(1 for it in wb.items if _val(it) == "검토 대기")
    return {
        "workbook_id": wb.workbook_id,
        "pool_context_label": pool_context_label,
        "pack_origin_counts": {
            "auto_discovered": total_auto_in_pack,
            "tester_supplemented": total_supp_in_pack,
        },
        "stage_evaluated": stage,
        "total_items": len(wb.items),
        "total_pending": total_pending,
        "human_review_completed": total_pending == 0 and len(wb.items) > 0,
        "legacy_rule": _summarize(legacy_ids, extra_http=legacy_http),
        "new_triage": _summarize(new_ids, extra_http=new_http),
        "strategy_disagreements": disagreements,
        "stage2_judgment_shifts": stage2_shifts,
        "note": "‘검토 가치’ 집계는 실제 취약점 확정 건수나 전체 앱 탐지율로 환산하지 않습니다.",
    }


def build_dev_preliminary_sample_from_existing(
    existing_pack_json: Path = Path("reports/blind_human_review_pack.json"),
    existing_key_json: Path = Path("reports/blind_human_review_key.json"),
    output_dir: Path = Path("reports"),
    per_app_count: int = 3,
    seed: int = 42,
) -> tuple[BlindReviewWorkbook, Path, Path, Path, Path]:
    """기존 Dev(Juice Shop·DVWA) 블라인드 워크북에서 소량 예비 표본(앱당 3건, 총 6건)을 생성."""
    raw_pack = json.loads(existing_pack_json.read_text(encoding="utf-8"))
    raw_keys = json.loads(existing_key_json.read_text(encoding="utf-8"))
    key_map = {k["blind_id"]: k for k in raw_keys}

    rng = random.Random(seed)
    by_app: dict[str, list[dict[str, Any]]] = {}
    for entry in raw_pack:
        by_app.setdefault(entry["app_name"], []).append(entry)

    selected: list[dict[str, Any]] = []
    for app_name in sorted(by_app.keys()):
        entries = list(by_app[app_name])
        top5 = [e for e in entries if key_map.get(e["blind_id"], {}).get("in_with_roles_top5")]
        non_top = [e for e in entries if not key_map.get(e["blind_id"], {}).get("in_with_roles_top5")]
        rng.shuffle(top5)
        rng.shuffle(non_top)
        # 예비 점검용으로 Top-5 2건 + 순위 밖 1건 조합
        picks = top5[: max(1, per_app_count - 1)] + non_top[:1]
        if len(picks) < per_app_count:
            rem = [e for e in entries if e not in picks]
            picks.extend(rem[: per_app_count - len(picks)])
        selected.extend(picks[:per_app_count])

    rng.shuffle(selected)

    items: list[BlindReviewItem] = []
    keys: list[BlindKeyEntry] = []
    for idx, e in enumerate(selected, start=1):
        pid = f"DEV-PRELIM-{idx:02d}"
        old_k = key_map.get(e["blind_id"], {})
        items.append(
            BlindReviewItem(
                blind_id=pid,
                app_name=e["app_name"],
                request_url=e["request_url"],
                method=e.get("method", "GET"),
                http_status=e.get("http_status"),
                role_traces_summary=e.get("role_traces_summary", ""),
                observed_markers=list(e.get("observed_markers") or []),
                benign_explanation=e.get("benign_explanation", ""),
                verification_checklist=list(e.get("verification_checklist") or []),
            )
        )
        keys.append(
            BlindKeyEntry(
                blind_id=pid,
                app_name=e["app_name"],
                fact_id=old_k.get("fact_id", e["blind_id"]),
                request_url=e["request_url"],
                in_new_top5=bool(old_k.get("in_with_roles_top5", False)),
                new_rank=old_k.get("with_roles_rank"),
                new_score=old_k.get("with_roles_score"),
                catalog_path_status=old_k.get("catalog_path_status"),
            )
        )

    out = Path(output_dir)
    json_path = out / "dev_prelim_blind_review.json"
    key_path = out / "dev_prelim_blind_review_key.json"
    s1_path = out / "dev_prelim_blind_review_stage1.md"
    s2_path = out / "dev_prelim_blind_review_stage2.md"
    wb = save_blind_workbook_and_views(
        workbook_id="DEV-PRELIM-CALIBRATION-01",
        items=items,
        key_entries=keys,
        json_path=json_path,
        key_path=key_path,
        stage1_md_path=s1_path,
        stage2_md_path=s2_path,
        sampling_seed=seed,
    )
    return wb, json_path, key_path, s1_path, s2_path


def main() -> None:
    parser = argparse.ArgumentParser(description="VSAI 2단계 블라인드 검토 워크북 관리 및 집계 CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("build-dev-prelim", help="기존 Dev 워크북에서 6건 예비 표본 생성")

    rec_p = sub.add_parser("record", help="단일 항목 사람 채점 결과 기록(JSON 원본 보존)")
    rec_p.add_argument("--pack", required=True, type=Path)
    rec_p.add_argument("--stage1-md", required=True, type=Path)
    rec_p.add_argument("--stage2-md", required=True, type=Path)
    rec_p.add_argument("--id", required=True)
    rec_p.add_argument("--stage", type=int, choices=[1, 2], required=True)
    rec_p.add_argument("--value", choices=["가치 있음", "가치 낮음", "정보 부족"], required=True)
    rec_p.add_argument("--reviewer", required=True)
    rec_p.add_argument("--notes", default="")
    rec_p.add_argument("--vuln", choices=["검토 대기", "독립 확인됨", "재현 불가/정상"], default=None)

    agg_p = sub.add_parser("score", help="채점 완료된 블라인드 워크북 전략별 집계")
    agg_p.add_argument("--pack", required=True, type=Path)
    agg_p.add_argument("--key", required=True, type=Path)
    agg_p.add_argument("--stage", type=int, choices=[1, 2], default=1)

    args = parser.parse_args()
    if args.cmd == "build-dev-prelim":
        wb, jp, kp, s1, s2 = build_dev_preliminary_sample_from_existing()
        print(f"Created Dev preliminary pack ({len(wb.items)} items): {jp}, {s1}, {s2} (key: {kp})")
    elif args.cmd == "record":
        wb = record_human_review_answer(
            json_path=args.pack,
            stage1_md_path=args.stage1_md,
            stage2_md_path=args.stage2_md,
            blind_id=args.id,
            stage=args.stage,
            value=args.value,
            reviewer_id=args.reviewer,
            notes=args.notes,
            confirmed_vuln=args.vuln,
        )
        print(f"Recorded {args.id} stage={args.stage} value={args.value} (updated {wb.updated_at_utc})")
    elif args.cmd == "score":
        summary = aggregate_blind_review_scores(args.pack, args.key, stage=args.stage)
        print(json.dumps(summary, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
