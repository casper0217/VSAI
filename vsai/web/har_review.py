"""Offline paired scoring for HAR completeness reviews. No model calls or raw HAR input."""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from decimal import Decimal
import hashlib
import json
from pathlib import Path
from statistics import median
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, TypeAdapter, model_validator

from vsai.web.run_summary import RunSummary

Digest = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
Count = Annotated[int, Field(ge=0)]
Reviewer = Annotated[int, Field(gt=0)]
Position = Annotated[int, Field(gt=0)]


class ReviewOrderError(ValueError):
    """Invalid planned positions or a recorded deviation from them."""


class ReviewSettingsError(ValueError):
    """The recorded summary settings do not match the plan."""


class Record(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, hide_input_in_errors=True, allow_inf_nan=False)


class Gaps(Record):
    malformed: Count
    truncated: Count
    missing_id: Count

    @property
    def reasons(self) -> set[str]:
        return {k for k, v in self.model_dump().items() if v}


class Reference(Record):
    case_sha256: Digest
    facts_sha256: Digest
    reviewer_a: Reviewer
    reviewer_b: Reviewer
    position_a: Position | None = None
    position_b: Position | None = None
    parsed: Count
    expected: Gaps

    @model_validator(mode="after")
    def check(self):
        if self.reviewer_a == self.reviewer_b or self.expected.missing_id > self.parsed:
            raise ValueError("Invalid reference or reviewer assignment")
        return self


class Plan(Record):
    origin: Literal["synthetic", "approved_deidentified"]
    settings_sha256: Digest
    budget_usd: Annotated[float, Field(ge=0)]
    cases: list[Reference] = Field(min_length=1)


class Answer(Record):
    gaps: Gaps
    hold: bool
    review_ms: Annotated[int, Field(gt=0)]


class Review(Record):
    case_sha256: Digest
    facts_sha256: Digest
    reviewer: Reviewer
    position: Position | None
    arm: Literal["A", "B"]
    answer: Answer | None
    status: Literal["ok", "no_data", "refused", "invalid_response", "timeout", "request_failed", "budget_blocked"]
    settings_sha256: Digest | None
    attempts: Annotated[int, Field(ge=0, le=1)]
    wait_ms: Annotated[float, Field(ge=0)]
    input_tokens: Count | None
    output_tokens: Count | None
    cost_usd: Annotated[float, Field(ge=0)] | Literal["UNKNOWN"]

    @classmethod
    def from_summary(cls, summary: RunSummary, *, reviewer: int, position: int | None,
                     answer: Answer | None):
        """Discard model text, model name, run IDs, and the cumulative ledger."""
        if summary.provider not in {"offline", "local", "openai"}:
            raise ValueError("Unknown summary provider")
        if (summary.provider != "offline" and summary.status == "ok") != bool(summary.commentary):
            raise ValueError("Summary commentary does not match the assigned condition")
        if not summary.evidence_check or not summary.case_sha256:
            raise ValueError("Expected a checked HAR report")
        if (summary.provider == "offline") != (summary.settings_sha256 is None):
            raise ValueError("Unexpected or missing request settings")
        return cls(case_sha256=summary.case_sha256, reviewer=reviewer, position=position, answer=answer,
                   settings_sha256=summary.settings_sha256,
                   facts_sha256=hashlib.sha256(summary.facts.encode()).hexdigest(),
                   arm="A" if summary.provider == "offline" else "B", status=summary.status,
                   attempts=summary.attempts, wait_ms=summary.elapsed_ms, cost_usd=summary.cost_usd,
                   input_tokens=summary.input_tokens, output_tokens=summary.output_tokens)


def _check_positions(cases: list[Reference]) -> int:
    """Compare arms at each ordinal within reviewers, independently of JSON row order."""
    positions = defaultdict(list)
    balance = Counter()
    for case in cases:
        for reviewer, position, sign in ((case.reviewer_a, case.position_a, 1),
                                         (case.reviewer_b, case.position_b, -1)):
            if not case.parsed:
                if position is not None:
                    raise ReviewOrderError("Empty cases cannot occupy a review position")
                continue
            if position is None:
                raise ReviewOrderError("Missing planned review position")
            positions[reviewer].append(position)
            balance[position] += sign
    for sequence in positions.values():
        if sorted(sequence) != list(range(1, len(sequence) + 1)):
            raise ReviewOrderError("Review positions must be unique and consecutive for each reviewer")
    return sum(abs(delta) > 1 for delta in balance.values())


def check_plan(plan: Plan) -> dict:
    """Check the proposed allocation without opening responses or exposing the key."""
    if len({c.case_sha256 for c in plan.cases}) != len(plan.cases):
        raise ValueError("Duplicate planned case")
    imbalanced = _check_positions(plan.cases)
    eligible = [c for c in plan.cases if c.parsed]
    # One extra assignment may be unavoidable with an odd number of cases.
    a, b = Counter(), Counter()
    mix_a, mix_b = Counter(), Counter()
    normal = 0
    for case in eligible:
        has_gap = bool(case.expected.reasons)
        normal += not has_gap
        a[case.reviewer_a] += 1
        b[case.reviewer_b] += 1
        mix_a[case.reviewer_a, has_gap] += 1
        mix_b[case.reviewer_b, has_gap] += 1

    one_arm = len(a.keys() ^ b.keys())
    issues = []
    if not normal:
        issues.append("no_normal_control")
    if normal == len(eligible):
        issues.append("no_incomplete_case")
    if one_arm:
        issues.append("reviewers_not_crossed")
    if any(abs(a[k] - b[k]) > 1 for k in a.keys() | b.keys()):
        issues.append("reviewer_load_imbalance")
    if any(abs(mix_a[k] - mix_b[k]) > 1 for k in mix_a.keys() | mix_b.keys()):
        issues.append("case_mix_imbalance")
    if imbalanced:
        issues.append("presentation_order_imbalance")
    return {
        "normal": normal, "incomplete": len(eligible) - normal,
        "no_data": len(plan.cases) - len(eligible),
        "reviewers": len(a.keys() | b.keys()), "reviewers_in_one_arm": one_arm,
        "imbalanced_positions": imbalanced,
        "repeated_facts": len(eligible) - len({c.facts_sha256 for c in eligible}),
        "issues": issues,
    }


def score(plan: Plan, reviews: list[Review]) -> dict:
    allocation = check_plan(plan)
    cases = {c.case_sha256: c for c in plan.cases}
    pairs = {(r.case_sha256, r.arm): r for r in reviews}
    if (len(pairs) != len(reviews)
            or set(pairs) != {(key, arm) for key in cases for arm in ("A", "B")}):
        raise ValueError("Each unique planned case needs exactly one A and one B record")

    result = {"origin": plan.origin, "planned_pairs": len(cases), "settings_sha256": plan.settings_sha256,
              "plan_check": allocation}
    eligible = sum(c.parsed > 0 for c in cases.values())
    costs = {}
    for arm in ("A", "B"):
        rows = [pairs[key, arm] for key in cases]
        exact = false_alarm = missed = unnecessary = normal = gaps = 0
        times = []
        for row in rows:
            ref = cases[row.case_sha256]
            assigned = ref.reviewer_a if arm == "A" else ref.reviewer_b
            if row.position != (ref.position_a if arm == "A" else ref.position_b):
                raise ReviewOrderError("Review position differs from the frozen plan")
            if row.settings_sha256 != (plan.settings_sha256 if arm == "B" else None):
                raise ReviewSettingsError("Configuration differs from the frozen plan")
            if row.reviewer != assigned or row.facts_sha256 != ref.facts_sha256:
                raise ValueError("Assignment or facts differ from the frozen plan")
            if (ref.parsed == 0) != (row.status == "no_data"):
                raise ValueError("Inconsistent no_data status")
            if arm == "A" and row.status not in {"ok", "no_data"}:
                raise ValueError("Unexpected baseline status")
            called = arm == "B" and row.status not in {"no_data", "budget_blocked"}
            if row.attempts != int(called) or (not called and any(
                v != 0 for v in (row.wait_ms, row.input_tokens, row.output_tokens, row.cost_usd)
            )):
                raise ValueError("Inconsistent usage")
            if (row.answer is not None) != (row.status == "ok"):
                raise ValueError("Completed reviews require an answer, failed ones must be explicit")
            if row.answer is None:
                continue
            answer = row.answer
            reasons = ref.expected.reasons
            times.append(answer.review_ms)
            exact += answer.gaps == ref.expected and answer.hold == bool(reasons)
            normal += not reasons
            gaps += bool(reasons)
            false_alarm += not reasons and bool(answer.gaps.reasons)
            missed += bool(reasons - answer.gaps.reasons)
            unnecessary += not reasons and answer.hold

        costs[arm] = sum((Decimal(str(r.cost_usd)) for r in rows if r.cost_usd != "UNKNOWN"), Decimal(0))
        result[arm] = {
            "status_counts": dict(Counter(r.status for r in rows)),
            "correct_of_eligible": [exact, eligible],
            "correct_of_reviewed": [exact, len(times)],
            "false_alarm_of_normal": [false_alarm, normal],
            "missed_reason_of_incomplete": [missed, gaps],
            "unnecessary_hold_of_normal": [unnecessary, normal],
            "review_ms": sum(times), "model_wait_ms": sum(r.wait_ms for r in rows),
            "total_ms": sum(times) + sum(r.wait_ms for r in rows),
            "calls": sum(r.attempts for r in rows),
            "known_input_tokens": sum(r.input_tokens or 0 for r in rows),
            "known_output_tokens": sum(r.output_tokens or 0 for r in rows),
            "unknown_usage": sum(r.input_tokens is None or r.output_tokens is None for r in rows),
            "known_cost_usd": float(costs[arm]),
            "unknown_cost": sum(r.cost_usd == "UNKNOWN" for r in rows),
        }
    deltas, total_deltas = [], []
    for key in cases:
        a, b = pairs[key, "A"], pairs[key, "B"]
        if a.answer and b.answer:
            delta = b.answer.review_ms - a.answer.review_ms
            deltas.append(delta)
            total_deltas.append(delta + b.wait_ms - a.wait_ms)
    result["completed_pairs"] = len(deltas)
    result["eligible_pairs"] = eligible
    result["incomplete_pairs"] = eligible - len(deltas)
    result["median_review_ms_b_minus_a"] = median(deltas) if deltas else None
    result["median_total_ms_b_minus_a"] = median(total_deltas) if total_deltas else None
    result["within_budget"] = (None if result["B"]["unknown_cost"]
                               else costs["B"] <= Decimal(str(plan.budget_usd)))
    return result


def _unique_fields(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("Duplicate JSON field")
    return obj


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("plan", type=Path)
    parser.add_argument("reviews", type=Path, nargs="?")
    parser.add_argument("--plan-sha256")
    parser.add_argument("--check-plan", action="store_true", help="응답을 열지 않고 배정과 대조군만 점검합니다.")
    args = parser.parse_args(argv)
    if args.check_plan and args.reviews is not None:
        parser.error("계획 점검에는 응답 파일을 지정하지 마세요.")
    if not args.check_plan and (args.reviews is None or not args.plan_sha256):
        parser.error("채점에는 응답 파일과 사전에 고정한 --plan-sha256이 필요합니다.")
    try:
        raw = args.plan.read_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        if args.plan_sha256 is not None and digest != args.plan_sha256:
            parser.error("사전 고정한 평가 계획 해시와 일치하지 않습니다.")
        plan = Plan.model_validate(json.loads(raw, object_pairs_hook=_unique_fields))
        if args.check_plan:
            check = check_plan(plan)
            print(json.dumps({"origin": plan.origin, "plan_sha256": digest, "plan_check": check}, indent=2))
            return 1 if check["issues"] else 0
        entries = json.loads(args.reviews.read_bytes(), object_pairs_hook=_unique_fields)
        reviews = TypeAdapter(list[Review]).validate_python(entries)
        result = score(plan, reviews)
    except ReviewOrderError:
        parser.error("검토자별 제시 순번은 1부터 연속이어야 하며 기록과 계획이 일치해야 합니다. 빈 사례는 제외하세요.")
    except ReviewSettingsError:
        parser.error("요약 설정 해시가 고정한 계획과 일치하지 않습니다.")
    except (ValueError, OSError, RecursionError):
        parser.error("평가 계획, 배정, 집계 또는 응답 기록을 확인하세요.")
    print(json.dumps({**result, "plan_sha256": args.plan_sha256}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
