"""Synthetic scoring contracts only. No human time or model performance is measured."""
import hashlib
import json

import pytest
from pydantic import ValidationError

from vsai.web.har_review import Answer, Gaps, Plan, Reference, Review, main, score
from vsai.web.run_summary import RunSummary, SummaryConfig
from vsai.web.summary_usage import SummaryBudget

pytestmark = pytest.mark.fast
EMPTY = Gaps(malformed=0, truncated=0, missing_id=0)
MIXED = Gaps(malformed=1, truncated=2, missing_id=1)
CONFIG = SummaryConfig(provider="local", model="mock", budget=SummaryBudget()).settings_sha256()


def sample():
    cases, rows = [], []
    for i, expected in enumerate((EMPTY, MIXED)):
        key = str(i) * 64
        facts = f"synthetic private input {i}"
        cases.append(Reference(case_sha256=key, facts_sha256=hashlib.sha256(facts.encode()).hexdigest(),
                               reviewer_a=i + 1, reviewer_b=2 - i, parsed=2, expected=expected,
                               position_a=i + 1, position_b=i + 1))
        common = dict(facts=facts, case_sha256=key, evidence_check="saved_observations_consistent")
        baseline = RunSummary(provider="offline", model=None, **common)
        assisted = RunSummary(provider="local", model="mock", **common, settings_sha256=CONFIG,
                              commentary="private model text", attempts=1,
                              elapsed_ms=500, input_tokens=20, output_tokens=5)
        rows.append(Review.from_summary(baseline, position=i + 1, reviewer=i + 1,
                                        answer=Answer(gaps=expected, hold=bool(i), review_ms=2000)))
        rows.append(Review.from_summary(assisted, position=i + 1, reviewer=2 - i,
                                        answer=Answer(gaps=expected, hold=bool(i), review_ms=1000 + i * 200)))
    return Plan(origin="synthetic", budget_usd=0.3, settings_sha256=CONFIG, cases=cases), rows


def test_time_cost_and_case_level_errors_are_separate():
    plan, rows = sample()
    rows[1].answer = Answer(gaps=MIXED, hold=True, review_ms=1000)
    rows[3].answer = Answer(gaps=EMPTY, hold=False, review_ms=1200)
    rows[1].cost_usd, rows[3].cost_usd = 0.1, 0.2
    result = score(plan, rows[::-1])
    assert result["A"]["correct_of_reviewed"] == [2, 2]
    b = result["B"]
    assert b["correct_of_reviewed"] == [0, 2]
    assert b["false_alarm_of_normal"] == b["unnecessary_hold_of_normal"] == [1, 1]
    assert b["missed_reason_of_incomplete"] == [1, 1]  # three missed reasons, one case
    assert b["review_ms"] == 2200 and b["model_wait_ms"] == 1000 and b["total_ms"] == 3200
    assert result["median_review_ms_b_minus_a"] == -900
    assert result["within_budget"] is True and b["calls"] == 2 and b["known_input_tokens"] == 40
    assert "private" not in rows[1].model_dump_json() + json.dumps(result)


@pytest.mark.parametrize("change", ["drop", "repeat", "unknown", "facts", "reviewer", "settings",
                                    "duplicate_case", "missing_answer", "missing_call", "baseline_cost"])
def test_inconsistent_pair_never_scores(change):
    plan, rows = sample()
    if change == "drop":
        rows.pop()
    elif change == "repeat":
        rows.append(rows[-1])
    elif change == "unknown":
        rows[-1].case_sha256 = "a" * 64
    elif change == "facts":
        rows[-1].facts_sha256 = "d" * 64
    elif change == "reviewer":
        rows[-1].reviewer = rows[-2].reviewer
    elif change == "settings":
        rows[-1].settings_sha256 = "a" * 64
    elif change == "duplicate_case":
        plan.cases.append(plan.cases[0])
    elif change == "missing_answer":
        rows[-1].answer = None
    elif change == "missing_call":
        rows[-1].attempts = 0
    else:
        rows[0].cost_usd = 1.0
    with pytest.raises(ValueError):
        score(plan, rows)


def test_model_failure_cannot_inflate_success_or_hide_unknown_cost():
    plan, rows = sample()
    rows[-1].status, rows[-1].answer = "timeout", None
    rows[-1].cost_usd, rows[-1].input_tokens = "UNKNOWN", None
    result = score(plan, rows)
    assert result["B"]["correct_of_eligible"] == [1, 2]
    assert result["B"]["correct_of_reviewed"] == [1, 1]
    assert result["B"]["status_counts"] == {"ok": 1, "timeout": 1}
    assert result["B"]["unknown_cost"] == result["B"]["unknown_usage"] == 1
    assert result["within_budget"] is None and result["incomplete_pairs"] == 1
    assert result["completed_pairs"] == 1 and result["median_review_ms_b_minus_a"] == -1000


def test_zero_parsed_is_counted_without_model_or_time_estimate():
    plan, rows = sample()
    plan.cases = plan.cases[:1]
    plan.cases[0].parsed = 0
    plan.cases[0].position_a = plan.cases[0].position_b = None
    for row in rows[:2]:
        row.position = None
        row.answer, row.status, row.attempts = None, "no_data", 0
        row.input_tokens = row.output_tokens = row.wait_ms = 0
    result = score(plan, rows[:2])
    assert result["eligible_pairs"] == 0 and result["median_review_ms_b_minus_a"] is None
    assert result["A"]["status_counts"] == result["B"]["status_counts"] == {"no_data": 1}


def test_cli_verifies_exact_plan_bytes_and_redacts_invalid_input(tmp_path, capsys):
    plan, rows = sample()
    ref, answers = tmp_path / "plan.json", tmp_path / "reviews.json"
    ref.write_text(plan.model_dump_json())
    answers.write_text(json.dumps([row.model_dump() for row in rows]))
    args = [str(ref), str(answers), "--plan-sha256", hashlib.sha256(ref.read_bytes()).hexdigest()]
    assert main(args) == 0
    assert json.loads(capsys.readouterr().out)["origin"] == "synthetic"
    with pytest.raises(SystemExit):
        main(args[:-1] + ["0" * 64])
    answers.write_text('[{"extra": "private-marker"}]')
    with pytest.raises(SystemExit):
        main(args)
    assert "private-marker" not in capsys.readouterr().err


def test_strict_contract_rejects_duplicate_reviewers_and_negative_counts():
    plan, rows = sample()
    with pytest.raises(ValidationError):
        Reference.model_validate({**plan.cases[0].model_dump(), "reviewer_b": 1})
    with pytest.raises(ValidationError):
        Gaps(malformed=-1, truncated=0, missing_id=0)
    with pytest.raises(ValidationError):
        Review.model_validate({**rows[0].model_dump(), "attempts": True})


def test_successful_assisted_condition_requires_commentary():
    with pytest.raises(ValueError, match="commentary"):
        Review.from_summary(RunSummary(provider="local", model="mock", facts="facts", attempts=1),
                            position=1, reviewer=2, answer=None)


@pytest.mark.parametrize("status", ["budget_blocked", "refused", "invalid_response", "request_failed"])
def test_failure_states_remain_in_the_planned_denominator(status):
    plan, rows = sample()
    rows[1].status, rows[1].answer = status, None
    if status == "budget_blocked":
        rows[1].attempts = rows[1].wait_ms = rows[1].input_tokens = rows[1].output_tokens = 0
    report = score(plan, rows)
    assert report["B"]["correct_of_eligible"] == [1, 2]
    assert report["B"]["status_counts"][status] == 1
    assert report["B"]["calls"] == (1 if status == "budget_blocked" else 2)


def test_plan_check_before_freezing_and_scoring(tmp_path, capsys):
    plan, rows = sample()
    path = tmp_path / "plan.json"
    path.write_text(plan.model_dump_json())
    assert main([str(path), "--check-plan"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["plan_sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()
    assert data["origin"] == "synthetic"
    assert data["plan_check"] == score(plan, rows)["plan_check"]
    assert data["plan_check"]["issues"] == []
    assert data["plan_check"]["normal"] == data["plan_check"]["incomplete"] == 1
    assert "reviewer_a" not in json.dumps(data) and "case_sha256" not in json.dumps(data)
    with pytest.raises(SystemExit) as error:
        main([str(path), "--check-plan", "--plan-sha256", "0" * 64])
    assert error.value.code == 2


def test_one_sided_assignment_is_visible_even_if_scores_are_perfect(tmp_path, capsys):
    plan, rows = sample()
    plan.cases[1].reviewer_a, plan.cases[1].reviewer_b = 1, 2
    rows[2].reviewer, rows[3].reviewer = 1, 2
    path = tmp_path / "plan.json"
    path.write_text(plan.model_dump_json())
    assert main([str(path), "--check-plan"]) == 1
    check = json.loads(capsys.readouterr().out)["plan_check"]
    assert "reviewers_not_crossed" in check["issues"]
    assert check["reviewers_in_one_arm"] == 2
    assert score(plan, rows)["plan_check"] == check


def test_empty_cases_cannot_supply_controls_or_cross_reviewers():
    plan, rows = sample()
    plan.cases[0].parsed = 0
    plan.cases[0].position_a = plan.cases[0].position_b = None
    for row in rows[:2]:
        row.position = None
        row.answer, row.status, row.attempts = None, "no_data", 0
        row.input_tokens = row.output_tokens = row.wait_ms = 0
    plan.cases[1].position_a = plan.cases[1].position_b = 1
    rows[2].position = rows[3].position = 1
    check = score(plan, rows)["plan_check"]
    assert check["no_data"] == 1 and check["normal"] == 0
    assert "no_normal_control" in check["issues"] and "reviewers_not_crossed" in check["issues"]


def test_plan_check_separates_case_mix_from_overall_assignment(tmp_path, capsys):
    plan, _ = sample()
    plan.cases.extend(c.model_copy(update={"case_sha256": str(i + 2) * 64,
                                           "position_a": i + 3, "position_b": i + 3})
                      for i, c in enumerate(plan.cases[:]))
    path = tmp_path / "plan.json"
    path.write_text(plan.model_dump_json())
    assert main([str(path), "--check-plan"]) == 1
    check = json.loads(capsys.readouterr().out)["plan_check"]
    assert check["reviewers_in_one_arm"] == 0
    assert check["issues"] == ["case_mix_imbalance"]
    assert check["repeated_facts"] == 2


def test_unpinned_scoring_or_duplicate_plan_is_rejected(tmp_path):
    plan, rows = sample()
    ref, answers = tmp_path / "plan.json", tmp_path / "reviews.json"
    ref.write_text(plan.model_dump_json())
    answers.write_text(json.dumps([row.model_dump() for row in rows]))
    with pytest.raises(SystemExit) as error:
        main([str(ref), str(answers)])
    assert error.value.code == 2
    plan.cases.append(plan.cases[0])
    ref.write_text(plan.model_dump_json())
    with pytest.raises(SystemExit) as error:
        main([str(ref), "--check-plan"])
    assert error.value.code == 2


def test_wait_time_can_reverse_the_paired_review_difference():
    plan, rows = sample()
    rows[1].wait_ms, rows[3].wait_ms = 2000, 1000
    result = score(plan, rows)
    assert result["median_review_ms_b_minus_a"] == -900
    assert result["median_total_ms_b_minus_a"] == 600
    rows[1].status, rows[1].answer = "timeout", None
    result = score(plan, rows)
    assert result["median_total_ms_b_minus_a"] == 200
    assert result["B"]["model_wait_ms"] == 3000


def test_no_gap_and_no_readable_records_are_not_evidence():
    plan, rows = sample()
    plan.cases[1].expected = EMPTY
    assert score(plan, rows)["plan_check"]["issues"] == ["no_incomplete_case"]
    for case in plan.cases:
        case.parsed = 0
        case.position_a = case.position_b = None
    for row in rows:
        row.position = None
        row.answer, row.status, row.attempts = None, "no_data", 0
        row.input_tokens = row.output_tokens = row.wait_ms = 0
    result = score(plan, rows)
    assert result["plan_check"]["issues"] == ["no_normal_control", "no_incomplete_case"]
    assert result["median_total_ms_b_minus_a"] is None


def test_preflight_rejects_responses_and_detects_overall_workload(tmp_path, capsys):
    plan, _ = sample()
    for idx, case in enumerate(plan.cases[:]):
        plan.cases.append(case.model_copy(update={"case_sha256": str(idx + 2) * 64,
                                                 "reviewer_a": 1, "reviewer_b": 2,
                                                 "position_a": idx + 3, "position_b": idx + 3}))
    path = tmp_path / "plan.json"
    path.write_text(plan.model_dump_json())
    with pytest.raises(SystemExit) as exc:
        main([str(path), "--check-plan", str(tmp_path / "responses.json")])
    assert exc.value.code == 2
    assert main([str(path), "--check-plan"]) == 1
    report = json.loads(capsys.readouterr().out)
    assert "reviewer_load_imbalance" in report["plan_check"]["issues"]
    assert report["plan_check"]["reviewers_in_one_arm"] == 0


@pytest.mark.parametrize("position", [None, 1, 3])
def test_missing_duplicate_and_skipped_positions_rejected_before_reviews(tmp_path, capsys, position):
    plan, _ = sample()
    plan.cases[1].position_b = position
    path = tmp_path / "plan.json"
    path.write_text(plan.model_dump_json())
    with pytest.raises(SystemExit) as exc:
        main([str(path), "--check-plan"])
    assert exc.value.code == 2
    assert not capsys.readouterr().out


def test_order_balance_is_independent_of_case_mix_and_workload(tmp_path, capsys):
    plan, rows = sample()
    # Both reviewers begin with A, even though each has one A and one B.
    plan.cases[0].position_b, plan.cases[1].position_a = 2, 1
    rows[1].position, rows[2].position = 2, 1
    path = tmp_path / "plan.json"
    path.write_text(plan.model_dump_json())
    assert main([str(path), "--check-plan"]) == 1
    result = json.loads(capsys.readouterr().out)
    assert result["plan_check"]["issues"] == ["presentation_order_imbalance"]
    assert result["plan_check"]["imbalanced_positions"] == 2
    assert score(plan, rows)["plan_check"] == result["plan_check"]


def test_failed_attempt_retains_its_place_and_empty_case_has_none():
    plan, rows = sample()
    rows[1].status, rows[1].answer = "timeout", None
    assert score(plan, rows)["incomplete_pairs"] == 1
    rows[1].position = None
    with pytest.raises(ValueError, match="position"):
        score(plan, rows)
    plan.cases[0].parsed = 0
    with pytest.raises(ValueError, match="Empty cases"):
        score(plan, rows)


@pytest.mark.parametrize("field", ["case_sha256", "evidence_check", "settings_sha256"])
def test_conversion_never_substitutes_plan_values_for_missing_evidence(field):
    summary = RunSummary(provider="local", model="mock", facts="facts", commentary="mock",
                         case_sha256="1" * 64, evidence_check="saved_observations_consistent",
                         settings_sha256=CONFIG, attempts=1)
    setattr(summary, field, None)
    with pytest.raises(ValueError):
        Review.from_summary(summary, reviewer=1, position=1, answer=None)


@pytest.mark.parametrize("value", [True, 0, -1, 1.5, "1"])
def test_positions_are_strict_positive_integers(value):
    plan, rows = sample()
    with pytest.raises(ValidationError):
        Reference.model_validate({**plan.cases[0].model_dump(), "position_a": value})
    with pytest.raises(ValidationError):
        Review.model_validate({**rows[0].model_dump(), "position": value})
