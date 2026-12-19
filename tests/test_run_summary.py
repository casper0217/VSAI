"""Exercise both provider protocols without a server, API key or stored run archive."""
import json
import sqlite3
from contextlib import closing
import sys

import httpx
import pytest

from vsai.web.har_importer import HarObservationCollector, generate_business_workflow_report
from vsai.web.report_run import LOCAL_REPORT, publish_artifacts, record_run
from vsai.web.run_summary import SummaryConfig, main, summarize_run

pytestmark = pytest.mark.fast


@pytest.fixture(autouse=True)
def clean_env(monkeypatch, tmp_path):
    for name in ("MAX_CALLS", "MAX_TOKENS", "MAX_USD", "INPUT_USD_PER_MILLION", "OUTPUT_USD_PER_MILLION"):
        monkeypatch.delenv("VSAI_SUMMARY_" + name, raising=False)
    monkeypatch.setenv("VSAI_SUMMARY_LEDGER", str(tmp_path / "usage.sqlite3"))
    for name in ("VSAI_SUMMARY_PROVIDER", "VSAI_SUMMARY_PORT", "VSAI_SUMMARY_MODEL",
                 "OPENAI_API_KEY", "OPENAI_MODEL"):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def har(tmp_path):
    entries = [
        {"request": {"method": "GET", "url": "https://private.invalid/not-for-model"},
         "response": {"status": 200}},
        {},
        {},
    ]
    imported = HarObservationCollector(
        har_source={"log": {"version": "1.2", "entries": entries}}
    ).import_har_with_metadata(target_app_id="internal-only", max_steps=2)
    generate_business_workflow_report(imported, run_id="private-run", runs_root=tmp_path)
    return tmp_path / "private-run"


def no_call(request):
    pytest.fail("unexpected HTTP attempt")


def test_default_is_offline_and_read_only(har, monkeypatch, capsys):
    monkeypatch.setenv("OPENAI_API_KEY", "unused-test-key")
    monkeypatch.setenv("OPENAI_MODEL", "ignored-model")
    before = {p: p.read_bytes() for p in har.iterdir()}
    result = summarize_run(har, transport=httpx.MockTransport(no_call))
    assert result.attempts == result.request_limit == result.cost_usd == 0
    assert result.provider == "offline" and result.model is None
    assert "3건 중 1건" in result.facts and "처리 한도로 1건" in result.facts
    monkeypatch.setattr(sys, "argv", ["summary", str(har)])
    assert main() == 0
    assert json.loads(capsys.readouterr().out) == result.model_dump()
    assert before == {p: p.read_bytes() for p in har.iterdir()}


@pytest.mark.parametrize("provider", ["openai", "local"])
def test_provider_switch_uses_only_fixed_facts(har, monkeypatch, provider):
    monkeypatch.setenv("VSAI_SUMMARY_PROVIDER", provider)
    monkeypatch.setenv("OPENAI_API_KEY", "dummy-auth-value")
    monkeypatch.setenv("OPENAI_MODEL", "configured-cloud")
    monkeypatch.setenv("VSAI_SUMMARY_PORT", "8787")
    if provider == "local":
        monkeypatch.setenv("VSAI_SUMMARY_MODEL", "local/model:small")
    requests = []

    def reply(request):
        requests.append(request)
        return httpx.Response(200, json={
            "choices": [{"finish_reason": "stop", "message": {"content": "일부 기록이 제외됐습니다."}}],
            "usage": {"prompt_tokens": 42, "completion_tokens": 8},
        })

    result = summarize_run(har, transport=httpx.MockTransport(reply))
    assert len(requests) == result.attempts == result.request_limit == 1
    req = requests[0]
    data = json.loads(req.content)
    assert data["messages"][1] == {"role": "user", "content": result.facts}
    for marker in ("private.invalid", "not-for-model", "internal-only", "private-run", "dummy-auth-value"):
        assert marker not in req.content.decode() and marker not in result.model_dump_json()
    if provider == "local":
        assert str(req.url) == "http://127.0.0.1:8787/v1/chat/completions"
        assert "authorization" not in req.headers
        assert data["model"] == "local/model:small" and data["max_tokens"] == 512
        assert result.cost_usd == 0
    else:
        assert str(req.url) == "https://api.openai.com/v1/chat/completions"
        assert req.headers["authorization"] == "Bearer dummy-auth-value"
        assert data["model"] == "configured-cloud" and data["max_completion_tokens"] == 512
        assert result.cost_usd == "UNKNOWN"
    assert result.commentary == "일부 기록이 제외됐습니다."
    assert (result.input_tokens, result.output_tokens) == (42, 8)


@pytest.mark.parametrize(("case", "expected"), [
    ("refusal", "refused"), ("content_filter", "refused"), ("timeout", "timeout"),
    ("429", "request_failed"), ("redirect", "request_failed"),
    ("empty", "invalid_response"), ("length", "invalid_response"), ("broken_json", "invalid_response"),
])
def test_errors_are_terminal_and_keep_reported_usage(har, case, expected):
    calls = []

    def reply(request):
        calls.append(request)
        if case == "timeout":
            raise httpx.ReadTimeout("private-text")
        if case == "429":
            return httpx.Response(429, text="private-text")
        if case == "redirect":
            return httpx.Response(307, headers={"Location": "https://private.invalid/"})
        if case == "broken_json":
            return httpx.Response(200, text="private-text")
        message = {"refusal": "private-text"} if case == "refusal" else {"content": " "}
        return httpx.Response(200, json={
            "usage": {"prompt_tokens": 7, "completion_tokens": 4},
            "choices": [{"message": message, "finish_reason": case}],
        })

    result = summarize_run(har, SummaryConfig(provider="local", model="sample"),
                           transport=httpx.MockTransport(reply))
    assert len(calls) == 1 and result.status == expected and result.commentary is None
    assert "private-text" not in result.model_dump_json()
    if case in {"refusal", "content_filter", "empty", "length"}:
        assert (result.input_tokens, result.output_tokens) == (7, 4)
    else:
        assert result.input_tokens is result.output_tokens is None


def test_local_record_rejects_cloud(tmp_path, monkeypatch, local_artifacts):
    with record_run(LOCAL_REPORT, runs_root=tmp_path) as run:
        files = local_artifacts(run)
        publish_artifacts(run.directory, files)
    assert "종합 검사 결과는 실패" in summarize_run(run.directory).facts
    monkeypatch.setenv("OPENAI_API_KEY", "dummy-auth-value")
    with pytest.raises(ValueError, match="Local lab"):
        summarize_run(run.directory, SummaryConfig(provider="openai", model="test"),
                      transport=httpx.MockTransport(no_call))


def test_reject_unknown_provider_missing_key_and_invalid_counts(har, monkeypatch):
    monkeypatch.setenv("VSAI_SUMMARY_PROVIDER", "unknown")
    with pytest.raises(ValueError):
        SummaryConfig.from_env()
    with pytest.raises(ValueError, match="OPENAI_API_KEY"):
        summarize_run(har, SummaryConfig(provider="openai", model="test"),
                      transport=httpx.MockTransport(no_call))
    path = har / "workflow_report.json"
    doc = json.loads(path.read_text())
    doc["completeness"]["total_raw_entries"] = "unexpected text"
    path.write_text(json.dumps(doc))
    with pytest.raises(ValueError, match="count"):
        summarize_run(har, SummaryConfig(provider="local", model="test"),
                      transport=httpx.MockTransport(no_call))


@pytest.mark.parametrize("entries", [[], [{}]])
def test_no_readable_entries_skip_paid_call(entries, tmp_path):
    imported = HarObservationCollector(
        har_source={"log": {"version": "1.2", "entries": entries}}
    ).import_har_with_metadata(target_app_id="offline")
    generate_business_workflow_report(imported, output_dir=tmp_path / "empty")
    result = summarize_run(tmp_path / "empty", SummaryConfig(provider="openai", model="test"),
                           transport=httpx.MockTransport(no_call))
    assert result.status == "no_data" and result.commentary is None
    assert result.attempts == result.request_limit == result.cost_usd == 0


def test_non_completed_run_never_reaches_provider(har):
    status_file = har / "run_status.json"
    status = json.loads(status_file.read_text())
    status["status"] = "interrupted"
    status_file.write_text(json.dumps(status))
    with pytest.raises(RuntimeError, match="not complete"):
        summarize_run(har, SummaryConfig(provider="local", model="test"),
                      transport=httpx.MockTransport(no_call))


def priced_cloud(monkeypatch):
    monkeypatch.setenv("VSAI_SUMMARY_PROVIDER", "openai")
    monkeypatch.setenv("OPENAI_MODEL", "test")
    monkeypatch.setenv("OPENAI_API_KEY", "dummy-auth-value")
    monkeypatch.setenv("VSAI_SUMMARY_INPUT_USD_PER_MILLION", "2")
    monkeypatch.setenv("VSAI_SUMMARY_OUTPUT_USD_PER_MILLION", "5")


def usage_reply(request):
    return httpx.Response(200, json={
        "choices": [{"finish_reason": "stop", "message": {"content": "mock response"}}],
        "usage": {"prompt_tokens": 20, "completion_tokens": 10},
    })


def test_summary_budget_persists_across_calls_and_keeps_only_metadata(har, monkeypatch, tmp_path):
    priced_cloud(monkeypatch)
    monkeypatch.setenv("VSAI_SUMMARY_MAX_CALLS", "2")
    for n in [1, 2]:
        summary = summarize_run(har, transport=httpx.MockTransport(usage_reply))
        assert summary.cost_usd == 0.00009
        assert summary.cumulative.calls == n
        assert summary.cumulative.known_input_tokens == 20 * n
        assert summary.cumulative.known_output_tokens == 10 * n
        assert summary.cumulative.known_estimated_usd == 0.00009 * n
    stop = summarize_run(har, transport=httpx.MockTransport(no_call))
    assert (stop.status, stop.blocked_by, stop.attempts) == ("budget_blocked", "calls", 0)
    with closing(sqlite3.connect(tmp_path / "usage.sqlite3")) as db:
        rows = db.execute("SELECT * FROM summary_calls").fetchall()
        assert len(rows) == 2
        assert all(row[1] == "private-run" for row in rows)
        assert all(t not in str(rows) for t in ("dummy-auth-value", "mock response", "private.invalid"))


@pytest.mark.parametrize(("setting", "limit", "reason"), [
    ("MAX_USD", "0.000001", "usd"), ("MAX_TOKENS", "511", "tokens"), ("MAX_CALLS", "0", "calls"),
])
def test_reject_over_budget_before_http(har, monkeypatch, setting, limit, reason):
    priced_cloud(monkeypatch)
    monkeypatch.setenv("VSAI_SUMMARY_" + setting, limit)
    stop = summarize_run(har, transport=httpx.MockTransport(no_call))
    assert stop.blocked_by == reason and stop.cost_usd == 0 and stop.cumulative.calls == 0


def test_usd_budget_never_treats_unpriced_calls_as_free(har, monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "dummy-auth-value")
    monkeypatch.setenv("OPENAI_MODEL", "test")
    monkeypatch.setenv("VSAI_SUMMARY_PROVIDER", "openai")
    monkeypatch.setenv("VSAI_SUMMARY_MAX_USD", "1")
    assert summarize_run(har, transport=httpx.MockTransport(no_call)).blocked_by == "unknown_price"
    monkeypatch.delenv("VSAI_SUMMARY_MAX_USD")
    result = summarize_run(har, transport=httpx.MockTransport(usage_reply))
    assert result.cumulative.unpriced_calls == 1 and result.cost_usd == "UNKNOWN"
    priced_cloud(monkeypatch)
    monkeypatch.setenv("VSAI_SUMMARY_MAX_USD", "1")
    assert summarize_run(har, transport=httpx.MockTransport(no_call)).blocked_by == "unknown_price"


def test_pending_and_timeout_keep_their_reservations(har, monkeypatch):
    priced_cloud(monkeypatch)
    monkeypatch.setenv("VSAI_SUMMARY_MAX_TOKENS", "1800")

    def slow_request(request):
        inner = summarize_run(har, transport=httpx.MockTransport(no_call))
        assert inner.blocked_by == "tokens"
        raise httpx.ReadTimeout("simulated")

    summary = summarize_run(har, transport=httpx.MockTransport(slow_request))
    assert summary.status == "timeout" and summary.cumulative.unreported_calls == 1
    assert summary.cost_usd == "UNKNOWN"
    assert summarize_run(har, transport=httpx.MockTransport(no_call)).blocked_by == "tokens"


def test_refusal_settles_known_usage(har, monkeypatch):
    priced_cloud(monkeypatch)
    monkeypatch.setenv("VSAI_SUMMARY_MAX_TOKENS", "1800")

    def refused(request):
        return httpx.Response(200, json={
            "choices": [{"message": {"refusal": "refused"}}],
            "usage": {"prompt_tokens": 20, "completion_tokens": 10},
        })

    result = summarize_run(har, transport=httpx.MockTransport(refused))
    assert result.status == "refused" and result.cost_usd == 0.00009
    second = summarize_run(har, transport=httpx.MockTransport(usage_reply))
    assert second.cumulative.known_output_tokens == 20 and second.cumulative.calls == 2


def test_http_error_usage_still_recorded(har, monkeypatch):
    priced_cloud(monkeypatch)

    def error(request):
        return httpx.Response(500, json={"usage": {"prompt_tokens": 20, "completion_tokens": 10}})

    summary = summarize_run(har, transport=httpx.MockTransport(error))
    assert summary.status == "request_failed" and summary.cost_usd == 0.00009
    assert summary.cumulative.known_input_tokens == 20


def test_invalid_ledger_cannot_mutate_report_or_allow_http(har, monkeypatch):
    priced_cloud(monkeypatch)
    monkeypatch.setenv("VSAI_SUMMARY_LEDGER", str(har / "usage.sqlite3"))
    with pytest.raises(ValueError, match="outside"):
        summarize_run(har, transport=httpx.MockTransport(no_call))
    assert not (har / "usage.sqlite3").exists()
    monkeypatch.setenv("VSAI_SUMMARY_LEDGER", ":memory:")
    with pytest.raises(ValueError, match="persistent"):
        summarize_run(har, transport=httpx.MockTransport(no_call))


@pytest.mark.parametrize("malformed", [False, True])
@pytest.mark.parametrize("truncated", [False, True])
@pytest.mark.parametrize("missing_id", [False, True])
def test_har_review_conditions_share_identical_facts(tmp_path, malformed, truncated, missing_id):
    """Check the three review reasons independently. A mock does not measure human utility."""
    entry = {"request": {"method": "GET", "url": "https://example.invalid/"},
             "response": {"status": 200}}
    if not missing_id:
        entry["_request_id"] = "example-id"
    entries = [entry] + ([{}] if malformed else [])
    limit = len(entries)
    if truncated:
        entries.append({})
    imported = HarObservationCollector(
        har_source={"log": {"version": "1.2", "entries": entries}}
    ).import_har_with_metadata(target_app_id="example", max_steps=limit)
    generate_business_workflow_report(imported, run_id="paired", runs_root=tmp_path)
    folder = tmp_path / "paired"
    baseline = summarize_run(folder, SummaryConfig(), transport=httpx.MockTransport(no_call))
    expected = (f"HAR 기록 {len(entries)}건 중 1건을 읽었습니다. 형식 오류로 {int(malformed)}건을 건너뛰었고 "
                f"처리 한도로 {int(truncated)}건이 제외됐습니다. 읽은 기록 중 요청 ID가 없는 항목은 {int(missing_id)}건입니다.")
    assert baseline.facts == expected and baseline.commentary is None

    def reply(request):
        assert json.loads(request.content)["messages"][1]["content"] == expected
        return httpx.Response(200, json={"choices": [
            {"finish_reason": "stop", "message": {"content": "모의 설명"}}]})

    assisted = summarize_run(folder, SummaryConfig(provider="local", model="mock"),
                             transport=httpx.MockTransport(reply))
    assert assisted.facts == baseline.facts
    assert assisted.commentary == "모의 설명" and assisted.attempts == 1


def test_har_summary_to_paired_review_scoring(har):
    import hashlib

    from vsai.web.har_review import Answer, Gaps, Plan, Reference, Review, score

    def reply(request):
        return httpx.Response(200, json={"choices": [
            {"finish_reason": "stop", "message": {"content": "모의 설명"}}],
            "usage": {"prompt_tokens": 20, "completion_tokens": 4}})

    case = hashlib.sha256((har / "workflow_report.json").read_bytes()).hexdigest()
    config = SummaryConfig(provider="local", model="mock")
    settings = config.settings_sha256()
    a = summarize_run(har, SummaryConfig(), transport=httpx.MockTransport(no_call))
    gaps = Gaps(malformed=1, truncated=1, missing_id=1)
    ref = Reference(case_sha256=case, facts_sha256=hashlib.sha256(a.facts.encode()).hexdigest(),
                    reviewer_a=1, reviewer_b=2, parsed=1, expected=gaps, position_a=1, position_b=1)
    plan = Plan(origin="synthetic", settings_sha256=settings, cases=[ref], budget_usd=0)
    b = summarize_run(har, config, expected_settings_sha256=settings, transport=httpx.MockTransport(reply))
    assert b.case_sha256 == a.case_sha256 == case
    assert a.settings_sha256 is None and b.settings_sha256 == settings
    answer = Answer(gaps=gaps, hold=True, review_ms=1000)
    rows = [Review.from_summary(a, position=1, reviewer=1, answer=answer),
            Review.from_summary(b, position=1, reviewer=2, answer=answer)]
    result = score(plan, rows)
    assert result["completed_pairs"] == 1
    assert result["B"]["correct_of_eligible"] == [1, 1]
    assert result["B"]["known_output_tokens"] == 4
    assert "private-run" not in json.dumps(result)


@pytest.mark.parametrize("change", ["model", "provider", "port", "prompt", "limit", "budget", "rates", "timeout"])
def test_changed_settings_block_before_transport_or_budget(har, monkeypatch, change):
    from vsai.web import run_summary
    from vsai.web.summary_usage import SummaryBudget

    config = SummaryConfig(provider="local", model="mock")
    frozen = config.settings_sha256()
    if change == "prompt":
        monkeypatch.setattr(run_summary, "SYSTEM_PROMPT", "changed")
    elif change == "limit":
        monkeypatch.setattr(run_summary, "OUTPUT_LIMIT", 128)
    elif change == "timeout":
        monkeypatch.setattr(run_summary, "REQUEST_TIMEOUT", 10)
    elif change in {"budget", "rates"}:
        values = ({"max_calls": 3} if change == "budget" else
                  {"input_usd_per_million": 1, "output_usd_per_million": 2})
        config = SummaryConfig(provider="local", model="mock",
                               budget=SummaryBudget(ledger=config.budget.ledger, **values))
    else:
        config = config.model_copy(update={change: {"model": "other", "port": 9000, "provider": "openai"}[change]})
    assert config.settings_sha256() != frozen
    with pytest.raises(ValueError, match="settings"):
        summarize_run(har, config, expected_settings_sha256=frozen, transport=httpx.MockTransport(no_call))
    assert not config.budget.ledger.exists()


def test_print_settings_digest_without_report_credentials_or_ledger(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("VSAI_SUMMARY_PROVIDER", "openai")
    monkeypatch.setenv("VSAI_SUMMARY_MODEL", "mock")
    monkeypatch.setattr(sys, "argv", ["summary", "--settings-sha256"])
    assert main() == 0
    digest = capsys.readouterr().out.strip()
    assert digest == SummaryConfig.from_env().settings_sha256() and len(digest) == 64
    monkeypatch.setenv("OPENAI_API_KEY", "test-only")
    monkeypatch.setenv("VSAI_SUMMARY_LEDGER", str(tmp_path / "other.sqlite3"))
    assert main() == 0 and capsys.readouterr().out.strip() == digest
    assert not list(tmp_path.iterdir())


def test_cli_rejects_wrong_settings_before_use(har, monkeypatch, capsys):
    monkeypatch.setenv("VSAI_SUMMARY_PROVIDER", "local")
    monkeypatch.setenv("VSAI_SUMMARY_MODEL", "mock")
    monkeypatch.setattr(sys, "argv", ["summary", str(har), "--expect-settings-sha256", "0" * 64])
    with pytest.raises(SystemExit) as exc:
        main()
    captured = capsys.readouterr()
    assert exc.value.code == 2 and not captured.out and "요약 설정 해시" in captured.err
    assert not SummaryConfig.from_env().budget.ledger.exists()


def test_frozen_review_plan_through_saved_har_and_cli(har, tmp_path, capsys):
    """Two crossed reviewers, synthetic answers and in-memory model responses only."""
    import hashlib

    from vsai.web.har_review import Answer, Gaps, Plan, Reference, Review, main as review_cli

    entry = {"request": {"method": "GET", "url": "https://example.invalid/"},
             "response": {"status": 200}, "_request_id": "example-id"}
    imported = HarObservationCollector(har_source={"log": {"version": "1.2", "entries": [entry]}}
                                       ).import_har_with_metadata(target_app_id="synthetic")
    normal = tmp_path / "normal"
    generate_business_workflow_report(imported, output_dir=normal)
    config = SummaryConfig(provider="local", model="planned-model")
    folders = [normal, har]
    baselines = [summarize_run(folder, SummaryConfig()) for folder in folders]
    refs = []
    for index, baseline in enumerate(baselines):
        refs.append(Reference(
            case_sha256=hashlib.sha256((folders[index] / "workflow_report.json").read_bytes()).hexdigest(),
            facts_sha256=hashlib.sha256(baseline.facts.encode()).hexdigest(),
            position_a=index + 1, position_b=index + 1, reviewer_a=index + 1, reviewer_b=2 - index,
            parsed=1, expected=Gaps(malformed=index, truncated=index, missing_id=index),
        ))
    plan = Plan(origin="synthetic", settings_sha256=config.settings_sha256(), cases=refs, budget_usd=0)
    plan_file, reviews_file = tmp_path / "plan.json", tmp_path / "reviews.json"
    plan_file.write_text(plan.model_dump_json())
    assert review_cli([str(plan_file), "--check-plan"]) == 0
    frozen = json.loads(capsys.readouterr().out)
    assert not frozen["plan_check"]["issues"] and not config.budget.ledger.exists()

    def reply(request):
        assert json.loads(request.content)["messages"][1]["content"] in {a.facts for a in baselines}
        return httpx.Response(200, json={
            "choices": [{"finish_reason": "stop", "message": {"content": "mock commentary"}}],
            "usage": {"prompt_tokens": 20, "completion_tokens": 4},
        })

    rows = []
    for index, folder in enumerate(folders):
        b = summarize_run(folder, config, expected_settings_sha256=plan.settings_sha256,
                          transport=httpx.MockTransport(reply))
        # Simulated review entries, never sent to the provider.
        answer = Answer(gaps=Gaps(malformed=index, truncated=index, missing_id=index),
                        hold=bool(index), review_ms=1000)
        rows.append(Review.from_summary(baselines[index], reviewer=index + 1, position=index + 1, answer=answer))
        rows.append(Review.from_summary(b, reviewer=2 - index, position=index + 1, answer=answer))
    args = [str(plan_file), str(reviews_file), "--plan-sha256", frozen["plan_sha256"]]

    def save(path):
        path.write_text(json.dumps([row.model_dump() for row in reversed(rows)]))
        return [args[0], str(path), *args[2:]]

    save(reviews_file)
    assert review_cli(args) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["completed_pairs"] == result["B"]["calls"] == 2
    assert result["within_budget"] and result["plan_check"] == frozen["plan_check"]
    for text in ("planned-model", "mock commentary", "private-run", "private.invalid", "HAR 기록"):
        assert text not in reviews_file.read_text() + json.dumps(result, ensure_ascii=False)

    # Swap one reviewer's actual order while preserving every assignment and pair.
    rows[0].position, rows[3].position = 2, 1
    with pytest.raises(SystemExit) as exc:
        review_cli(save(tmp_path / "wrong-order.json"))
    captured = capsys.readouterr()
    assert exc.value.code == 2 and not captured.out and "제시 순번" in captured.err
    rows[0].position, rows[3].position = 1, 2
    # Even if an operator skipped the optional pre-call guard, scoring must catch model drift.
    other = summarize_run(normal, SummaryConfig(provider="local", model="other"), transport=httpx.MockTransport(reply))
    rows[1] = Review.from_summary(other, reviewer=2, position=1, answer=rows[1].answer)
    with pytest.raises(SystemExit) as exc:
        review_cli(save(tmp_path / "wrong-settings.json"))
    captured = capsys.readouterr()
    assert exc.value.code == 2 and not captured.out and "설정 해시" in captured.err
