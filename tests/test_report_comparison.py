"""No API key, application, historical reports or network required."""
import json

import httpx
import pytest

from vsai.learning import report_comparison as rc

pytestmark = pytest.mark.fast


def reply(request):
    assert str(request.url) == rc.ENDPOINT
    body = json.loads(request.content)
    assert body["store"] is False and body["model"] == rc.MODEL
    return httpx.Response(200, json={
        "choices": [{"finish_reason": "stop", "message": {"content": '{"hold":false,"evidence":[]}'}}],
        "usage": {"prompt_tokens": 200, "completion_tokens": 10},
    })


def test_design_is_paired_and_context_only_is_added():
    plan = rc.plan()
    assert len(plan["requests"]) == len(set(rc.schedule())) == 24
    assert plan["reserved_usd"] <= 0.15 and plan["reserved_tokens"] <= 60000
    assert len(rc.CASES) == len(rc.GOLD) == 8
    for case in rc.CASES:
        bodies = [rc.payload(case, arm) for arm in rc.ARMS]
        items = [json.loads(b["messages"][1]["content"]) for b in bodies]
        assert items[0] == {"observations": case}
        assert items[1] == {**items[0], "notes": items[1]["notes"]}
        assert items[2] == {**items[1], "history": items[2]["history"]}
        for body in bodies:
            assert body["messages"][0]["content"] == rc.PROMPT
            assert all(source not in str(body) for source, _ in rc.HISTORY.values())
            assert "gold" not in str(body).lower() and "stack d" not in str(body).lower()


def test_gold_is_not_used_for_predictions_or_requests(monkeypatch):
    before = [(rc.rules(c), rc.payload(c, a)) for c in rc.CASES for a in rc.ARMS]
    monkeypatch.setattr(rc, "GOLD", ())
    assert before == [(rc.rules(c), rc.payload(c, a)) for c in rc.CASES for a in rc.ARMS]
    other = {"event": {"change": {"http": 200, "expected": "ready", "persisted": None}}}
    assert rc.rules(other) == {"hold": True, "evidence": ["event"]}


@pytest.mark.parametrize("body", [
    '{"hold":true,"evidence":[]}', '{"hold":false,"evidence":["E1"]}',
    '{"hold":true,"evidence":["E3"]}', '{"hold":true,"evidence":["E1","E1"]}',
    '{"hold":false,"hold":true,"evidence":["E1"]}', '{"hold":1,"evidence":["E1"]}',
    '{"hold":false,"evidence":[],"free_text":"ignored"}',
])
def test_invalid_decisions_have_no_credit(body):
    with pytest.raises(ValueError):
        rc.parse_answer(body, rc.CASES[0])


def test_ledger_replay_and_no_double_spend(tmp_path):
    d = tmp_path / "pilot"
    digest = rc.prepare(d)
    report = rc.run(d, digest, mock=httpx.MockTransport(reply))
    assert report == rc.verify(d, digest)
    assert report["all_attempted"] and report["provider"] == "mock"
    for arm in rc.ARMS:
        item = report["arms"][arm]
        assert item["exact"] == [3, 8] and item["missed_evidence_of_answered_incomplete"] == [5, 5]
        assert item["false_hold_of_answered_normal"] == [0, 3]
        assert item["known_estimate_usd"] == 0.00156
    with pytest.raises(FileExistsError):
        rc.run(d, digest, mock=httpx.MockTransport(lambda _: pytest.fail("repeated")))
    path = d / "attempt-00.json"
    record = json.loads(path.read_bytes())
    record["input_tokens"] -= 1
    path.write_text(json.dumps(record))
    with pytest.raises(ValueError, match="Ledger"):
        rc.verify(d, digest)


@pytest.mark.parametrize("name", ["labels", "plan", "cases"])
def test_preflight_blocks_drift(tmp_path, name):
    d = tmp_path / "pilot"
    digest = rc.prepare(d)
    (d / (name + ".json")).write_text("[]")
    with pytest.raises(ValueError):
        rc.run(d, digest, mock=httpx.MockTransport(lambda _: pytest.fail("called")))
    assert not rc.budget(d).ledger.exists()


@pytest.mark.parametrize("failure", ["network", "no_usage", "403"])
def test_transport_or_unknown_charge_stops_the_batch(tmp_path, failure):
    def fail(request):
        if failure == "network":
            raise httpx.ConnectError("synthetic")
        if failure == "403":
            return httpx.Response(403, text="private-marker")
        return httpx.Response(200, json={"choices": []})
    d = tmp_path / "pilot"
    digest = rc.prepare(d)
    report = rc.run(d, digest, mock=httpx.MockTransport(fail))
    assert rc.verify(d, digest) == report
    assert not report["all_attempted"] and report["arms"]["model"]["exact"] is None
    assert report["arms"]["model"]["unknown_cost"] == 1
    assert len(list(d.glob("attempt*"))) == 1
    assert "private-marker" not in (d / "attempt-00.json").read_text()


def test_refusal_and_invalid_answers_remain_in_denominator(tmp_path):
    def refuse(request):
        return httpx.Response(200, json={"choices": [{"message": {"refusal": "private-marker"}}],
                                         "usage": {"prompt_tokens": 100, "completion_tokens": 2}})
    d = tmp_path / "pilot"
    digest = rc.prepare(d)
    report = rc.run(d, digest, mock=httpx.MockTransport(refuse))
    assert report["arms"]["model"]["exact"] == [0, 8]
    assert report["arms"]["model"]["status"] == {"refused": 8}
    assert report["arms"]["model"]["false_hold_of_answered_normal"] == [0, 0]
    assert "private-marker" not in (d / "attempt-00.json").read_text()


def test_interrupted_call_is_reserved_but_never_scored_as_a_reply(tmp_path):
    from vsai.learning.report_audit import audit
    d = tmp_path / "pilot"
    digest = rc.prepare(d)
    count = 0

    def interrupt(request):
        nonlocal count
        count += 1
        if count == 10:
            raise KeyboardInterrupt
        return reply(request)

    with pytest.raises(KeyboardInterrupt):
        rc.run(d, digest, mock=httpx.MockTransport(interrupt))
    result = audit(d, digest)
    assert result["pending_indices"] == [9] and result["unstarted"] == 14
    assert result["unknown_cost_calls"] == 1 and result["paired_indices"] == [0, 1, 2]
    assert result["reserved_micro_usd"] > result["known_micro_usd"]
    assert "scheduled_exact" not in result["arms"]["model"]
    assert not (d / "result.json").exists()
    with httpx.Client(transport=httpx.MockTransport(reply)) as client:
        for n, item in enumerate(rc.plan()["requests"][10:], 10):
            rc._write(d / f"attempt-{n:02d}.json", rc._call(client, rc.budget(d), item))
    result = audit(d, digest)
    assert result["reservations"] == 24 and result["unstarted"] == 0
    assert result["paired_indices"] == [0, 1, 2, 4, 5, 6, 7]
    assert result["arms"]["model"]["scheduled_exact"] == [2, 8]
    assert result["arms"]["model"]["paired_exact"] == [2, 7]
    assert result["arms"]["model"]["unknown_cost"] == 1
    assert not result["all_records_present"] and result["pending_indices"] == [9]
    assert not (d / "attempt-09.json").exists()
    (d / "attempt-09.json").write_text("{}")
    with pytest.raises(ValueError, match="Unexpected attempt"):
        audit(d, digest)


def test_audit_rejects_tampered_reservation(tmp_path):
    import sqlite3
    from contextlib import closing
    from vsai.learning.report_audit import audit
    d = tmp_path / "pilot"
    digest = rc.prepare(d)
    rc.run(d, digest, mock=httpx.MockTransport(reply))
    assert audit(d, digest)["arms"]["model"]["paired_exact"] == [3, 8]
    with closing(sqlite3.connect(rc.budget(d).ledger)) as db, db:
        db.execute("UPDATE summary_calls SET reserved_micro = 0 WHERE id = 2")
    with pytest.raises(ValueError, match="Reservation mismatch"):
        audit(d, digest)
