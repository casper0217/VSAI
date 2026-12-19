"""Read-only reconciliation of a frozen report comparison, including interrupted calls."""
from __future__ import annotations

import argparse
import json
import math
import sqlite3
from contextlib import closing
from pathlib import Path

from vsai.learning import report_comparison as rc


def audit(folder: Path, expected: str) -> dict:
    frozen = rc._checked_plan(folder, expected)
    schedule = frozen["requests"]
    budget = rc.budget(folder)

    def read(name):
        return json.loads((folder / name).read_bytes(), object_pairs_hook=rc._unique)

    start = read("started.json")
    if start["plan"] != expected or start["provider"] not in {"mock", "openai"}:
        raise ValueError("Unknown run")
    def valid_time(value):
        return type(value) in (int, float) and math.isfinite(value) and value >= 0

    rows = read("rules.json")
    if len(rows) != len(rc.CASES):
        raise ValueError("Missing baseline")
    for i, r in enumerate(rows):
        baseline = dict(case=i, arm="rules", status="ok", answer=rc.rules(rc.CASES[i]),
                        elapsed_ms=r["elapsed_ms"], input_tokens=0, output_tokens=0, estimated_usd=0)
        if not valid_time(r["elapsed_ms"]) or rc.encode(r) != rc.encode(baseline):
            raise ValueError("Changed baseline")
    with closing(sqlite3.connect(budget.ledger.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        calls = db.execute("""SELECT id, run_id, provider, model, status, inputs, outputs,
                              cost_micro, elapsed_ms, reserved_tokens, reserved_micro
                              FROM summary_calls ORDER BY id""").fetchall()
    if not 0 < len(calls) <= len(schedule):
        raise ValueError("Unexpected reservation count")
    pending, files = [], set()
    for n, call in enumerate(calls):
        item = schedule[n]
        i, arm = item["case"], item["arm"]
        if call[:4] != (n + 1, f"{i}-{arm}", "openai", rc.MODEL):
            raise ValueError("Unexpected call order or model")
        status, a, z, cost, elapsed, tokens, micro = call[4:]
        if (a is None) != (z is None) or (a is not None and (
                type(a) is not int or type(z) is not int or min(a, z) < 0)):
            raise ValueError("Invalid usage")
        charged = None if a is None else budget.micro_usd("openai", a, z)
        x, y = (item["bytes"] + rc.FRAMING_ALLOWANCE, rc.OUTPUT_LIMIT) if a is None else (a, z)
        if (cost, tokens, micro) != (charged, x + y, budget.micro_usd("openai", x, y)):
            raise ValueError("Reservation mismatch")
        if status == "pending":
            if a is not None or elapsed is not None:
                raise ValueError("Inconsistent pending call")
            pending.append(n)
            continue
        name = f"attempt-{n:02d}.json"
        files.add(name)
        row = read(name)
        if (row["case"], row["arm"], row["status"], row["input_tokens"], row["output_tokens"],
            row["estimated_usd"], row["elapsed_ms"]) != (
                i, arm, status, a, z, None if cost is None else cost / 1_000_000, elapsed):
            raise ValueError("Ledger mismatch")
        if not valid_time(elapsed) or status not in {
                "ok", "refused", "invalid_response", "http_error", "network_error"} or (
                status in {"ok", "refused", "invalid_response"} and row["http"] != 200):
            raise ValueError("Unexpected response status")
        rows.append(row)
    if {p.name for p in folder.glob("attempt-*.json")} != files:
        raise ValueError("Unexpected attempt file")
    result = rc.aggregate(rows)
    result.update(plan_sha256=expected, provider=start["provider"])
    if (folder / "result.json").exists() and rc.encode(result) != rc.encode(read("result.json")):
        raise ValueError("Score mismatch")
    # Count reserved but unanswered requests against the original denominator.
    # Do not make up a provider response, a latency or an actual charge.
    answered = {(r["case"], r["arm"]): r["answer"] for r in rows if r["status"] == "ok"}
    common = [i for i in range(len(rc.CASES)) if all((i, arm) in answered for arm in rc.ARMS)]

    def correct(i, arm):
        answer = answered.get((i, arm))
        return answer is not None and set(answer["evidence"]) == set(rc.GOLD[i])
    for arm, stats in result["arms"].items():
        stats["pending_reservations"] = sum(schedule[n]["arm"] == arm for n in pending)
        stats["unknown_cost"] += stats["pending_reservations"]
        stats["recorded"] = stats.pop("attempted")
        stats["paired_exact"] = [sum(correct(i, arm) for i in common), len(common)]
        if len(calls) == len(schedule):
            stats["scheduled_exact"] = [sum(correct(i, arm) for i in range(len(rc.CASES))), len(rc.CASES)]
    result["all_records_present"] = result.pop("all_attempted")
    result.update(reservations=len(calls), pending_indices=pending, unstarted=len(schedule) - len(calls),
                  paired_indices=common, unknown_cost_calls=sum(c[7] is None for c in calls),
                  known_micro_usd=sum(c[7] or 0 for c in calls), reserved_micro_usd=sum(c[10] for c in calls),
                  reserved_tokens=sum(c[9] for c in calls))
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("plan_sha256")
    args = parser.parse_args()
    print(json.dumps(audit(args.folder, args.plan_sha256), indent=2))
