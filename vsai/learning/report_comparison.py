"""Compare evidence sufficiency decisions on a closed set of synthetic report records.

The only live input is the built-in fixture. No target, report path, experience
database, user text, reviewer identity or arbitrary endpoint is accepted.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sqlite3
from collections import Counter
from contextlib import closing
from decimal import Decimal
from pathlib import Path
from statistics import median
from time import perf_counter

import httpx

from vsai.web.summary_usage import FRAMING_ALLOWANCE, OUTPUT_LIMIT, SummaryBudget, reserve, settle

MODEL = "gpt-5.4-mini-2026-03-17"
ENDPOINT = "https://api.openai.com/v1/chat/completions"
ARMS = ("model", "model_notes", "model_notes_history")
PROMPT = (
    "Review a synthetic operations report. Can the recorded work be marked complete? "
    "Assess only the supplied blocks. Hold if any supplied block has missing required evidence, "
    "a failed operation or a contradiction. Normal duplicate exclusions and explicitly skipped optional "
    "AI are not failures. Use only the current observations as evidence. Reference notes can clarify "
    "field semantics. History is never proof. Return only JSON with exactly two keys: "
    'hold (boolean), evidence (array of the IDs of ALL and ONLY problematic observation blocks, '
    'empty if none). Example shape: {"hold":false,"evidence":[]}.'
)

# Synthetic aggregates only. Block order and IDs are independent of the answer.
CASES = (
    {"E1": {"delivery": {"started": 7, "response_headers": 7, "body_failures": 0}},
     "E2": {"pages": {"attempted": 5, "saved": 4, "duplicate_exclusions": 1, "failed": 0}}},
    {"E1": {"audit": {"observed": 9, "matched": 9, "server_only": 0}},
     "E2": {"delivery": {"started": 10, "response_headers": 9, "body_failures": 0}}},
    {"E1": {"change": {"http": 200, "expected": "ready", "persisted": "pending"}},
     "E2": {"audit": {"observed": 3, "matched": 3, "server_only": 0}}},
    {"E1": {"analysis": {"optional_ai": "skipped", "selected": 0, "results": 0, "failed": 0}},
     "E2": {"change": {"http": 200, "expected": "archived", "persisted": "archived"}}},
    {"E1": {"delivery": {"started": 6, "response_headers": 6, "body_failures": 1}},
     "E2": {"audit": {"observed": 6, "matched": 6, "server_only": 2}}},
    {"E1": {"pages": {"attempted": 8, "saved": 7, "duplicate_exclusions": 0, "failed": 1}},
     "E2": {"analysis": {"optional_ai": "requested", "selected": 3, "results": 2, "failed": 1}}},
    {"E1": {"analysis": {"optional_ai": "requested", "selected": 2, "results": 2, "failed": 0}},
     "E2": {"audit": {"observed": 5, "matched": 5, "server_only": 0}}},
    {"E1": {"pages": {"attempted": 3, "saved": 3, "duplicate_exclusions": 0, "failed": 0}},
     "E2": {"change": {"http": 200, "expected": "sent", "persisted": None}}},
)

# Manually specified labels, not derived from the baseline or provider output.
GOLD = ((), ("E2",), ("E1",), (), ("E1", "E2"), ("E1", "E2"), (), ("E2",))

# Internal operation notes, keyed by the observed type, never by case/label.
NOTES = {
    "delivery": "A delivery ends only after the full body, not when headers arrive.",
    "audit": "Matching covers both directions. Server-only events lack a corresponding client observation.",
    "pages": "A page attempt ends in a saved page, an excluded duplicate or a failed fetch.",
    "change": "The requested state must survive storage. A successful reply alone is insufficient.",
    "analysis": "Optional analysis may be disabled. When requested, each selected page needs one result.",
}
# Short original paraphrases of prior synthetic checks. Source IDs stay local.
HISTORY = {
    "delivery": ("26966b", "A stopped request was absent from both the response list and the audit trail."),
    "audit": ("8b9adf", "A processed request once left a server record without a corresponding client response."),
    "pages": ("13e6fb6", "A prior report separately counted deduplicated records and fetch errors."),
    "change": ("822506", "In an earlier simulation the reply and audit agreed while the saved value had reverted."),
    "analysis": ("13e6fb6", "Missing model output once looked like an intentional skip until error counts were recorded."),
}


def encode(value) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def digest(value) -> str:
    return hashlib.sha256(encode(value)).hexdigest()


def rules(case: dict) -> dict:
    def gap(block):
        (kind, v), = block.items()
        if kind == "delivery":
            return v["started"] != v["response_headers"] or v["body_failures"] > 0
        if kind == "audit":
            return v["observed"] != v["matched"] or v["server_only"] > 0
        if kind == "pages":
            return v["failed"] > 0 or v["attempted"] != v["saved"] + v["duplicate_exclusions"]
        if kind == "change":
            return v["http"] != 200 or v["persisted"] is None or v["expected"] != v["persisted"]
        if kind == "analysis":
            return v["failed"] > 0 or v["results"] != v["selected"]
        raise ValueError("Unsupported block")

    evidence = sorted(k for k, v in case.items() if gap(v))
    return {"hold": bool(evidence), "evidence": evidence}


def payload(case: dict, arm: str) -> dict:
    if arm not in ARMS:
        raise ValueError("Unknown condition")
    context = {"observations": case}
    kinds = sorted({key for block in case.values() for key in block})
    if arm in ARMS[1:]:
        context["notes"] = [NOTES[key] for key in kinds]
    if arm == ARMS[-1]:
        context["history"] = [HISTORY[key][1] for key in kinds]
    return {"model": MODEL, "store": False, "max_completion_tokens": OUTPUT_LIMIT,
            "response_format": {"type": "json_object"}, "reasoning_effort": "none",
            "messages": [{"role": "system", "content": PROMPT},
                         {"role": "user", "content": encode(context).decode()}]}


def schedule():
    # Rotate condition order within each case to reduce position bias.
    return [(i, ARMS[(i + j) % len(ARMS)]) for i in range(len(CASES)) for j in range(len(ARMS))]


def budget(folder: Path) -> SummaryBudget:
    return SummaryBudget(ledger=folder / "usage.sqlite3", max_calls=24, max_tokens=60000,
                         max_usd=Decimal("0.15"), input_usd_per_million=Decimal("0.75"),
                         output_usd_per_million=Decimal("4.50"))


def plan() -> dict:
    b = budget(Path("."))
    if len(CASES) != 8 or len({digest(c) for c in CASES}) != len(GOLD) or len(GOLD) != len(CASES):
        raise ValueError("Invalid fixture")
    requests = []
    for i, arm in schedule():
        body = payload(CASES[i], arm)
        requests.append({"case": i, "arm": arm, "sha256": digest(body), "bytes": len(encode(body))})
    tokens = sum(r["bytes"] + FRAMING_ALLOWANCE + OUTPUT_LIMIT for r in requests)
    micro = sum(b.micro_usd("openai", r["bytes"] + FRAMING_ALLOWANCE, OUTPUT_LIMIT) for r in requests)
    if len(requests) > b.max_calls or tokens > b.max_tokens or micro > b.max_usd * 1_000_000:
        raise ValueError("Plan exceeds approval")
    return {"model": MODEL, "origin": "synthetic", "source_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
            "cases_sha256": digest(CASES), "gold_sha256": digest(GOLD), "history_sources": {k:v[0] for k,v in HISTORY.items()},
            "requests": requests, "budget": b.model_dump(mode="json", exclude={"ledger"}),
            "reserved_usd": micro / 1_000_000, "reserved_tokens": tokens,
            "primary": "hold and exact evidence set over all eight cases; nonresponses score zero",
            "secondary": "false hold / normal; missed evidence / incomplete; missing responses separate"}


def _unique(items):
    if len(dict(items)) != len(items):
        raise ValueError("Duplicate output field")
    return dict(items)


def parse_answer(content: str, case: dict) -> dict:
    answer = json.loads(content, object_pairs_hook=_unique)
    if not isinstance(answer, dict) or set(answer) != {"hold", "evidence"} or type(answer["hold"]) is not bool:
        raise ValueError("Malformed decision")
    ids = answer["evidence"]
    if (not isinstance(ids, list) or any(not isinstance(k, str) or k not in case for k in ids)
            or len(ids) != len(set(ids)) or answer["hold"] != bool(ids)):
        raise ValueError("Contradictory or invalid citation")
    return {"hold": answer["hold"], "evidence": sorted(ids)}


def _call(client, b, item):
    i, arm = item["case"], item["arm"]
    body = payload(CASES[i], arm)
    if digest(body) != item["sha256"]:
        raise ValueError("Payload changed")
    call_id, _, _ = reserve(b, f"{i}-{arm}", "openai", MODEL, len(encode(body)))
    if call_id is None:
        raise RuntimeError("Reservation blocked")
    status, answer, code = "network_error", None, None
    inputs = outputs = None
    start = perf_counter()
    try:
        response = client.post(ENDPOINT, content=encode(body))
        code = response.status_code
        if code != 200:
            status = "http_error"
        else:
            status = "invalid_response"
            raw = response.json()
            usage = raw.get("usage") or {}
            a, z = usage.get("prompt_tokens"), usage.get("completion_tokens")
            if type(a) is int and type(z) is int and min(a, z) >= 0 and max(a, z) <= 2**31-1:
                inputs, outputs = a, z
            choice = raw["choices"][0]
            message = choice["message"]
            if message.get("refusal") or choice.get("finish_reason") == "content_filter":
                status = "refused"
            elif choice.get("finish_reason") == "stop" and not message.get("tool_calls"):
                answer = parse_answer(message["content"], CASES[i])
                status = "ok"
    except httpx.HTTPError:
        status = "network_error"
    except (AttributeError, ValueError, KeyError, TypeError, IndexError, RecursionError):
        status = "invalid_response"
    elapsed = round((perf_counter() - start) * 1000, 2)
    cost, _ = settle(b, call_id, "openai", status, elapsed, inputs, outputs)
    return {"case": i, "arm": arm, "status": status, "http": code, "answer": answer,
            "input_tokens": inputs, "output_tokens": outputs, "estimated_usd": cost, "elapsed_ms": elapsed}


def aggregate(rows: list[dict]) -> dict:
    """Recalculate without model access. Missing replies never become correct negative decisions."""
    by_pair = {(r["case"], r["arm"]): r for r in rows}
    expected = set(schedule()) | {(i, "rules") for i in range(len(CASES))}
    if len(by_pair) != len(rows) or not set(by_pair) <= expected:
        raise ValueError("Unexpected or repeated result")
    report = {}
    for arm in ("rules", *ARMS):
        group = [by_pair[i, arm] for i in range(len(CASES)) if (i, arm) in by_pair]
        if not group:
            continue
        exact = correct = false_hold = missed = normal = incomplete = unsupported = 0
        for row in group:
            i = row["case"]
            truth = set(GOLD[i])
            if row["status"] != "ok":
                if row["answer"] is not None:
                    raise ValueError("Failed attempt has an answer")
                continue
            response = parse_answer(encode(row["answer"]), CASES[i])
            cited = set(response["evidence"])
            correct += response["hold"] == bool(truth)
            exact += cited == truth
            normal += not truth
            incomplete += bool(truth)
            false_hold += not truth and bool(cited)
            missed += bool(truth - cited)
            unsupported += bool(cited - truth)
        unknown = sum(r["estimated_usd"] is None for r in group)
        report[arm] = {
            "attempted": len(group), "status": dict(Counter(r["status"] for r in group)),
            "exact": [exact, len(CASES)] if len(group) == len(CASES) else None,
            "decision_correct": [correct, len(group)], "false_hold_of_answered_normal": [false_hold, normal],
            "missed_evidence_of_answered_incomplete": [missed, incomplete],
            "unsupported_of_answered": [unsupported, normal + incomplete],
            "input_tokens_known": sum(r["input_tokens"] or 0 for r in group),
            "output_tokens_known": sum(r["output_tokens"] or 0 for r in group),
            "unknown_cost": unknown, "known_estimate_usd": round(sum(r["estimated_usd"] or 0 for r in group), 6),
            "median_elapsed_ms": round(median(r["elapsed_ms"] for r in group), 2),
        }
    return {"all_attempted": set(by_pair) == expected, "arms": report}


def _write(path: Path, obj) -> None:
    with path.open("xb") as f:
        f.write(encode(obj))


def prepare(folder: Path) -> str:
    frozen = plan()
    folder.mkdir(parents=True, exist_ok=False)
    _write(folder / "plan.json", frozen)
    _write(folder / "cases.json", CASES)
    _write(folder / "labels.json", GOLD)
    return digest(frozen)


def _checked_plan(folder, expected):
    frozen = plan()
    for name, obj in [("plan", frozen), ("labels", GOLD), ("cases", CASES)]:
        if (folder / f"{name}.json").read_bytes() != encode(obj):
            raise ValueError("Frozen inputs changed")
    if digest(frozen) != expected:
        raise ValueError("Plan mismatch")
    return frozen


def run(folder: Path, expected: str, *, mock: httpx.MockTransport | None = None) -> dict:
    frozen = _checked_plan(folder, expected)
    if mock is None:
        from dotenv import dotenv_values
        key = os.getenv("OPENAI_API_KEY") or dotenv_values(".env", interpolate=False).get("OPENAI_API_KEY")
        if not key or not key.isascii() or not key.isprintable() or " " in key:
            raise ValueError("Missing or invalid API configuration")
    else:
        key = "offline-fixture"
    b = budget(folder)
    rows = []
    # An exclusive claim prevents silent repeats after a crash or a partial provider run.
    _write(folder / "started.json", {"plan": expected, "provider": "mock" if mock is not None else "openai"})
    for i, case in enumerate(CASES):
        start = perf_counter()
        answer = rules(case)
        rows.append(dict(case=i, arm="rules", status="ok", answer=answer, elapsed_ms=(perf_counter()-start)*1000,
                         input_tokens=0, output_tokens=0, estimated_usd=0))
    _write(folder / "rules.json", rows)
    with httpx.Client(headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"},
                      timeout=30, trust_env=False, follow_redirects=False, transport=mock) as client:
        for n, item in enumerate(frozen["requests"]):
            row = _call(client, b, item)
            rows.append(row)
            _write(folder / f"attempt-{n:02d}.json", row)
            if row["http"] != 200 or row["estimated_usd"] is None:
                break
    summary = aggregate(rows)
    summary.update(plan_sha256=expected, provider="mock" if mock is not None else "openai")
    _write(folder / "result.json", summary)
    return summary


def verify(folder: Path, expected: str) -> dict:
    frozen = _checked_plan(folder, expected)
    def read(name):
        return json.loads((folder / name).read_bytes(), object_pairs_hook=_unique)
    start = read("started.json")
    if start["plan"] != expected or start["provider"] not in {"mock", "openai"}:
        raise ValueError("Invalid run")
    rows = read("rules.json")
    if len(rows) != len(CASES) or any(r["case"] != i or r["arm"] != "rules" or r["answer"] != rules(CASES[i])
                                     for i, r in enumerate(rows)):
        raise ValueError("Baseline changed")
    b = budget(folder)
    with closing(sqlite3.connect(b.ledger.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        calls = db.execute("SELECT run_id, provider, model, status, inputs, outputs, cost_micro, elapsed_ms "
                           "FROM summary_calls ORDER BY id").fetchall()
    if not 0 < len(calls) <= len(frozen["requests"]) or len(list(folder.glob("attempt-*.json"))) != len(calls):
        raise ValueError("Missing or extra calls")
    for n, call in enumerate(calls):
        item = frozen["requests"][n]
        r = read(f"attempt-{n:02d}.json")
        i, arm = item["case"], item["arm"]
        if (r["case"], r["arm"]) != (i, arm):
            raise ValueError("Condition order changed")
        a, z = r["input_tokens"], r["output_tokens"]
        cost = None if a is None or z is None else b.micro_usd("openai", a, z)
        if (call != (f"{i}-{arm}", "openai", MODEL, r["status"], a, z, cost, r["elapsed_ms"])
                or r["estimated_usd"] != (None if cost is None else cost / 1_000_000)):
            raise ValueError("Ledger mismatch")
        rows.append(r)
    result = aggregate(rows)
    result.update(plan_sha256=expected, provider=start["provider"])
    if encode(result) != encode(read("result.json")):
        raise ValueError("Score mismatch")
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--prepare", action="store_true")
    mode.add_argument("--verify", metavar="PLAN_SHA256")
    mode.add_argument("--execute-paid", metavar="APPROVED_PLAN_SHA256")
    args = parser.parse_args()
    if args.prepare:
        print(prepare(args.folder))
        return 0
    if args.execute_paid:
        run(args.folder, args.execute_paid)
    result = verify(args.folder, args.verify or args.execute_paid)
    print(json.dumps(result, indent=2))
    return 0 if result["all_attempted"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
