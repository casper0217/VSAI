"""Local accounting for completed-record summaries, shared across CLI invocations."""
from __future__ import annotations

import os
import sqlite3
from contextlib import closing
from decimal import Decimal, ROUND_CEILING
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field, model_validator

from vsai.web.report_run import utc_now

OUTPUT_LIMIT = 512
# Estimate framing overhead in addition to one token per input byte.
FRAMING_ALLOWANCE = 128
MICRO = 1_000_000


class SummaryBudget(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)
    ledger: Path = Path("logs/summary_usage.sqlite3")
    max_calls: int | None = Field(default=None, ge=0)
    max_tokens: int | None = Field(default=None, ge=0)
    max_usd: Decimal | None = Field(default=None, ge=0, decimal_places=6, max_digits=15)
    input_usd_per_million: Decimal | None = Field(default=None, gt=0, decimal_places=6, max_digits=12)
    output_usd_per_million: Decimal | None = Field(default=None, gt=0, decimal_places=6, max_digits=12)

    @model_validator(mode="after")
    def paired_rates(self) -> SummaryBudget:
        if str(self.ledger) == ":memory:":
            raise ValueError("Usage accounting requires a persistent ledger")
        if (self.input_usd_per_million is None) != (self.output_usd_per_million is None):
            raise ValueError("Both input and output rates must be set")
        return self

    @classmethod
    def from_env(cls) -> SummaryBudget:
        values = {}
        for name in cls.model_fields:
            key = "VSAI_SUMMARY_" + name.upper()
            if key in os.environ:
                values[name] = os.environ[key]
        return cls(**values)

    def micro_usd(self, provider: str, inputs: int, outputs: int) -> int | None:
        if provider == "local":
            return 0
        if self.input_usd_per_million is None or self.output_usd_per_million is None:
            return None
        raw = inputs * self.input_usd_per_million + outputs * self.output_usd_per_million
        return int(raw.to_integral_value(rounding=ROUND_CEILING))


class UsageTotals(BaseModel):
    calls: int
    known_input_tokens: int
    known_output_tokens: int
    unreported_calls: int
    known_estimated_usd: float
    unpriced_calls: int


def _totals(db: sqlite3.Connection) -> UsageTotals:
    calls, inputs, outputs, incomplete, cost, unknown = db.execute("""
        SELECT count(*), coalesce(sum(inputs),0), coalesce(sum(outputs),0),
               count(*) FILTER (WHERE inputs IS NULL OR outputs IS NULL),
               coalesce(sum(cost_micro),0), count(*) FILTER (WHERE cost_micro IS NULL)
        FROM summary_calls
    """).fetchone()
    return UsageTotals(calls=calls, known_input_tokens=inputs, known_output_tokens=outputs,
                       unreported_calls=incomplete, known_estimated_usd=cost / MICRO,
                       unpriced_calls=unknown)


def reserve(budget: SummaryBudget, run_id: str, provider: str, model: str,
            input_bytes: int) -> tuple[int | None, str | None, UsageTotals]:
    """Commit a reservation before HTTP so concurrent callers see the same limits."""
    inputs = input_bytes + FRAMING_ALLOWANCE
    cost = budget.micro_usd(provider, inputs, OUTPUT_LIMIT)
    budget.ledger.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(budget.ledger)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("""CREATE TABLE IF NOT EXISTS summary_calls (
            id INTEGER PRIMARY KEY, run_id TEXT, provider TEXT, model TEXT,
            started_utc TEXT, status TEXT, elapsed_ms REAL,
            inputs INTEGER, outputs INTEGER, cost_micro INTEGER,
            reserved_tokens INTEGER, reserved_micro INTEGER
        )""")
        totals = _totals(db)
        tokens, spent, unknown_prices = db.execute("""
            SELECT coalesce(sum(reserved_tokens),0), coalesce(sum(reserved_micro),0),
                   count(*) - count(reserved_micro) FROM summary_calls
        """).fetchone()
        if budget.max_calls is not None and totals.calls >= budget.max_calls:
            return None, "calls", totals
        if budget.max_tokens is not None and tokens + inputs + OUTPUT_LIMIT > budget.max_tokens:
            return None, "tokens", totals
        if budget.max_usd is not None and provider == "openai":
            if cost is None or unknown_prices:
                return None, "unknown_price", totals
            if spent + cost > budget.max_usd * MICRO:
                return None, "usd", totals
        cursor = db.execute("""
            INSERT INTO summary_calls
                (run_id, provider, model, started_utc, status, reserved_tokens, reserved_micro)
            VALUES (?, ?, ?, ?, 'pending', ?, ?)
        """, (run_id, provider, model, utc_now(), inputs + OUTPUT_LIMIT, cost))
        return cursor.lastrowid, None, totals


def settle(budget: SummaryBudget, call_id: int, provider: str, status: str,
           elapsed_ms: float, inputs: int | None, outputs: int | None) -> tuple[float | None, UsageTotals]:
    """Keep reservations when usage is missing, including on timeout or refusal."""
    tokens = cost = None
    if inputs is not None and outputs is not None:
        tokens = inputs + outputs
        cost = budget.micro_usd(provider, inputs, outputs)
    elif provider == "local":
        cost = 0
    with closing(sqlite3.connect(budget.ledger)) as db, db:
        updated = db.execute("""
            UPDATE summary_calls SET status=?, elapsed_ms=?, inputs=?, outputs=?, cost_micro=?,
                reserved_tokens=coalesce(?, reserved_tokens), reserved_micro=coalesce(?, reserved_micro)
            WHERE id=? AND status='pending'
        """, (status, elapsed_ms, inputs, outputs, cost, tokens, cost, call_id))
        if updated.rowcount != 1:
            raise RuntimeError("Missing summary reservation")
        return (cost / MICRO if cost is not None else None), _totals(db)
