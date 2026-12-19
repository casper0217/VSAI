"""Read-only state evidence for the three work-item changes in the normal workflow."""
from __future__ import annotations

import sqlite3
from contextlib import closing
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from vsai.web.observation_model import NormalizedObservationBundle


EXPECTED = {"private": "in_progress", "team": "done", "browser": "in_progress"}
LABELS = {"private": "개인 업무", "team": "팀 업무", "browser": "브라우저 업무"}
STATES = {"open", "in_progress", "done"}


def read_status(db_path: str, item_id: int) -> str | None:
    """A missing row is unknown. Never create an empty DB or look up a row by title."""
    uri = Path(db_path).resolve().as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True)) as db:
        row = db.execute("SELECT status FROM work_items WHERE item_id = ?", (item_id,)).fetchone()
    return row[0] if row and row[0] in STATES else None


def assess_updates(http: dict, browser: dict, bundles: list[NormalizedObservationBundle]) -> dict[str, str]:
    """Bind each expected change to one item, its successful response and persisted state."""
    ids = {"private": http["created_ids"]["alice_private"], "team": http["created_ids"]["alice_team"],
           "browser": browser["item_id"]}
    if any(type(i) is not int or i <= 0 for i in ids.values()) or len(set(ids.values())) != len(ids):
        raise ValueError("Invalid work item identities")
    trace = browser["status_trace"]
    outcomes = {}
    for key, expected in EXPECTED.items():
        collector = "playwright_cdp" if key == "browser" else "httpx_client"
        responses = sum(
            1 for bundle in bundles if bundle.collector_kind == collector
            for event in bundle.network_events
            if event.collector_kind == collector and event.same_origin
            and event.request.method == "PATCH"
            and event.request.canonical_path == f"/api/work-items/{ids[key]}"
            and event.response.final_status_code == 200
        )
        if key == "browser":
            initial = [trace[k] for k in ("after_create_ui", "after_create_sqlite",
                                          "unchanged_reload_ui", "unchanged_reload_sqlite")]
            updated = [trace[k] for k in ("after_update_ui", "after_update_sqlite",
                                          "after_update_reload_ui", "after_update_reload_sqlite",
                                          "before_reset_sqlite")]
        else:
            states = http["update_states"][key]
            initial = [states["before"]]
            updated = [states["after"], states["before_reset"]]
        if any(v is not None and v not in STATES for v in initial + updated):
            raise ValueError("Unknown work item status")
        if responses != 1 or None in initial + updated:
            outcomes[key] = "unverified"
        elif all(v == "open" for v in initial) and all(v == expected for v in updated):
            outcomes[key] = "matched"
        else:
            outcomes[key] = "mismatch"
    return outcomes


def update_failures(outcomes: dict[str, str]) -> list[str]:
    return [f"work_item_status_{reason}" for reason in ("mismatch", "unverified")
            if reason in outcomes.values()]
