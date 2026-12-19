"""Independent state-transition checks for the local normal workflow."""
import sqlite3
from contextlib import closing

import pytest

from vsai.arena.environments.stack_a.workflow_status import assess_updates, read_status, update_failures
from vsai.web.observation_model import (
    NormalizedHttpRequest, NormalizedHttpResponse, NormalizedNetworkEvent, NormalizedObservationBundle,
)

pytestmark = pytest.mark.fast


def event(item, collector="httpx_client", status=200, same_origin=True):
    path = f"/api/work-items/{item}"
    url = "http://127.0.0.1" + path
    return NormalizedNetworkEvent(
        event_id=f"{item}-{status}", collector_kind=collector, same_origin=same_origin,
        request=NormalizedHttpRequest(method="PATCH", raw_url=url, canonical_path=path),
        response=NormalizedHttpResponse(first_status_code=status, final_status_code=status, final_url=url),
    )


def bundle(kind, *events):
    return NormalizedObservationBundle(
        bundle_id=kind, target_app_id="synthetic", collector_kind=kind,
        collected_at_utc="2026-12-19T09:00:00Z", network_events=events,
    )


@pytest.fixture
def inputs():
    http = {
        "created_ids": {"alice_private": 17, "alice_team": 23},
        "update_states": {
            "private": {"before": "open", "after": "in_progress", "before_reset": "in_progress"},
            "team": {"before": "open", "after": "done", "before_reset": "done"},
        },
    }
    ui = {"item_id": 45, "status_trace": {
        "after_create_ui": "open", "after_create_sqlite": "open",
        "unchanged_reload_ui": "open", "unchanged_reload_sqlite": "open",
        "after_update_ui": "in_progress", "after_update_sqlite": "in_progress",
        "after_update_reload_ui": "in_progress", "after_update_reload_sqlite": "in_progress",
        "before_reset_sqlite": "in_progress",
    }}
    return http, ui, [
        bundle("httpx_client", event(17), event(23), event(23, status=403)),
        bundle("playwright_cdp", event(45, "playwright_cdp")),
    ]


def test_successful_changes_are_distinct_from_rejected_attempts(inputs):
    assert assess_updates(*inputs) == dict.fromkeys(("private", "team", "browser"), "matched")


@pytest.mark.parametrize("phase", ["before", "after", "before_reset"])
def test_one_wrong_observation_is_enough(inputs, phase):
    http, ui, _ = inputs
    http["update_states"]["team"][phase] = "in_progress"
    ui["status_trace"]["after_update_reload_ui"] = None
    results = assess_updates(*inputs)
    assert results == {"private": "matched", "team": "mismatch", "browser": "unverified"}
    assert update_failures(results) == ["work_item_status_mismatch", "work_item_status_unverified"]


@pytest.mark.parametrize("phase", ["unchanged_reload_ui", "after_update_ui", "after_update_sqlite",
                                    "after_update_reload_ui", "after_update_reload_sqlite", "before_reset_sqlite"])
def test_browser_must_agree_through_reload_and_reset(inputs, phase):
    inputs[1]["status_trace"][phase] = "done"
    assert assess_updates(*inputs)["browser"] == "mismatch"


@pytest.mark.parametrize("events", [
    (), (event(99),), (event(17), event(17)), (event(17, same_origin=False),), (event(17, status=403),),
    (event(17, "playwright_cdp"),),
])
def test_no_unique_successful_response_for_this_item(inputs, events):
    inputs[2][0] = bundle("httpx_client", event(23), *events)
    assert assess_updates(*inputs)["private"] == "unverified"


def test_response_from_other_collector_cannot_confirm_browser_change(inputs):
    inputs[2][1] = bundle("httpx_client", event(45))
    assert assess_updates(*inputs)["browser"] == "unverified"


@pytest.mark.parametrize("item_id", [True, 0, 17, "45"])
def test_reject_invalid_or_duplicate_item_id(inputs, item_id):
    inputs[1]["item_id"] = item_id
    with pytest.raises(ValueError, match="identities"):
        assess_updates(*inputs)


def test_read_only_lookup_by_id_never_creates_database(tmp_path):
    path = str(tmp_path / "lab #1.sqlite3")
    with pytest.raises(sqlite3.OperationalError):
        read_status(path, 3)
    assert not list(tmp_path.iterdir())
    with closing(sqlite3.connect(path)) as db:
        db.execute("CREATE TABLE work_items(item_id INTEGER PRIMARY KEY, title TEXT, status TEXT)")
        db.executemany("INSERT INTO work_items VALUES (?, 'same', ?)", [(3, "open"), (7, "done"), (9, "?")])
        db.commit()
    assert [read_status(path, i) for i in (3, 7, 9, 10)] == ["open", "done", None, None]
