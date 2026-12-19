"""Browser health telemetry for ordinary application QA."""
import hashlib
import json

import pytest
from pydantic import ValidationError

from vsai.arena.environments.stack_a.common_runtime import format_browser_health
from vsai.web.collectors import PlaywrightObservationCollector, _BrowserHealthCounter
from vsai.web.observation_model import (
    BrowserHealthCounts, NormalizedObservationBundle, audit_observation_bundle_protection,
)


@pytest.mark.fast
def test_count_types_without_reading_or_retaining_content():
    class Event:
        def __init__(self, kind):
            self.type = kind

        def __getattr__(self, name):
            raise AssertionError("unexpected console content access")

        def __str__(self):
            raise AssertionError("exception text accessed")

    health = _BrowserHealthCounter()
    before = health.snapshot()
    for kind in ("error", "log", "warning", "debug", "warning", "unknown"):
        health.on_console(Event(kind))
    health.on_page_error(Event("ignored"))
    after = health.snapshot()
    assert before == _BrowserHealthCounter().snapshot()
    assert format_browser_health(before.model_dump()) == "경고 0 · 오류 0 · 미처리 예외 0"
    assert format_browser_health(after.model_dump()) == "경고 2 · 오류 1 · 미처리 예외 1"
    assert format_browser_health(None) == "미측정"
    with pytest.raises(ValidationError):
        after.console_errors = 0


@pytest.mark.fast
@pytest.mark.parametrize("invalid", [
    {"console_errors": -1}, {"console_warnings": True}, {"uncaught_page_errors": "1"},
    {"message": "never keep this"}, {"console_errors": 1.5},
])
def test_counts_reject_extra_fields_and_coercion(invalid):
    values = _BrowserHealthCounter().snapshot().model_dump()
    with pytest.raises(ValidationError):
        BrowserHealthCounts.model_validate({**values, **invalid})


@pytest.mark.fast
def test_missing_counts_preserve_old_json_and_are_distinct_from_measured_zero():
    legacy = {
        "bundle_id": "old", "target_app_id": "sample", "target_app_version": "UNKNOWN",
        "collector_kind": "playwright_cdp", "collected_at_utc": "2026-12-18T00:00:00Z",
        "evidence_layer": "OBSERVED_FACT", "can_confirm_finding_alone": False,
        "network_events": [], "application_states": [], "unmeasured_cost_notes": [],
    }
    old = NormalizedObservationBundle.model_validate(legacy)
    assert old.browser_health is None
    assert json.loads(old.model_dump_json()) == legacy
    assert old.compute_bundle_sha256() == hashlib.sha256(json.dumps(legacy, sort_keys=True).encode()).hexdigest()
    new = NormalizedObservationBundle(**legacy, browser_health=_BrowserHealthCounter().snapshot())
    assert new.compute_bundle_sha256() != old.compute_bundle_sha256()
    assert NormalizedObservationBundle.model_validate_json(new.model_dump_json()) == new
    assert audit_observation_bundle_protection(new)["passed"]


def test_chromium_health_uses_only_local_inline_page():
    def workflow(page, _entry, _snapshot):
        page.context.set_offline(True)
        page.set_content("""<script>
            console.log('sample-private');
            console.warn('sample-private');
            console.warn('sample-private');
            console.error('sample-private');
            throw new Error('sample-private');
        </script>""")

    bundle = PlaywrightObservationCollector(workflow_fn=workflow).collect(
        target_app_id="local", actor_role_id="anonymous", entry_url="about:blank",
    )
    assert bundle.browser_health == BrowserHealthCounts(
        console_warnings=2, console_errors=1, uncaught_page_errors=1,
    )
    assert "sample-private" not in bundle.model_dump_json()
    assert not bundle.network_events
    assert audit_observation_bundle_protection(bundle)["passed"]
