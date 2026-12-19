"""Storage minimization in the normal-workflow collector."""
import json

import pytest
from pydantic import ValidationError

from vsai.web.collectors import PlaywrightObservationCollector
from vsai.web.observation_model import (
    BrowserStorageCounts,
    NormalizedApplicationState,
    NormalizedObservationBundle,
    audit_observation_bundle_protection,
)


@pytest.mark.fast
@pytest.mark.parametrize("invalid", [
    {"local": -1}, {"session": True}, {"local": "2"}, {"keys": ["private"]}, {"value": "private"},
])
def test_storage_counts_reject_non_counts(invalid):
    with pytest.raises(ValidationError):
        BrowserStorageCounts.model_validate({"local": 0, "session": 0, **invalid})


@pytest.mark.fast
def test_new_storage_format_cannot_include_names_and_preserves_unknown():
    counts = BrowserStorageCounts(local=0, session=None)
    state = NormalizedApplicationState(route_path="/", storage_counts=counts)
    saved = json.loads(state.model_dump_json())
    assert saved["storage_counts"] == {"local": 0, "session": None}
    assert "local_storage_key_names" not in saved
    assert "session_storage_key_names" not in saved
    assert NormalizedApplicationState.model_validate(saved) == state
    for field in ("local_storage_key_names", "session_storage_key_names"):
        with pytest.raises(ValidationError):
            NormalizedApplicationState.model_validate({**saved, field: ["private"]})
    with pytest.raises(ValidationError):
        counts.local = 3


@pytest.mark.fast
def test_unmeasured_storage_omits_names_and_preserves_explicit_legacy_empty_lists():
    current = NormalizedApplicationState(route_path="/")
    saved = json.loads(current.model_dump_json())
    assert not any("storage" in field for field in saved)
    assert NormalizedApplicationState.model_validate(saved).model_dump(mode="json") == saved
    legacy = dict(saved, local_storage_key_names=[], session_storage_key_names=[])
    assert NormalizedApplicationState.model_validate(legacy).model_dump(mode="json") == legacy


@pytest.mark.fast
def test_legacy_storage_fields_preserve_existing_shape():
    state = NormalizedApplicationState(route_path="/", local_storage_key_names=("theme",))
    saved = json.loads(state.model_dump_json())
    assert "storage_counts" not in saved
    assert saved["local_storage_key_names"] == ["theme"]
    assert saved["session_storage_key_names"] == []
    assert NormalizedApplicationState.model_validate(saved) == state


def test_local_chromium_counts_only_and_handles_unavailable_storage():
    def workflow(page, entry, snapshot):
        page.context.set_offline(True)
        # about:blank has an opaque origin. No storage access is available.
        snapshot("blank", "unknown", "no storage")
        page.route("**/*", lambda route: route.fulfill(
            status=200, content_type="text/html", body="<title>Fixture</title>",
        ))
        page.goto(entry)
        snapshot("empty", "anonymous", "empty")
        page.evaluate("""() => {
            localStorage.setItem("sample-private-name", "sample-private-value");
            localStorage.setItem("another-private-name", "another-private-value");
            sessionStorage.setItem("session-private-name", "session-private-value");
        }""")
        snapshot("filled", "anonymous", "counts")
        page.evaluate("""() => {
            Object.defineProperty(window, 'localStorage', {
                get() { throw new DOMException("blocked", "SecurityError"); }
            });
        }""")
        snapshot("partial", "anonymous", "one store unavailable")

    bundle = PlaywrightObservationCollector(workflow_fn=workflow).collect(
        target_app_id="local", actor_role_id="anonymous", entry_url="http://127.0.0.1/",
    )
    serialized = bundle.model_dump_json()
    assert "private-name" not in serialized and "private-value" not in serialized
    assert "storage_key_names" not in serialized
    assert [s["storage_counts"] for s in json.loads(serialized)["application_states"]] == [
        {"local": None, "session": None}, {"local": 0, "session": 0},
        {"local": 2, "session": 1}, {"local": None, "session": 1},
    ]
    assert NormalizedObservationBundle.model_validate_json(serialized) == bundle
    assert audit_observation_bundle_protection(bundle)["passed"]
