"""Synthetic M1 serialization controls. No browser, model or historical run required."""
import json
from urllib.parse import unquote

import pytest

from vsai.web.observation_model import (
    NormalizedObservationBundle,
    audit_observation_bundle_protection,
)

pytestmark = pytest.mark.fast

# The sentinel is deliberately ordinary text. The expected result does not
# depend on the production scanner recognizing its own redaction patterns.
PRIVATE = [
    ("Authorization", "Bearer sample-private"),
    ("Cookie", "theme=sample-private"),
    ("X-API-Key", "sample-private"),
    ("Referer", "https://example.test/view?token=sample-private"),
    ("Location", "/view?api-key=sample-private"),
    ("Content-Location", "/view?session=sample-private"),
    ("Referer", "https://example.test/view#sample-private"),
    ("Location", "/view?email=sample-private%40example.test"),
    ("X-Note", "sample-private@example.test"),
    ("X-Note", "password=sample-private"),
]
PUBLIC = [
    ("Accept", "application/json"),
    ("Content-Type", "text/plain"),
    ("Content-Language", "ko"),
    ("X-Request-Id", "synthetic-42"),
    ("X-Note", "page 42"),
    ("Referer", "https://example.test/view?page=3"),
    ("Location", "/view?sort=asc"),
    ("Content-Location", "/docs/guide"),
    ("Cache-Control", "no-store"),
    ("X-Frame-Options", "DENY"),
]


def legacy_record(name, value):
    # Minimal old-format input, intentionally missing optional newer fields.
    return {
        "bundle_id": "synthetic-check",
        "target_app_id": "example",
        "collector_kind": "har_archive",
        "collected_at_utc": "2026-01-01T00:00:00Z",
        "network_events": [{
            "event_id": "event-1",
            "collector_kind": "har_archive",
            "request": {
                "method": "GET", "raw_url": "/view", "canonical_path": "/view",
                "redacted_headers": [[name, value]],
            },
            "response": {
                "first_status_code": 200, "final_status_code": 200,
                "final_url": "/view", "security_headers": [[name, value]],
            },
        }],
    }


@pytest.mark.parametrize(
    "name,value,private",
    [(k, v, True) for k, v in PRIVATE] + [(k, v, False) for k, v in PUBLIC],
)
def test_header_serialization(name, value, private):
    original = legacy_record(name, value)
    bundle = NormalizedObservationBundle.model_validate_json(json.dumps(original))
    saved = bundle.model_dump_json()
    event = bundle.network_events[0]
    if private:
        assert "sample-private" not in unquote(saved)
    for headers in (event.request.redacted_headers, event.response.security_headers):
        stored = dict(headers)[name.lower()]
        if not private:
            assert stored == value
    assert audit_observation_bundle_protection(bundle)["passed"]
    assert NormalizedObservationBundle.model_validate_json(saved) == bundle


@pytest.mark.parametrize("value", ["https://[broken", "/view?" + "x" * 300])
def test_unusable_url_header_is_not_retained(value):
    bundle = NormalizedObservationBundle.model_validate(legacy_record("Location", value))
    event = bundle.network_events[0]
    assert event.request.redacted_headers == (("location", "[REDACTED]"),)
    assert event.response.security_headers == event.request.redacted_headers
    assert NormalizedObservationBundle.model_validate_json(bundle.model_dump_json()) == bundle


@pytest.mark.parametrize("field", ["event_id", "tls_protocol", "collected_at_utc", "method"])
def test_metadata_masks_inline_private_data_and_preserves_legacy_values(field):
    raw = legacy_record("Accept", "application/json")
    event = raw["network_events"][0]
    event["tls_protocol"] = "TLSv1.3"
    destination = {"collected_at_utc": raw, "method": event["request"]}.get(field, event)
    baseline = NormalizedObservationBundle.model_validate(raw)
    saved = baseline.model_dump(mode="json")
    stored = saved["network_events"][0]
    assert saved["collected_at_utc"] == raw["collected_at_utc"]
    assert stored["event_id"] == "event-1"
    assert stored["request"]["method"] == "GET"
    assert stored["tls_protocol"] == "TLSv1.3"
    destination[field] = "sample-private@example.test"
    bundle = NormalizedObservationBundle.model_validate(raw)
    assert "sample-private" not in bundle.model_dump_json()
    assert audit_observation_bundle_protection(bundle)["passed"]
    assert NormalizedObservationBundle.model_validate_json(bundle.model_dump_json()) == bundle
