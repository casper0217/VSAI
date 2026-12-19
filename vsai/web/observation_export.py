"""Local privacy policy for normal-workflow artifacts. No model or network access."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from vsai.web.report_run import publish_artifacts
from vsai.web.observation_model import (
    NormalizedObservationBundle,
    SENSITIVE_HEADER_KEYS,
    audit_observation_bundle_protection,
    scan_serialized_text_for_unredacted_secrets_or_pii,
)

Group = tuple[list[NormalizedObservationBundle], dict[str, Any]]
_PRIVATE_KEYS = SENSITIVE_HEADER_KEYS | {
    "password", "passcode", "passwd", "secret", "api-key", "access-token",
    "refresh-token", "session-id", "private-key", "client-secret",
}


class ExportBlocked(ValueError):
    """Only constant reason codes reach logs. Never include offending values."""


def _check_fields(value: Any) -> None:
    # JSON quoting can hide a key/value pair from a plain-text pattern.
    if isinstance(value, dict):
        for key, item in value.items():
            if str(key).strip().lower().replace("_", "-") in _PRIVATE_KEYS:
                if item not in (None, "", "[REDACTED]"):
                    raise ExportBlocked("sensitive_field")
            _check_fields(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _check_fields(item)


def _check_text(text: str) -> None:
    for _ in range(3):
        if scan_serialized_text_for_unredacted_secrets_or_pii(text):
            raise ExportBlocked("sensitive_text")
        decoded = unquote(text)
        if decoded == text:
            return
        text = decoded
    raise ExportBlocked("encoding_depth_exceeded")


def _prepare(
    groups: dict[str | None, Group], manifest: dict, result: dict, report: str,
) -> dict[str, str]:
    # None denotes the original single-domain list format.
    if not groups or (None in groups and len(groups) != 1):
        raise ExportBlocked("invalid_groups")
    observations = {}
    correlations = {}
    for label, (bundles, audit) in groups.items():
        if not bundles or not isinstance(audit, dict) or audit.get("privacy_audit_passed") is not True:
            raise ExportBlocked("missing_or_failed_audit")
        if audit.get("privacy_audit_issues") != []:
            raise ExportBlocked("missing_or_inconsistent_audit")
        observations[label] = []
        for bundle in bundles:
            if not isinstance(bundle, NormalizedObservationBundle):
                raise ExportBlocked("invalid_bundle")
            if audit_observation_bundle_protection(bundle)["passed"] is not True:
                raise ExportBlocked("bundle_protection_failed")
            observations[label].append(bundle.model_dump(mode="json"))
        correlations[label] = audit

    # Prepare and check the exact output before opening any artifact. Publish
    # the manifest last so an interrupted write has no completion marker.
    documents = {
        "sanitized_observation_bundles.json": observations.get(None, observations),
        "sanitized_audit_correlation.json": correlations.get(None, correlations),
        "result.json": result,
        "manifest.json": manifest,
    }
    files = {"report.md": report}
    for name, payload in documents.items():
        _check_fields(payload)
        files[name] = json.dumps(payload, ensure_ascii=False, indent=2, allow_nan=False)
    for content in files.values():
        _check_text(content)
    return files


def write_protected_run(
    run_dir: Path, *, groups: dict[str | None, Group], manifest: dict, result: dict, report: str,
) -> None:
    """Release a complete set into a fresh local run directory or raise."""
    try:
        files = _prepare(groups, manifest, result, report)
    except ExportBlocked:
        raise
    except (ValueError, TypeError, AttributeError, RecursionError, KeyError):
        # Schema exceptions may contain raw input in their message.
        raise ExportBlocked("invalid_artifact") from None

    publish_artifacts(run_dir, files)
