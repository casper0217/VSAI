"""Cross-check summary inputs against saved observations, without opening the source HAR or DB."""
from __future__ import annotations

import json
import re
from collections import Counter

from vsai.web import browser_coverage
from vsai.web.observation_model import (
    NormalizedObservationBundle, audit_observation_bundle_protection, redact_inline_secrets_and_pii,
)


class ReportEvidenceError(ValueError):
    """Safe for callers to distinguish from provider configuration errors."""


def _require(ok: bool) -> None:
    if not ok:
        raise ReportEvidenceError("Report evidence or count mismatch")


def _count(data: dict, key: str) -> int:
    n = data[key]
    _require(type(n) is int and n >= 0)
    return n


def _same(left, right) -> bool:
    # Python equality would silently accept true for 1 (and 1.0 for 1).
    return json.dumps(left, sort_keys=True, allow_nan=False) == json.dumps(right, sort_keys=True, allow_nan=False)


def _bundle(raw: dict, audit: dict) -> NormalizedObservationBundle:
    bundle = NormalizedObservationBundle.model_validate(raw)
    _require(_same(raw, bundle.model_dump(mode="json")))
    _require(audit["passed"] is True and _same(audit, audit_observation_bundle_protection(bundle)))
    return bundle


def har_completeness_grade(counts: dict) -> str:
    if not _count(counts, "parsed_events_count"):
        return "empty_or_unparsed"
    if _count(counts, "truncated_by_max_steps_count"):
        return "truncated_by_max_steps"
    if _count(counts, "skipped_malformed_entries_count") or _count(counts, "missing_status_count"):
        return "incomplete_malformed"
    if any(_count(counts, k) for k in ("missing_timestamp_count", "unknown_actor_events_count",
                                       "missing_request_id_count", "unknown_screen_events_count")):
        return "partial_with_unknowns"
    return "complete"


def verify_har(result: dict, manifest: dict | None, raw: dict) -> None:
    bundle = _bundle(raw, result["protection_audit"])
    facts = result["section_1_observed_facts"]
    events = bundle.network_events
    source = result["provenance"]
    sha = source["source_sha256"]
    _require(source["source_type"] == "har_offline_import" and source["replay_executed"] is False
             and _count(source, "network_calls_made") == 0)
    _require(re.fullmatch("[a-f0-9]{64}", sha) is not None)
    if manifest is not None:
        _require(sha == manifest["source_sha256"] and _count(manifest, "network_calls_made") == 0
                 and _count(manifest, "paid_api_calls") == 0)
    _require(facts["collector_kind"] == bundle.collector_kind == "har_archive"
             and facts["bundle_id"] == bundle.bundle_id and facts["target_app_id"] == bundle.target_app_id
             and facts["bundle_sha256"] == result["protection_audit"]["bundle_sha256"])
    _require(_count(facts, "total_network_events") == len(events))
    _require(_count(facts, "business_api_events_count") ==
             sum(e.request.canonical_path.startswith("/api/") for e in events))
    _require(_same(facts["status_code_distribution"], Counter(str(e.response.final_status_code) for e in events)))
    _require(_same(facts["observed_actor_distribution"], Counter(e.request.actor_role_id for e in events)))

    counts = result["completeness"]
    total = _count(counts, "total_raw_entries")
    processed = min(total, _count(counts, "max_steps_applied"))
    skipped = _count(counts, "skipped_malformed_entries_count")
    truncated = _count(counts, "truncated_by_max_steps_count")
    _require(_count(counts, "processed_entries_count") == processed == len(events) + skipped)
    _require(_count(counts, "parsed_events_count") == len(events) and truncated == total - processed)
    _require(_count(counts, "missing_request_id_count") ==
             sum(not (e.response.response_request_id or e.request.request_id) for e in events))
    _require(_count(counts, "missing_status_count") == sum(e.response.final_status_code == 0 for e in events))
    grade = har_completeness_grade(counts)
    _require(counts["completeness_grade"] == grade and counts["is_complete"] is (grade == "complete"))
    rows = counts["skipped_malformed_entries"]
    _require(isinstance(rows, list) and len(rows) == skipped)
    indices = {_count(row, "entry_index") for row in rows}
    _require(len(indices) == skipped and all(i < processed for i in indices))
    for key, value in (("source_sha256", sha), ("truncated_by_max_steps", truncated),
                       ("unknown_screen", _count(counts, "unknown_screen_events_count")),
                       ("missing_timestamps", _count(counts, "missing_timestamp_count")),
                       ("unknown_actor_events", _count(counts, "unknown_actor_events_count")),
                       ("skipped_malformed_entries", skipped)):
        notes = [v for v in bundle.unmeasured_cost_notes if v.startswith(key + "=")]
        optional = key in ("missing_timestamps", "unknown_actor_events", "skipped_malformed_entries")
        expected = [] if optional and not value else [f"{key}={value}"]
        _require(notes == expected)


def verify_local(result: dict, raw: list, audit: dict, manifest: dict, document: bytes) -> None:
    contract = result["data_contract_consistency"]
    _require(isinstance(raw, list) and _count(contract, "bundles_count") == len(raw) > 0)
    bundles = [_bundle(b, a) for b, a in zip(raw, contract["bundle_audits"], strict=True)]
    # This single-domain report contains at most one Chromium workflow.
    browser = [b for b in bundles if b.collector_kind == "playwright_cdp"]
    _require(len(browser) <= 1)
    health_snapshot = browser[0].browser_health if browser else None
    workflow = result.get("normal_business_completeness", {}).get("playwright_react_spa", {})
    _require(_same(workflow.get("browser_health"),
                   health_snapshot.model_dump(mode="json") if health_snapshot is not None else None))
    # Archived bundles may lack counts. Never infer an empty store from an old key list.
    snapshot_rows = browser_coverage.storage_snapshots(browser[0]) if browser else []
    current = ("browser_coverage" in manifest or "browser_coverage" in workflow
               or any(s.page_counts is not None for b in browser for s in b.application_states)
               or any(b.skipped_snapshots is not None or b.browser_health_unavailable for b in browser))
    if current or "application_states_count" in workflow or "storage_counts_by_snapshot" in workflow:
        _require(bool(browser) and _count(workflow, "application_states_count") == len(snapshot_rows))
    if current or "storage_counts_by_snapshot" in workflow or any(row is not None for row in snapshot_rows):
        _require(bool(browser) and _same(workflow["storage_counts_by_snapshot"], snapshot_rows))
    if current:
        schema = manifest.get("browser_coverage")
        _require(schema in (browser_coverage.FORMAT, browser_coverage.LEGACY_FORMAT))
        expected = browser_coverage.coverage(browser[0], legacy=schema == browser_coverage.LEGACY_FORMAT)
        _require(_same(workflow["browser_coverage"], expected))
        _require("browser_health" in workflow and browser[0].skipped_snapshots is not None)
        text = document.decode("utf-8").replace("\r\n", "\n")
        heading = browser_coverage.HEADING
        _require(text.count(heading) == 1)
        section = text.split(heading, 1)[1].split("\n### ", 1)[0]
        _require(heading + section.rstrip() == browser_coverage.markdown(workflow))
    _require(all(b.browser_api is None or b.collector_kind == "playwright_cdp" for b in bundles))
    attempts = browser[0].browser_api if browser else None
    _require(_same(workflow.get("browser_api"), attempts.model_dump() if attempts is not None else None))
    if attempts is not None:
        _require(attempts.responses == sum(
            e.same_origin and e.request.canonical_path.startswith("/api/")
            and e.request.canonical_path != "/api/health" for e in browser[0].network_events
        ))
    counts = audit["summary"]
    _require(audit["privacy_audit_passed"] is True and audit["privacy_audit_issues"] == [])
    _require(contract["all_bundles_protected"] is True and contract["audit_correlation_privacy_passed"] is True)
    _require(_same(contract["audit_correlation_summary"], counts))
    _require(counts["counting_policy"]["healthcheck_paths_excluded_from_business_id_diff"] == ["/api/health"])
    _require(_count(counts, "total_observed_events_count") == sum(len(b.network_events) for b in bundles))
    api = ((b, e) for b in bundles for e in b.network_events if e.request.canonical_path.startswith("/api/"))
    seen, matched = set(), set()
    fields = Counter()
    measured = "audit_event_match_passed" in result["verification_gate"]["gates"]
    field_keys = ("audit_fields_matched_count", "audit_fields_mismatch_count", "audit_fields_unverified_count")
    _require(all((key in counts) == measured for key in field_keys))
    business = missing = health = actor_mismatches = unknown_actors = 0
    business_5xx = browser_4xx = browser_5xx = 0
    for (bundle, event), row in zip(api, audit["sanitized_records"], strict=True):
        request, response = event.request, event.response
        rid = response.response_request_id or request.request_id
        _require(row["bundle_id"] == bundle.bundle_id and row["collector_kind"] == bundle.collector_kind
                 and row["event_id"] == event.event_id and row["method"] == request.method
                 and row["canonical_path"] == request.canonical_path and row["status_code"] == response.final_status_code
                 and row["observed_actor_role_id"] == request.actor_role_id
                 and row["request_id"] == (redact_inline_secrets_and_pii(rid) if rid else None))
        found = row["matched_in_sqlite_audit"]
        _require(type(found) is bool and found == (row["sqlite_audit_actor_role_id"] is not None))
        _require((row["record_kind"] == "healthcheck") == (request.canonical_path == "/api/health"))
        _require(("audit_fields_match" in row) == measured)
        if measured:
            match = row["audit_fields_match"]
            _require(match is None or type(match) is bool)
            if row["record_kind"] == "healthcheck" or not found:
                _require(match is None)
            elif not _count(counts, "sqlite_duplicate_request_id_count"):
                _require(match is not None)
            if row["record_kind"] != "healthcheck":
                fields[match] += 1
        if row["record_kind"] == "healthcheck":
            health += 1
            continue
        business += 1
        status_class = response.final_status_code // 100
        business_5xx += status_class == 5
        if bundle.collector_kind == "playwright_cdp":
            browser_4xx += status_class == 4
            browser_5xx += status_class == 5
        if found:
            same_actor = request.actor_role_id == row["sqlite_audit_actor_role_id"]
            _require(row["actor_matches_sqlite_audit"] is same_actor)
            actor_mismatches += not same_actor
            unknown_actors += request.actor_role_id == "UNKNOWN"
        else:
            _require(row["actor_matches_sqlite_audit"] is None)
        if not rid:
            _require(not found)
            missing += 1
        else:
            seen.add(rid)
            if found:
                matched.add(rid)
    for key, value in {
        "healthcheck_observed_events_count": health, "business_api_observed_events_count": business,
        "missing_request_id_count": missing, "unique_business_request_ids_count": len(seen),
        "matched_business_request_ids_count": len(matched), "unmatched_business_request_ids_count": len(seen - matched),
        "observed_duplicate_request_id_count": business - missing - len(seen),
        "total_actor_mismatch_count": actor_mismatches, "unknown_actor_business_events_count": unknown_actors,
    }.items():
        _require(_count(counts, key) == value)

    server_only = _count(counts, "sqlite_only_business_request_ids_count")
    _require(_count(counts, "sqlite_unique_business_request_ids_count") == len(matched) + server_only)
    _require(_count(counts, "observed_only_business_request_ids_count") == len(seen - matched))
    gate = result["verification_gate"]
    gates = gate["gates"]
    _require(isinstance(gates, dict) and all(type(v) is bool for v in gates.values()))
    _require({"required_business_checks_passed", "playwright_status_trace_non_empty",
              "observation_bundle_protection_passed", "audit_correlation_privacy_passed",
              "request_id_integrity_passed", "bidirectional_observation_completeness_passed",
              "request_id_no_duplicates_both_sides", "observed_actor_accuracy_passed",
              "reset_and_runtime_metadata_consistent"} <= gates.keys())
    _require(gates["request_id_integrity_passed"] is (bool(seen) and not missing and seen == matched))
    if server_only:
        _require(gates["bidirectional_observation_completeness_passed"] is False)
    if measured:
        for key, value in zip(field_keys, (True, False, None), strict=True):
            _require(_count(counts, key) == fields[value])
        event_passed = business > 0 and fields[True] == business
        _require(gates["audit_event_match_passed"] is event_passed)
        _require(("audit_event_mismatch_or_unverified" in gate["failed_gates"]) == (not event_passed))
    status_counts = {
        "business_api_5xx_count": business_5xx,
        "browser_business_api_4xx_count": browser_4xx,
        "browser_business_api_5xx_count": browser_5xx,
    }
    if "business_api_no_server_errors" in gates:
        for key, expected in status_counts.items():
            _require(_count(counts, key) == expected)
        _require(gates["business_api_no_server_errors"] is (business_5xx == 0))
        _require(("business_api_server_error" in gate["failed_gates"]) == (business_5xx > 0))
    else:
        # Older runs can be read without retroactively marking the check as performed.
        _require(not status_counts.keys() & counts.keys())
    _require(("browser_api_complete" in gates) == (attempts is not None))
    expected = attempts.failure_reasons() if attempts is not None else []
    _require([reason for reason in gate["failed_gates"] if reason.startswith("browser_api_")] == expected)
    if attempts is not None:
        _require(gates["browser_api_complete"] is (not expected))
    business_result = result.get("normal_business_completeness", {})
    http = business_result.get("httpx_multi_role", {})
    if ("work_item_updates" in business_result or "work_item_status_matches" in gates
            or "update_states" in http or "before_reset_sqlite" in workflow.get("status_trace", {})):
        # This contract belongs only to the local Stack A report, never HAR imports.
        from vsai.arena.environments.stack_a.workflow_status import assess_updates, update_failures

        outcomes = assess_updates(http, workflow, bundles)
        _require(_same(business_result["work_item_updates"], outcomes))
        failures = update_failures(outcomes)
        _require(gates["work_item_status_matches"] is (not failures))
        _require([f for f in gate["failed_gates"] if f.startswith("work_item_status_")] == failures)
        for part in (http, workflow):
            checks = part["checks"]
            _require(isinstance(checks, dict) and checks and all(type(v) is bool for v in checks.values()))
            _require(part["all_passed"] is all(checks.values()))
        _require(business_result["overall_passed"] is (http["all_passed"] and workflow["all_passed"] and not failures))
        _require(gates["required_business_checks_passed"] is (http["all_passed"] and workflow["all_passed"]))
    passed = all(gates.values())
    _require(not (passed and business_5xx))
    if passed:
        _require(not actor_mismatches and not unknown_actors
                 and counts["bidirectional_completeness_passed"] is True
                 and counts["actor_accuracy_passed"] is True
                 and business == len(seen) == _count(counts, "sqlite_unique_business_request_ids_count")
                 and _count(counts, "sqlite_duplicate_request_id_count") == 0
                 and _count(counts, "sqlite_only_business_request_ids_count") == 0)
    _require(isinstance(gate["failed_gates"], list) and passed == (not gate["failed_gates"]))
    _require(result["overall_passed"] is gate["overall_passed"] is passed)
