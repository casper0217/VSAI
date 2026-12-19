"""Identify the selected fast suite and keep it independent of external services."""
import hashlib
import socket

import pytest


def pytest_collection_finish(session):
    """Compare selections across checkouts without publishing test parameters."""
    if session.config.getoption("markexpr") != "fast":
        return
    terminal = session.config.pluginmanager.get_plugin("terminalreporter")
    if terminal is not None:
        ids = sorted(item.nodeid for item in session.items)
        digest = hashlib.sha256("\0".join(ids).encode("utf-8")).hexdigest()
        terminal.write_line(f"Fast selection: count={len(ids)} sha256={digest}")


@pytest.fixture(autouse=True)
def block_fast_network(request, monkeypatch):
    if request.node.get_closest_marker("fast") is None:
        return

    def blocked(*args, **kwargs):
        pytest.fail("fast tests must use in-memory transports, not network I/O")

    for method in ("connect", "connect_ex", "sendto"):
        monkeypatch.setattr(socket.socket, method, blocked)
    monkeypatch.setattr(socket, "getaddrinfo", blocked)


@pytest.fixture
def local_artifacts():
    """Use the same correlation and bundle audit as the local report writer."""
    import json

    from vsai.web.observation_model import (
        NormalizedHttpRequest, NormalizedHttpResponse, NormalizedNetworkEvent,
        NormalizedObservationBundle, audit_observation_bundle_protection,
        correlate_observation_with_audit_events,
    )

    def make(run, *, matched=False, audit_status=200, observed_status=200):
        url = "http://127.0.0.1/api/items"
        event = NormalizedNetworkEvent(
            event_id="evt", collector_kind="httpx_client",
            request=NormalizedHttpRequest(method="GET", raw_url=url, canonical_path="/api/items",
                                          request_id="id-a" if matched else None),
            response=NormalizedHttpResponse(first_status_code=observed_status, final_status_code=observed_status, final_url=url),
        )
        bundle = NormalizedObservationBundle(
            bundle_id="bundle", target_app_id="synthetic", collector_kind="httpx_client",
            collected_at_utc=run.started_at_utc, network_events=(event,),
        )
        rows = [{"request_id": "id-a", "path": "/api/items", "actor_role_id": "anonymous",
                 "method": "GET", "status_code": audit_status}] if matched else []
        audit_ok = matched and audit_status == observed_status
        server_ok = not (500 <= observed_status < 600)
        passed = audit_ok and server_ok
        audit = correlate_observation_with_audit_events([bundle], rows)
        gates = {
            "required_business_checks_passed": True, "playwright_status_trace_non_empty": True,
            "observation_bundle_protection_passed": True, "audit_correlation_privacy_passed": True,
            "request_id_integrity_passed": matched, "bidirectional_observation_completeness_passed": matched,
            "request_id_no_duplicates_both_sides": True, "observed_actor_accuracy_passed": matched,
            "reset_and_runtime_metadata_consistent": True, "audit_event_match_passed": audit_ok,
            "business_api_no_server_errors": server_ok,
        }
        failures = [] if matched else ["request_id_missing_or_unmatched_or_empty",
                                       "bidirectional_observation_completeness_failed",
                                       "observed_actor_accuracy_failed"]
        if not audit_ok:
            failures.append("audit_event_mismatch_or_unverified")
        if not server_ok:
            failures.append("business_api_server_error")
        result = {
            "run_id": run.run_id, "overall_passed": passed,
            "verification_gate": {
                "overall_passed": passed, "gates": gates,
                "failed_gates": failures,
            },
            "data_contract_consistency": {
                "all_bundles_protected": True, "audit_correlation_privacy_passed": True,
                "bundles_count": 1, "bundle_audits": [audit_observation_bundle_protection(bundle)],
                "audit_correlation_summary": audit["summary"],
            },
        }
        return {
            "manifest.json": json.dumps(run.manifest(run.started_at_utc)),
            run.format.result: json.dumps(result), run.format.markdown: "synthetic",
            "sanitized_observation_bundles.json": json.dumps([bundle.model_dump(mode="json")]),
            "sanitized_audit_correlation.json": json.dumps(audit),
        }

    return make
