"""VSAI 제품 도메인 — 웹 관측·수집·탐색·세션·스캐너·JWT·커버리지 계층."""
from __future__ import annotations

from vsai.acip.bridge import analyze_web_observation, snapshot_to_observation
from vsai.acip.jwt_inspector import extract_jwts_from_text, inspect_jwt_token
from vsai.consulting.coverage_mapper import map_app_coverage, write_coverage_report
from vsai.core.asm_diff import ASMDiffScanner
from vsai.core.explorer import ArmStats, ExplorationEngine, StateNode
from vsai.core.guardrail import Guardrail, ScopeViolationError
from vsai.core.ingestor import PageSnapshot, WebIngestor
from vsai.core.scanners import (
    analyze_csp_header,
    analyze_js_security_patterns,
    extract_routes_from_js,
    find_missing_security_headers,
    parse_openapi_json,
    parse_robots_txt,
    parse_sitemap_xml,
    scan_response_body,
)
from vsai.core.session import ResourcePolicy, RoleComparisonResult, RoleSession, SessionManager
from vsai.web.collectors import (
    HttpxObservationCollector,
    PlaywrightObservationCollector,
    compute_json_structure_hash,
    parse_set_cookie_flags,
)
from vsai.web.har_importer import (
    HarObservationCollector,
    build_synthetic_har_from_stack_run,
    generate_business_workflow_report,
)
from vsai.web.report_run import load_run_result
from vsai.web.observation_model import (
    BrowserApiCounts,
    BrowserHealthCounts,
    BrowserStorageCounts,
    CookieSecurityFlags,
    NormalizedApplicationState,
    NormalizedHttpRequest,
    NormalizedHttpResponse,
    NormalizedNetworkEvent,
    NormalizedObservationBundle,
    ObservationCollectorAdapter,
    audit_observation_bundle_protection,
    correlate_observation_with_audit_events,
    redact_inline_secrets_and_pii,
    redact_sensitive_headers,
    redact_url_secrets,
    scan_serialized_text_for_unredacted_secrets_or_pii,
)

__all__ = [
    "ASMDiffScanner",
    "ArmStats",
    "BrowserApiCounts",
    "BrowserHealthCounts",
    "BrowserStorageCounts",
    "CookieSecurityFlags",
    "ExplorationEngine",
    "Guardrail",
    "HarObservationCollector",
    "HttpxObservationCollector",
    "NormalizedApplicationState",
    "NormalizedHttpRequest",
    "NormalizedHttpResponse",
    "NormalizedNetworkEvent",
    "NormalizedObservationBundle",
    "ObservationCollectorAdapter",
    "PageSnapshot",
    "PlaywrightObservationCollector",
    "ResourcePolicy",
    "RoleComparisonResult",
    "RoleSession",
    "ScopeViolationError",
    "SessionManager",
    "StateNode",
    "WebIngestor",
    "analyze_csp_header",
    "analyze_js_security_patterns",
    "analyze_web_observation",
    "audit_observation_bundle_protection",
    "build_synthetic_har_from_stack_run",
    "compute_json_structure_hash",
    "correlate_observation_with_audit_events",
    "extract_jwts_from_text",
    "extract_routes_from_js",
    "find_missing_security_headers",
    "generate_business_workflow_report",
    "load_run_result",
    "inspect_jwt_token",
    "map_app_coverage",
    "parse_openapi_json",
    "parse_robots_txt",
    "parse_set_cookie_flags",
    "parse_sitemap_xml",
    "redact_inline_secrets_and_pii",
    "redact_sensitive_headers",
    "redact_url_secrets",
    "scan_response_body",
    "scan_serialized_text_for_unredacted_secrets_or_pii",
    "snapshot_to_observation",
    "write_coverage_report",
]
