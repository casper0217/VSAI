"""Browser request counts are independent of server logs and HTTP status classes."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from threading import Event, Thread

import pytest
from pydantic import ValidationError

from vsai.arena.environments.stack_a.common_runtime import evaluate_domain_verification_gate
from vsai.web.collectors import PlaywrightObservationCollector, _BrowserApiCounter
from vsai.web.observation_model import BrowserApiCounts, NormalizedObservationBundle, audit_observation_bundle_protection
from vsai.web.report_run import LOCAL_REPORT, publish_artifacts, record_run
from vsai.web.run_summary import SummaryConfig, summarize_run


class Request:
    def __init__(self, url):
        self.url = url

    def __getattr__(self, name):
        raise AssertionError("Request content or failure text accessed")


def counts(**changes):
    return dict({"started": 1, "responses": 1, "failed_before_response": 0,
                 "failed_after_response": 0, "pending": 0}, **changes)


@pytest.mark.fast
def test_interleaved_same_url_requests_are_counted_once_and_teardown_is_separate():
    api = _BrowserApiCounter("https://example.invalid/start")
    one, two, three, four = [Request("https://example.invalid/api/items?private=discard") for _ in range(4)]
    for req in (one, two, three, four, two):
        api.on_request(req)
    api.on_response(one)
    api.on_response(one)
    api.on_failed(two)
    api.on_failed(two)
    api.on_response(three)
    api.on_failed(three)
    api.on_finished(one)
    api.on_response(four)
    saved = api.snapshot()
    api.on_failed(four)
    assert saved.model_dump() == counts(started=4, responses=3, failed_before_response=1,
                                       failed_after_response=1, pending=1)
    assert api.snapshot().failed_after_response == 2
    assert "discard" not in saved.model_dump_json() and not api.active


@pytest.mark.fast
def test_count_only_same_origin_business_api_attempts():
    api = _BrowserApiCounter("http://127.0.0.1:12001/")
    for url in ("http://127.0.0.1:12001/api/health?check=1", "http://127.0.0.1:12001/page",
                "https://127.0.0.1:12001/api/items", "http://127.0.0.1:12002/api/items",
                "http://other.invalid/api/items"):
        req = Request(url)
        api.on_request(req)
        api.on_failed(req)
    assert api.snapshot().started == 0
    assert api.snapshot().failure_reasons() == ["browser_api_no_attempts"]


@pytest.mark.fast
@pytest.mark.parametrize("bad", [
    {"started": True}, {"started": -1}, {"responses": "1"}, {"responses": 2}, {"responses": 0},
    {"pending": 2}, {"failed_after_response": 1, "pending": 1}, {"failed_before_response": 1},
    {"failure_text": "do not retain"},
])
def test_invalid_counts_never_pass_the_required_gate(bad):
    data = counts(**bad)
    with pytest.raises(ValidationError):
        BrowserApiCounts.model_validate(data)
    for raw in (None, data):
        gate = evaluate_domain_verification_gate({"normal_business": {"browser_api": raw}},
                                                 require_browser_api=True)
        assert gate["gates"]["browser_api_complete"] is False
        assert "browser_api_counts_invalid" in gate["failed_gates"]


@pytest.mark.fast
@pytest.mark.parametrize("change", ["consistent", "counts", "claim", "reason", "responses", "legacy"])
def test_bundle_and_published_verdict_must_agree(tmp_path, local_artifacts, change):
    def write():
        with record_run(LOCAL_REPORT, runs_root=tmp_path) as run:
            files = local_artifacts(run, matched=True)
            result = json.loads(files["result.json"])
            bundles = json.loads(files["sanitized_observation_bundles.json"])
            data = counts(responses=0, failed_before_response=1)
            if change == "responses":
                data = counts()
            browser = dict(bundles[0], bundle_id="browser", collector_kind="playwright_cdp", network_events=[])
            workflow = {"checks": {}}
            if change != "legacy":
                browser["browser_api"] = data
                workflow["browser_api"] = counts() if change == "counts" else data
                gate = result["verification_gate"]
                passed = change in ("claim", "responses")
                gate["gates"]["browser_api_complete"] = passed
                result["overall_passed"] = gate["overall_passed"] = passed
                if not passed:
                    gate["failed_gates"] = ["browser_api_pending" if change == "reason"
                                            else "browser_api_failed_before_response"]
            result["normal_business_completeness"] = {"playwright_react_spa": workflow}
            contract = result["data_contract_consistency"]
            contract["bundles_count"] += 1
            contract["bundle_audits"].append(audit_observation_bundle_protection(
                NormalizedObservationBundle.model_validate(browser)))
            files["result.json"] = json.dumps(result)
            files["sanitized_observation_bundles.json"] = json.dumps([*bundles, browser])
            publish_artifacts(run.directory, files)
        return run.directory

    if change not in ("consistent", "legacy"):
        with pytest.raises(ValueError, match="evidence"):
            write()
        return
    facts = summarize_run(write(), SummaryConfig()).facts
    if change == "legacy":
        assert "측정하지 않았습니다" in facts and "응답 전 실패 0건" not in facts
    else:
        assert "응답 전 실패 1건" in facts and "종합 검사 결과는 실패" in facts


def test_chromium_distinguishes_short_body_and_still_pending_request():
    """A truncated local response has headers. A held request has no response at snapshot."""
    release = Event()
    held = Event()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            if self.path == "/api/held":
                held.set()
                release.wait(10)
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", "64" if self.path == "/api/short" else "2")
            self.end_headers()
            self.wfile.write(b"ok")

    def workflow(page, origin, _snapshot):
        page.goto(origin)
        with page.expect_event("requestfailed", predicate=lambda r: r.url.endswith("/api/short"), timeout=5000):
            page.evaluate("fetch('/api/short').then(r => r.text()).catch(() => null)")
        with page.expect_request("**/api/held", timeout=5000):
            page.evaluate("() => { fetch('/api/held').catch(() => null) }")
        assert held.wait(3)

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            bundle = PlaywrightObservationCollector(workflow_fn=workflow).collect(
                target_app_id="local", actor_role_id="anonymous",
                entry_url=f"http://127.0.0.1:{server.server_port}/",
            )
        finally:
            release.set()
            server.shutdown()
            thread.join(timeout=3)
    assert bundle.browser_api.model_dump() == counts(started=2, responses=1, failed_after_response=1, pending=1)
    assert bundle.browser_api.failure_reasons() == ["browser_api_failed_after_response", "browser_api_pending"]
    assert [e.response.final_status_code for e in bundle.network_events
            if e.request.canonical_path.startswith("/api/")] == [200]
