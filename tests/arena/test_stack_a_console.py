"""Isolate browser network errors from application exceptions on the local login screen."""
from urllib.parse import urlsplit

import pytest
from playwright.sync_api import sync_playwright

from vsai.arena.environments.stack_a import StackALifecycleManager, build_default_stack_a_blueprint
from vsai.arena.environments.stack_contracts import DEFAULT_V43_STACK_CATALOG
from vsai.web.collectors import _BrowserHealthCounter


@pytest.fixture(scope="module")
def login_app():
    stack = next(s for s in DEFAULT_V43_STACK_CATALOG if s.stack_id == "stack_a_react_ts_fastapi_sqlite")
    manager = StackALifecycleManager(purpose="dev")
    handle = manager.boot(build_default_stack_a_blueprint(), stack, seed=4301)
    try:
        origin = handle.frontend_base_url
        assert urlsplit(origin).hostname == "127.0.0.1"
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=True)
            try:
                yield browser, origin
            finally:
                browser.close()
    finally:
        manager.stop(handle)


@pytest.mark.parametrize("status,script_error", [
    pytest.param(None, False, id="real-anonymous"),
    pytest.param(200, False, id="control-200"),
    pytest.param(401, False, id="control-401"),
    pytest.param(500, False, id="control-500"),
    pytest.param(200, True, id="script-error-with-200"),
])
def test_login_console_error_source(login_app, status, script_error):
    browser, origin = login_app
    context = browser.new_context(service_workers="block")
    endpoint = origin + "/api/auth/me"
    health = _BrowserHealthCounter()
    responses, network_errors = {}, []
    blocked = []

    def route_request(route):
        url = route.request.url
        if not url.startswith(origin + "/"):
            blocked.append(True)
            route.abort()
        elif status is not None and url == endpoint:
            # The synthetic responses differ only in status. No session or account is created.
            route.fulfill(status=status, json={"authenticated": False})
        else:
            route.continue_()

    def record_response(event):
        response = event["response"]
        if response["url"] == endpoint:
            responses[event["requestId"]] = response["status"]

    def record_log(event):
        entry = event["entry"]
        if entry["source"] == "network" and entry["level"] == "error":
            network_errors.append(entry.get("networkRequestId"))

    try:
        context.route("**/*", route_request)
        page = context.new_page()
        page.on("console", health.on_console)
        page.on("pageerror", health.on_page_error)
        session = context.new_cdp_session(page)
        session.on("Network.responseReceived", record_response)
        session.on("Log.entryAdded", record_log)
        session.send("Network.enable")
        session.send("Log.enable")
        page.goto(origin + "/", wait_until="networkidle")
        page.get_by_test_id("page-login").wait_for(timeout=5000)
        if script_error:
            with page.expect_console_message(predicate=lambda msg: msg.type == "error"):
                page.evaluate("console.error('synthetic test')")
        assert urlsplit(page.url).path == "/login" and page.get_by_test_id("btn-login").is_enabled()
        assert not blocked
        expected_status = 401 if status is None else status
        assert list(responses.values()) == [expected_status]
        # A coincident status alone is insufficient. Chromium must link the same request.
        assert [responses.get(key) for key in network_errors] == ([expected_status] if expected_status >= 400 else [])
        counts = health.snapshot()
        assert counts.console_errors == len(network_errors) + int(script_error)
        assert counts.console_warnings == counts.uncaught_page_errors == 0
    finally:
        context.close()
