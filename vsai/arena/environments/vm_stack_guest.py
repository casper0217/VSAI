"""In-guest Stack A exercise. No target, account or payload is accepted from the host."""
from __future__ import annotations

from contextlib import closing
import hashlib
import http.client
from http.cookies import SimpleCookie
import json
import os
from pathlib import Path
import socket
import sqlite3
import subprocess
import sys
import threading
import time

_DB = Path("/state/app.db")


def browser_workflow(port, phase, item_id, user):
    payload = dict(port=port, phase=phase, item=item_id, role=user["role_id"], passcode=user["passcode"])
    completed = subprocess.run(
        ["/driver/node", "/driver/check.cjs"], user=65534, group=65534, extra_groups=[],
        env={"HOME": "/tmp", "PATH": "/bin", "LANG": "C.UTF-8"}, cwd="/tmp",
        input=json.dumps(payload).encode(), capture_output=True, timeout=210,
    )
    if completed.returncode:
        failure = json.loads(completed.stdout) if completed.stdout else {"error": "driver"}
        error = failure.get("error")
        if error in ("launch", "driver", "context", "load", "form", "sign-in", "dashboard", "before",
                     "control-reload", "edit", "reload", "observations", "before-reload",
                     "reload-session", "reload-lists", "reload-ui", "before-edit",
                     "edit-response", "edit-lists", "edit-ui"):
            codes = [c for c in failure.get("codes", [])[:13] if type(c) is int and 100 <= c <= 599]
            print("STACK_ERROR browser", error, *codes, flush=True)
        raise RuntimeError("Browser workflow failed")
    return json.loads(completed.stdout)


def workflow(port, phase, item_id, user, cookie_name):
    """One synthetic owner's ordinary edit on the guest's loopback device."""
    path = f"/api/work-items/{item_id}"
    cookie = None
    responses = []
    for step, method, route, body in (
        ("login", "POST", "/api/auth/login", {k: user[k] for k in ("role_id", "passcode")}),
        ("before", "GET", path, None),
        ("update", "PATCH", path, {"status": "in_progress"}),
        ("after", "GET", path, None),
    ):
        headers = {"X-Request-Id": f"{phase}-{step}", "Content-Type": "application/json"}
        if cookie:
            headers["Cookie"] = cookie
        with closing(http.client.HTTPConnection("127.0.0.1", port, timeout=10)) as conn:
            conn.request(method, route, json.dumps(body) if body else None, headers)
            response = conn.getresponse()
            if response.status != 200:
                raise RuntimeError("Unexpected application response")
            data = json.loads(response.read())
            if step == "login":
                jar = SimpleCookie(response.getheader("Set-Cookie"))
                cookie = jar[cookie_name].OutputString(attrs=[])
                if data.get("authenticated") is not True or data["user"]["role_id"] != user["role_id"]:
                    raise RuntimeError("Unexpected synthetic identity")
            item = data.get("item", {})
            responses.append([response.getheader("X-Request-Id"), response.status,
                              item.get("item_id"), item.get("status")])
    return responses


def main():
    if os.getpid() != 1 or not os.path.ismount("/state") or _DB.exists():
        raise RuntimeError("Requires a fresh disposable guest disk")
    sys.path.insert(0, "/app")
    import uvicorn
    from vsai.arena.environments.stack_a.backend import SESSION_COOKIE_NAME, create_stack_a_fastapi_app
    from vsai.arena.environments.stack_a.blueprint import build_default_stack_a_blueprint
    from vsai.arena.environments.stack_a.database import SYNTHETIC_USERS, StackASqliteDatabaseAdapter

    StackASqliteDatabaseAdapter().initialize_and_seed(build_default_stack_a_blueprint(), str(_DB), 4301)
    with closing(sqlite3.connect(_DB)) as db:
        item_id, owner = db.execute(
            "SELECT item_id,owner_role_id FROM work_items WHERE status='open' AND scope='private_owner' "
            "ORDER BY item_id LIMIT 1").fetchone()
    user = next(u for u in SYNTHETIC_USERS if u["role_id"] == owner)
    browser = Path("/driver/check.cjs").is_file()
    _DB.parent.chmod(0o700)
    app = create_stack_a_fastapi_app(db_path=str(_DB), frontend_dist_dir="/ui" if browser else None)
    config = uvicorn.Config(app, loop="asyncio", http="h11", ws="none", log_config=None,
                            access_log=False, proxy_headers=False)
    server = uvicorn.Server(config)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
        thread = threading.Thread(target=server.run, kwargs={"sockets": [listener]}, daemon=True)
        thread.start()
        deadline = time.monotonic() + 15
        while not server.started:
            if not thread.is_alive() or time.monotonic() > deadline:
                raise RuntimeError("Server startup failed")
            time.sleep(0.02)
        boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        memory = "BASELINE"
        marker = _DB.with_name("marker")
        marker.write_text(memory)
        phase = "ready"
        while True:
            if sorted(os.listdir("/sys/class/net")) != ["lo"] or not thread.is_alive():
                raise RuntimeError("Guest state unavailable")
            responses = []
            result = {}
            if phase in ("change", "repeat"):
                if browser:
                    result = browser_workflow(port, phase, item_id, user)
                    responses = result.pop("responses")
                else:
                    responses = workflow(port, phase, item_id, user, SESSION_COOKIE_NAME)
                memory = "MODIFIED"
                marker.write_text(memory)
            os.sync()
            result = dict(item=item_id, responses=responses, sha256=hashlib.sha256(_DB.read_bytes()).hexdigest(), **result)
            print("VSAI", phase, boot, "lo", memory, marker.read_text())
            print("STACK", json.dumps(result, separators=(",", ":")), flush=True)
            phase = input()
            if phase not in ("change", "repeat", "verify"):
                raise ValueError("Unsupported phase")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        # No exception text, HTTP bodies or session data on the guest channel.
        print("STACK_ERROR", type(exc).__name__, exc.name if isinstance(exc, ImportError) else "", flush=True)
        sys.exit(1)
