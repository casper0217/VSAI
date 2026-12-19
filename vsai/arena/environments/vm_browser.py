"""Stage the installed headless browser and built Stack A UI in a private guest tree."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import shutil

# System dependencies of the Ubuntu x86-64 Playwright build. No host profile or home directory.
_LIBS = """libglib-2.0.so.0 libgobject-2.0.so.0 libnspr4.so libnss3.so libnssutil3.so libgio-2.0.so.0
libatk-1.0.so.0 libatk-bridge-2.0.so.0 libdbus-1.so.3 libX11.so.6 libXcomposite.so.1 libXdamage.so.1
libXext.so.6 libXfixes.so.3 libXrandr.so.2 libgbm.so.1 libxcb.so.1 libxkbcommon.so.0 libudev.so.1
libasound.so.2 libatspi.so.0 libatomic.so.1 libpcre2-8.so.0 libffi.so.8 libplc4.so libplds4.so
libgmodule-2.0.so.0 libmount.so.1 libselinux.so.1 libsystemd.so.0 libXrender.so.1 libdrm.so.2
libXau.so.6 libXdmcp.so.6 libXi.so.6 libXRes.so.1 libblkid.so.1 libstdc++.so.6 libsmime3.so
libssl3.so libsoftokn3.so libfreeblpriv3.so libnssckbi.so""".split()


def stage_frontend(tree: Path, dist: Path) -> None:
    index = dist / "index.html"
    if index.is_symlink() or not index.is_file():
        raise ValueError("Build the Stack A frontend before running the browser check")
    scripts = re.findall(r'src="(/assets/index-[A-Za-z0-9_-]+\.js)"', index.read_text())
    if len(scripts) != 1:
        raise ValueError("Unexpected frontend bundle")
    asset = dist / scripts[0][1:]
    if asset.is_symlink() or not asset.is_file() or asset.resolve().parent.parent != dist.resolve():
        raise ValueError("Missing or misplaced frontend script")
    target = tree / "ui"
    (target / "assets").mkdir(parents=True)
    shutil.copyfile(index, target / "index.html")
    shutil.copyfile(asset, target / scripts[0][1:])


def verify_build(tree: Path, records: list[dict]) -> str:
    """Compare both observed browsers with the packaged revision before reporting success."""
    builds = json.loads((tree / "driver/package/browsers.json").read_bytes())["browsers"]
    build, = [b for b in builds if b["name"] == "chromium-headless-shell"]
    versions = [r.get("version") for r in records if r["phase"] in ("change", "repeat")]
    if versions != [build["browserVersion"]] * 2:
        raise ValueError("Unexpected Chromium version")
    asset, = (tree / "ui/assets").glob("*.js")
    return hashlib.sha256(asset.read_bytes()).hexdigest()


def stage(tree: Path) -> None:
    import playwright
    from vsai.web.page_counts import DOCUMENT_SCRIPT

    driver = Path(playwright.__file__).parent / "driver"
    package = driver / "package"
    builds = json.loads((package / "browsers.json").read_bytes())["browsers"]
    revision = next(b["revision"] for b in builds if b["name"] == "chromium-headless-shell")
    chrome = Path.home() / ".cache/ms-playwright" / f"chromium_headless_shell-{revision}/chrome-headless-shell-linux64"
    stage_frontend(tree, Path(__file__).parent / "stack_a/frontend/dist")
    for name in _LIBS:
        shutil.copyfile(Path("/usr/lib/x86_64-linux-gnu") / name, tree / "lib/x86_64-linux-gnu" / name)
    for name in ("etc/fonts", "fonts", "chrome/locales", "driver"):
        (tree / name).mkdir(parents=True)
    for name in ("chrome-headless-shell", "headless_command_resources.pak", "headless_lib_data.pak",
                 "headless_lib_strings.pak", "icudtl.dat", "v8_context_snapshot.bin", "locales/en-US.pak"):
        shutil.copyfile(chrome / name, tree / "chrome" / name)
    (tree / "chrome/chrome-headless-shell").chmod(0o755)
    shutil.copyfile(driver / "node", tree / "driver/node")
    (tree / "driver/node").chmod(0o755)
    for source in package.rglob("*"):
        if source.is_file() and not source.is_symlink() and source.suffix in (".js", ".json", ".cjs", ".mjs"):
            dest = tree / "driver/package" / source.relative_to(package)
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, dest)
    (tree / "driver/document.js").write_text(DOCUMENT_SCRIPT)
    shutil.copyfile(Path(__file__).with_name("vm_browser_guest.cjs"), tree / "driver/check.cjs")
    shutil.copyfile("/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf", tree / "fonts/regular.ttf")
    (tree / "etc/fonts/fonts.conf").write_text(
        '<fontconfig><dir>/fonts</dir><cachedir>/tmp/fontcache</cachedir></fontconfig>')
    (tree / "etc/passwd").write_text("browser:x:65534:65534:Browser:/tmp:/bin/false\n")
    (tree / "etc/group").write_text("browser:x:65534:\n")
    (tree / "etc/hosts").write_text("127.0.0.1 localhost\n")
    (tree / "tmp").chmod(0o1777)


class DisplayMismatch(ValueError):
    """Visible state, DOM state or browser metadata is inconsistent."""


def validate(record: dict, phase: str) -> None:
    """Require login, an unchanged reload, one edit, and a second reload for the same item."""
    fields = {"item", "responses", "sha256", "ui", "version"}
    if "pages" in record:
        from vsai.web.observation_model import BrowserPageCounts

        fields.add("pages")
        pages = record["pages"]
        if not isinstance(pages, list) or len(pages) != 4:
            raise DisplayMismatch("Missing page measurements")
        try:
            for page in pages:
                BrowserPageCounts.model_validate(page)
        except ValueError:
            raise DisplayMismatch("Invalid page measurements") from None
    if (set(record) != fields
            or not isinstance(record["version"], str) or not re.fullmatch(r"\d+(?:\.\d+){3}", record["version"])):
        raise DisplayMismatch("Missing or malformed browser evidence")
    expected = [["open", "open"]] * 2 + [["in_progress", "in_progress"]] * 2
    if record["ui"] != expected:
        raise DisplayMismatch("Missing or inconsistent visible and recorded statuses")
    rows = record["responses"]
    if not isinstance(rows, list) or len(rows) != 13:
        raise ValueError("Incomplete browser API observations")
    groups = [
        [("GET", "/api/auth/me", 401, None)], [("POST", "/api/auth/login", 200, None)],
    ]
    for index, state in enumerate(("open", "open", "in_progress", "in_progress")):
        if index in (1, 3):
            groups.append([("GET", "/api/auth/me", 200, None)])
        if index == 2:
            groups.append([("PATCH", f"/api/work-items/{record['item']}", 200, state)])
        groups.append([("GET", "/api/work-items", 200, state), ("GET", "/api/notices", 200, None)])
    offset = 0
    for group in groups:
        pair = rows[offset:offset + len(group)]
        if any(not isinstance(r, list) or len(r) != 5 or type(r[3]) is not int for r in pair):
            raise ValueError("Malformed browser API observation")
        # The React app fetches notices and work items concurrently.
        if (sorted(r[0] for r in pair if isinstance(r[0], str)) != sorted(
                f"{phase}-{i+1}" for i in range(offset, offset + len(group)))
                or [tuple(r[1:]) for r in pair] not in (group, group[::-1])):
            raise ValueError("Unexpected request ID, order or API result")
        offset += len(group)


def check_audit(events: list, owner: str, responses: list) -> None:
    expected = [(rid, "anonymous" if i < 2 else owner, method, path, status)
                for i, (rid, method, path, status, _) in enumerate(responses)]
    if len(events) != len(expected) or len(expected) != 13:
        raise ValueError("Browser and audit counts differ")
    for pos in (2, 5, 8, 11):
        if events[pos:pos + 2] == expected[pos:pos + 2][::-1]:
            expected[pos:pos + 2] = expected[pos:pos + 2][::-1]
    if events != expected:
        raise ValueError("Browser and audit records disagree")
