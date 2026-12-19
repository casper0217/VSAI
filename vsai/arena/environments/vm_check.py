"""Opt-in Linux/QEMU check of disposable Arena state and offline report review.

Only use a trusted x86-64 kernel with a separately verified SHA-256. The guest
runs a fixed in-memory fixture and sees exactly one disposable virtual disk.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import select
import shutil
import socket
import subprocess
import sys
import tempfile
import time

# No shell input or external workload. Only the fixed verbs below are
# accepted. The guest's boot ID distinguishes restore from a fresh boot.
_INIT = b"""#!/bin/busybox sh
set -eu
[ "$$" = 1 ] || exit 1
export PATH=/bin
busybox mount -t devtmpfs devtmpfs /dev
exec </dev/ttyS0 >/dev/ttyS0 2>&1
busybox stty -echo
busybox mount -t sysfs sysfs /sys
busybox mount -t proc proc /proc
boot=$(busybox cat /proc/sys/kernel/random/boot_id)
[ -b /dev/vda ] && [ ! -e /dev/vdb ] || exit 1
[ "$(busybox cat /sys/block/vda/size)" = 32768 ] || exit 1
if [ -f /stack.py ]; then
    busybox mount -t ext4 /dev/vda /state
    busybox ip link set lo up
    if [ -f /driver/check.cjs ]; then
        busybox mkdir -p /dev/shm
        busybox mount -t tmpfs -o mode=1777,size=128m tmpfs /dev/shm
    fi
    exec /usr/bin/python3 -I -S -B /stack.py
fi
write_state() {
    printf '%s' "$1" > /memory
    busybox dd if=/memory of=/dev/vda bs=8 count=1 conv=fsync 2>/dev/null
}
write_report() {
    busybox dd if=/case/latest_scan.json of=/dev/vda bs=512 seek=1 count=8 conv=fsync 2>/dev/null
    busybox rm /case/latest_scan.json
}
state() {
    set -- /sys/class/net/*
    [ "$#" = 1 ] && [ "$1" = /sys/class/net/lo ] || exit 1
    ram=$(busybox cat /memory)
    disk=$(busybox dd if=/dev/vda bs=512 count=1 iflag=direct 2>/dev/null | busybox head -c 8)
    echo "VSAI $phase $boot lo $ram $disk"
    if [ -f /probe.py ]; then
        busybox dd if=/dev/vda of=/case/latest_scan.json bs=512 skip=1 count=8 iflag=direct 2>/dev/null
        /usr/bin/python3 -I -S -B /probe.py
    fi
}
write_state BASELINE
if [ -f /probe.py ]; then write_report; fi
phase=ready
state
while read -r phase; do
    case "$phase" in
        change)
            write_state MODIFIED
            if [ -f /probe.py ]; then
                busybox sed -i 's/"E2"/"E9"/' /case/latest_scan.json
                write_report
            fi ;;
        document)
            [ -f /probe.py ] || exit 1
            echo changed >> /case/report.md ;;
        verify) ;;
        *) exit 1 ;;
    esac
    state
done
"""

_ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "HOME": "/nonexistent"}
_TIMEOUT = 90


def _prepare(root: Path, kernel: Path, expected: str, inputs: tuple[bytes, bytes] | None = None,
             *, stack_a: bool = False, browser: bool = False) -> str:
    if not re.fullmatch("[a-f0-9]{64}", expected) or not kernel.is_file():
        raise ValueError("A trusted kernel and a full lowercase SHA-256 are required")
    if not 0 < kernel.stat().st_size <= 128 * 1024 * 1024:
        raise ValueError("Expected a bootable kernel of at most 128 MiB")
    copy = root / "kernel"
    shutil.copyfile(kernel, copy)
    if hashlib.sha256(copy.read_bytes()).hexdigest() != expected:
        raise ValueError("Kernel digest mismatch")
    tree = root / "guest"
    tree.mkdir()
    for name in ("bin", "dev", "proc", "sys"):
        (tree / name).mkdir()
    shutil.copyfile("/usr/bin/busybox", tree / "bin/busybox")
    (tree / "bin/busybox").chmod(0o755)
    (tree / "init").write_bytes(_INIT)
    (tree / "init").chmod(0o755)
    if stack_a:
        from .vm_stack import stage
        stage(tree)
        if browser:
            from .vm_browser import stage as stage_browser
            stage_browser(tree)
    elif inputs:
        from .vm_review import stage
        stage(tree, inputs)
    # Only the explicit guest tree is included. The kernel stays outside the archive.
    names = sorted(p.relative_to(tree).as_posix() for p in tree.rglob("*"))
    files = ("\0".join(names) + "\0").encode()
    for name in names:
        os.utime(tree / name, (0, 0))
    with (root / "initrd").open("xb") as out:
        subprocess.run(["cpio", "--quiet", "-0", "-o", "-H", "newc", "--reproducible", "--owner=0:0"],
                       cwd=tree, env=_ENV, input=files, stdout=out, timeout=30, check=True)
    if stack_a:
        from .vm_stack import create_disk
        create_disk(root)
    else:
        subprocess.run(["qemu-img", "create", "-q", "-f", "qcow2", "state.qcow2", "16M"],
                       cwd=root, env=_ENV, stdin=subprocess.DEVNULL, timeout=10, check=True)
    with (root / "initrd").open("rb") as archive:
        return hashlib.file_digest(archive, "sha256").hexdigest()


def _command(console_fd: int, *, browser: bool = False) -> list[str]:
    return [
        "qemu-system-x86_64", "-no-user-config", "-nodefaults", "-display", "none",
        "-machine", "pc,accel=tcg", "-cpu", "max", "-smp", "2" if browser else "1",
        "-m", "2048M" if browser else "512M",
        "-nic", "none", "-no-reboot", "-monitor", "none", "-qmp", "stdio",
        "-sandbox", "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny",
        "-kernel", "kernel", "-initrd", "initrd",
        "-chardev", f"socket,id=console,fd={console_fd}", "-serial", "chardev:console",
        "-append", "console=ttyS0,115200 quiet panic=-1 oops=panic rdinit=/init",
        "-drive", "file=state.qcow2,format=qcow2,if=virtio",
    ]


class _Lines:
    def __init__(self, fd: int, deadline: float):
        self.fd = fd
        self.deadline = deadline
        self.buffer = b""

    def read(self) -> bytes:
        while b"\n" not in self.buffer:
            remaining = self.deadline - time.monotonic()
            if remaining <= 0 or not select.select([self.fd], [], [], remaining)[0]:
                raise TimeoutError("VM check timed out")
            chunk = os.read(self.fd, 8192)
            if not chunk or len(self.buffer) > 65536:
                raise RuntimeError("VM channel closed or exceeded the response limit")
            self.buffer += chunk
        if time.monotonic() > self.deadline:
            raise TimeoutError("VM check timed out")
        line, self.buffer = self.buffer.split(b"\n", 1)
        return line.rstrip(b"\r")


def _expect(lines: _Lines, phase: str, boot: str | None = None) -> str:
    expected = "MODIFIED" if phase in ("change", "repeat") else "BASELINE"
    while True:
        line = lines.read()
        if line.startswith(b"STACK_ERROR"):
            if re.fullmatch(rb"STACK_ERROR browser (launch|driver|context|load|form|sign-in|dashboard|before|"
                            rb"control-reload|edit|reload|observations|before-reload|reload-session|"
                            rb"reload-lists|reload-ui|before-edit|edit-response|edit-lists|edit-ui)( [1-5][0-9]{2}){0,13}", line):
                _, _, step, *codes = line.decode().split()
                raise RuntimeError(f"Browser unverified at {phase}/{step}, HTTP {codes}")
            raise RuntimeError(f"Stack A failed at {phase}")
        if b"Kernel panic" in line:
            raise RuntimeError("Guest failed to start or exited unexpectedly")
        if line.startswith(b"VSAI "):
            break
    fields = line.decode("ascii").split()
    if (len(fields) != 6 or fields[1] != phase
            or not re.fullmatch(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", fields[2])
            or (boot is not None and fields[2] != boot) or fields[3:] != ["lo", expected, expected]):
        raise RuntimeError(f"Unverified guest state at {phase}")
    return fields[2]


def _exercise(process, console: socket.socket, inputs: tuple[bytes, bytes] | None = None,
              *, stack_a: bool = False, browser: bool = False) -> dict:
    deadline = time.monotonic() + (540 if browser else _TIMEOUT)
    monitor = _Lines(process.stdout.fileno(), deadline)
    serial = _Lines(console.fileno(), deadline)
    hello = json.loads(monitor.read())
    version = hello["QMP"]["version"]["qemu"]

    def qmp(command, **arguments):
        payload = {"execute": command, "arguments": arguments}
        process.stdin.write(json.dumps(payload).encode() + b"\n")
        process.stdin.flush()
        while True:
            reply = json.loads(monitor.read())
            if "event" not in reply:
                if "return" not in reply:
                    raise RuntimeError(f"VM control failed at {command}")
                return reply["return"]

    def snapshot(action, name="baseline"):
        qmp("stop")
        if qmp("query-status")["running"]:
            raise RuntimeError("VM did not pause")
        if qmp("human-monitor-command", **{"command-line": f"{action} {name}"}):
            raise RuntimeError(f"Snapshot operation failed at {action}")
        qmp("cont")

    reviews = []
    workflow = []

    def observe(phase, boot=None):
        started = time.monotonic()
        if phase != "ready":
            console.sendall(phase.encode() + b"\n")
        identity = _expect(serial, phase, boot)
        if stack_a:
            from .vm_stack import check_response
            workflow.append(check_response(serial.read(), phase, workflow, browser=browser))
        elif inputs:
            from .vm_review import check_response
            result = check_response(serial.read(), phase, inputs)
            reviews.append(dict(phase=phase, **result, elapsed_seconds=round(time.monotonic() - started, 3)))
        return identity

    qmp("qmp_capabilities")
    boot = observe("ready")
    snapshot("savevm")
    phases = ("change", "repeat") if stack_a else (("change", "document") if inputs else ("change",))
    for phase in phases:
        observe(phase, boot)
        if stack_a:
            snapshot("savevm", phase)
        snapshot("loadvm")
        observe("verify", boot)
        if stack_a and phase == "change":
            snapshot("savevm", "restored")
    qmp("quit")
    if process.wait(timeout=5):
        raise RuntimeError("VM did not exit cleanly")
    return {"qemu": ".".join(str(version[k]) for k in ("major", "minor", "micro")),
            "acceleration": "tcg", "guest_interfaces": ["lo"], "same_boot": True,
            "memory_and_disk": ["BASELINE", "MODIFIED", "BASELINE"] + (["MODIFIED", "BASELINE"] if stack_a else []),
            **({"workflow": workflow} if stack_a else {}),
            **({"reviews": reviews} if inputs else {})}


def check_vm(kernel: Path, expected_sha256: str, *, review: bool = False, stack_a: bool = False,
             browser: bool = False) -> dict:
    stack_a = stack_a or browser
    if stack_a and review:
        raise ValueError("Choose either Stack A or report review")
    start = time.monotonic()
    inputs = None
    if review:
        from .vm_review import fixture
        inputs = fixture()
    with tempfile.TemporaryDirectory(prefix="vsai-vm-") as tmp:
        root = Path(tmp)
        initrd_sha256 = _prepare(root, kernel, expected_sha256, inputs, stack_a=stack_a, browser=browser)
        # Only an anonymous local socket pair, without a listening port or filesystem path.
        host, guest = socket.socketpair(socket.AF_UNIX)
        with host, guest, subprocess.Popen(
            _command(guest.fileno(), browser=browser), cwd=root, env=_ENV, stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, bufsize=0, pass_fds=(guest.fileno(),),
        ) as process:
            guest.close()
            try:
                result = _exercise(process, host, inputs, stack_a=stack_a, browser=browser)
            finally:
                if process.poll() is None:
                    process.kill()
        # Read the active disk after shutdown, independently of guest RAM and console output.
        if stack_a:
            from .vm_stack import AUDIT_SCHEMA, inspect_disk
            inspect_disk(root, result["workflow"])
            result["audit_schema"] = AUDIT_SCHEMA
            if browser:
                from .vm_browser import verify_build
                from vsai.web.page_counts import SCHEMA
                if any("pages" not in row for row in result["workflow"] if row["phase"] in ("change", "repeat")):
                    raise ValueError("Missing page measurements")
                result["page_schema"] = SCHEMA
                result["frontend_sha256"] = verify_build(root / "guest", result["workflow"])
        else:
            subprocess.run(["qemu-img", "dd", "-f", "qcow2", "if=state.qcow2", "of=sector",
                            "bs=512", "count=9" if inputs else "count=1"], cwd=root, env=_ENV, stdin=subprocess.DEVNULL,
                           stdout=subprocess.DEVNULL, timeout=10, check=True)
            if (root / "sector").read_bytes() != b"BASELINE" + bytes(504) + (inputs[0] if inputs else b""):
                raise RuntimeError("The active disk did not return to its initial state")
    return dict(result, disk_checked_after_shutdown=True,
                kernel_sha256=expected_sha256, initrd_sha256=initrd_sha256,
                elapsed_seconds=round(time.monotonic() - start, 2))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernel", type=Path, required=True)
    parser.add_argument("--sha256", required=True)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--review", action="store_true", help="Check a synthetic report with the dashboard reader")
    mode.add_argument("--stack-a", action="store_true", help="Run and restore a normal Stack A edit twice")
    mode.add_argument("--browser", action="store_true", help="Run the Stack A edit through React and Chromium inside the VM")
    parser.add_argument("--report-root", type=Path, help="Save a new offline review of this Stack A run")
    args = parser.parse_args()
    if args.report_root and not (args.stack_a or args.browser):
        parser.error("--report-root requires --stack-a or --browser")
    start = time.monotonic()
    try:
        result = check_vm(args.kernel, args.sha256, review=args.review, stack_a=args.stack_a, browser=args.browser)
        output = json.dumps(result, indent=2, ensure_ascii=False) + "\n"
        completed = True
    except (ValueError, RuntimeError, OSError, subprocess.SubprocessError, KeyError, ImportError) as exc:
        output = f"VM check incomplete after {time.monotonic()-start:.2f}s: {exc}\n"
        completed = False
        sys.stderr.write(output)
    if args.report_root:
        try:
            from vsai.web.vm_report import publish_review
            directory, review = publish_review(output.encode(), browser=args.browser, runs_root=args.report_root)
        except (ValueError, RuntimeError, OSError, ImportError):
            print("VM report could not be saved", file=sys.stderr)
            return 2
        print(directory / "report.md", file=sys.stderr)
        if review["state"] != "consistent":
            return 1
    if not completed:
        return 1
    sys.stdout.write(output)
    return 0


if __name__ == "__main__":
    sys.exit(main())
