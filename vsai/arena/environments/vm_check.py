"""Opt-in Linux/QEMU check of disposable Arena state. No application or network.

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

# No shell input or external workload. Only the two literal verbs below are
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
write_state() {
    printf '%s' "$1" > /memory
    busybox dd if=/memory of=/dev/vda bs=8 count=1 conv=fsync 2>/dev/null
}
state() {
    set -- /sys/class/net/*
    [ "$#" = 1 ] && [ "$1" = /sys/class/net/lo ] || exit 1
    ram=$(busybox cat /memory)
    disk=$(busybox dd if=/dev/vda bs=512 count=1 iflag=direct 2>/dev/null | busybox head -c 8)
    echo "VSAI $phase $boot lo $ram $disk"
}
write_state BASELINE
phase=ready
state
while read -r phase; do
    case "$phase" in
        change) write_state MODIFIED ;;
        verify) ;;
        *) exit 1 ;;
    esac
    state
done
"""

_ENV = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "HOME": "/nonexistent"}
_TIMEOUT = 90


def _prepare(root: Path, kernel: Path, expected: str) -> str:
    if not re.fullmatch("[a-f0-9]{64}", expected) or not kernel.is_file():
        raise ValueError("A trusted kernel and a full lowercase SHA-256 are required")
    if not 0 < kernel.stat().st_size <= 128 * 1024 * 1024:
        raise ValueError("Expected a bootable kernel of at most 128 MiB")
    copy = root / "kernel"
    shutil.copyfile(kernel, copy)
    if hashlib.sha256(copy.read_bytes()).hexdigest() != expected:
        raise ValueError("Kernel digest mismatch")
    for name in ("bin", "dev", "proc", "sys"):
        (root / name).mkdir()
    shutil.copyfile("/usr/bin/busybox", root / "bin/busybox")
    (root / "bin/busybox").chmod(0o755)
    (root / "init").write_bytes(_INIT)
    (root / "init").chmod(0o755)
    files = b"bin\nbin/busybox\ndev\nproc\nsys\ninit\n"
    for name in files.decode().splitlines():
        os.utime(root / name, (0, 0))
    with (root / "initrd").open("xb") as out:
        subprocess.run(["cpio", "--quiet", "-o", "-H", "newc", "--reproducible", "--owner=0:0"],
                       cwd=root, env=_ENV, input=files, stdout=out, timeout=10, check=True)
    subprocess.run(["qemu-img", "create", "-q", "-f", "qcow2", "state.qcow2", "16M"],
                   cwd=root, env=_ENV, stdin=subprocess.DEVNULL, timeout=10, check=True)
    return hashlib.sha256((root / "initrd").read_bytes()).hexdigest()


def _command(console_fd: int) -> list[str]:
    return [
        "qemu-system-x86_64", "-no-user-config", "-nodefaults", "-display", "none",
        "-machine", "pc,accel=tcg", "-cpu", "max", "-smp", "1", "-m", "512M",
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
    expected = "MODIFIED" if phase == "change" else "BASELINE"
    while True:
        line = lines.read()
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


def _exercise(process, console: socket.socket) -> dict:
    deadline = time.monotonic() + _TIMEOUT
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

    def snapshot(action):
        qmp("stop")
        if qmp("query-status")["running"]:
            raise RuntimeError("VM did not pause")
        if qmp("human-monitor-command", **{"command-line": f"{action} baseline"}):
            raise RuntimeError(f"Snapshot operation failed at {action}")
        qmp("cont")

    qmp("qmp_capabilities")
    boot = _expect(serial, "ready")
    snapshot("savevm")
    console.sendall(b"change\n")
    _expect(serial, "change", boot)
    snapshot("loadvm")
    console.sendall(b"verify\n")
    _expect(serial, "verify", boot)
    qmp("quit")
    if process.wait(timeout=5):
        raise RuntimeError("VM did not exit cleanly")
    return {"qemu": ".".join(str(version[k]) for k in ("major", "minor", "micro")),
            "acceleration": "tcg", "guest_interfaces": ["lo"], "same_boot": True,
            "memory_and_disk": ["BASELINE", "MODIFIED", "BASELINE"]}


def check_vm(kernel: Path, expected_sha256: str) -> dict:
    start = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="vsai-vm-") as tmp:
        root = Path(tmp)
        initrd_sha256 = _prepare(root, kernel, expected_sha256)
        # Only an anonymous local socket pair, without a listening port or filesystem path.
        host, guest = socket.socketpair(socket.AF_UNIX)
        with host, guest, subprocess.Popen(
            _command(guest.fileno()), cwd=root, env=_ENV, stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, bufsize=0, pass_fds=(guest.fileno(),),
        ) as process:
            guest.close()
            try:
                result = _exercise(process, host)
            finally:
                if process.poll() is None:
                    process.kill()
        # Read the active disk after shutdown, independently of guest RAM and console output.
        subprocess.run(["qemu-img", "dd", "-f", "qcow2", "if=state.qcow2", "of=sector",
                        "bs=512", "count=1"], cwd=root, env=_ENV, stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL, timeout=10, check=True)
        if (root / "sector").read_bytes() != b"BASELINE" + bytes(504):
            raise RuntimeError("The active disk did not return to its initial state")
    return dict(result, disk_checked_after_shutdown=True,
                kernel_sha256=expected_sha256, initrd_sha256=initrd_sha256,
                elapsed_seconds=round(time.monotonic() - start, 2))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernel", type=Path, required=True)
    parser.add_argument("--sha256", required=True)
    args = parser.parse_args()
    try:
        print(json.dumps(check_vm(args.kernel, args.sha256), indent=2))
    except (ValueError, RuntimeError, OSError, subprocess.SubprocessError, KeyError) as exc:
        print(f"VM check incomplete: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
