"""Linux file, network and resource restrictions for the trusted offline pytest subset.

Run as a standalone script with -I -S so no project or site imports precede
filter installation. The caller must trust the checkout and its dependencies.
"""
from __future__ import annotations

import argparse
import ctypes as ct
import errno
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile

# Stable libseccomp ABI constants from seccomp.h. Use a distinct errno so
# unrelated EPERM failures on a restricted host cannot satisfy the self-test.
_ALLOW = 0x7FFF0000
_DENY = 0x00050000 | errno.EACCES
_BLOCK = (b"socket", b"connect", b"bind", b"listen", b"accept", b"accept4",
          b"sendto", b"sendmsg", b"sendmmsg", b"io_uring_setup")


def _install_filter() -> None:
    if sys.platform != "linux":
        raise RuntimeError("offline_checks requires Linux and libseccomp.so.2")
    lib = ct.CDLL("libseccomp.so.2")
    lib.seccomp_init.argtypes = [ct.c_uint32]
    lib.seccomp_init.restype = ct.c_void_p
    lib.seccomp_release.argtypes = [ct.c_void_p]
    lib.seccomp_release.restype = None
    lib.seccomp_syscall_resolve_name.argtypes = [ct.c_char_p]
    lib.seccomp_rule_add_array.argtypes = [ct.c_void_p, ct.c_uint32, ct.c_int, ct.c_uint, ct.c_void_p]
    lib.seccomp_load.argtypes = [ct.c_void_p]
    ctx = lib.seccomp_init(_ALLOW)
    if not ctx:
        raise RuntimeError("cannot initialize seccomp")
    try:
        for name in _BLOCK:
            nr = lib.seccomp_syscall_resolve_name(name)
            if nr == -1 or lib.seccomp_rule_add_array(ctx, _DENY, nr, 0, None) != 0:
                raise RuntimeError(f"cannot apply rule for {name.decode()}")
        if lib.seccomp_load(ctx) != 0:
            raise RuntimeError("cannot load seccomp filter")
    finally:
        lib.seccomp_release(ctx)


def _check_sockets() -> int:
    # Only create descriptors. Do not send traffic, resolve names or bind ports.
    cases = [(socket.AF_INET, socket.SOCK_STREAM), (socket.AF_INET6, socket.SOCK_DGRAM),
             (socket.AF_UNIX, socket.SOCK_STREAM)]
    for family, kind in cases:
        try:
            with socket.socket(family, kind):
                raise RuntimeError("socket creation unexpectedly allowed")
        except OSError as exc:
            if exc.errno != errno.EACCES:
                raise
    return len(cases)


_CPU_SECONDS = 60
_ADDRESS_SPACE = 2 * 1024**3
_WALL_SECONDS = 120
_SCRIPT = Path(__file__).resolve()
_ROOT = _SCRIPT.parents[2]


def _cap(default: int, inherited: tuple[int, int]) -> int:
    return min([default, *(value for value in inherited if value >= 0)])


def _limits():
    import resource

    return ((resource.RLIMIT_CPU, _CPU_SECONDS), (resource.RLIMIT_AS, _ADDRESS_SPACE))


def _limit_resources() -> None:
    import resource

    for kind, maximum in _limits():
        limit = _cap(maximum, resource.getrlimit(kind))
        resource.setrlimit(kind, (limit, limit))


def _restrict_files(scratch: Path) -> None:
    """Apply a Landlock ABI 3+ allowlist in the disposable worker only."""
    libc = ct.CDLL(None, use_errno=True)
    libc.syscall.restype = ct.c_long
    resolver = ct.CDLL("libseccomp.so.2").seccomp_syscall_resolve_name
    resolver.argtypes = [ct.c_char_p]

    def call(name, *args):
        nr = resolver(name)
        if nr < 0:
            raise RuntimeError(f"missing syscall {name.decode()}")
        result = libc.syscall(ct.c_long(nr), *args)
        if result < 0:
            raise OSError(ct.get_errno(), name.decode())
        return result

    if call(b"landlock_create_ruleset", None, 0, 1) < 3:
        raise RuntimeError("Landlock ABI 3+ required for file truncation control")

    # linux/landlock.h: handle all 15 ABI 3 filesystem rights, including
    # cross-directory moves and truncation. Never grant device creation.
    execute, write, read, list_dir = 1, 2, 4, 8
    handled = ct.c_uint64((1 << 15) - 1)
    regular_temp = read | list_dir | write | sum(1 << bit for bit in (4, 5, 7, 8, 12, 13, 14))

    class PathRule(ct.Structure):
        _pack_ = 1
        _fields_ = [("allowed_access", ct.c_uint64), ("parent_fd", ct.c_int32)]

    ruleset = call(b"landlock_create_ruleset", ct.byref(handled), ct.sizeof(handled), 0)

    def allow(path: Path, rights: int):
        fd = os.open(path, os.O_PATH | os.O_CLOEXEC)
        try:
            rule = PathRule(rights, fd)
            call(b"landlock_add_rule", ruleset, 1, ct.byref(rule), 0)
        finally:
            os.close(fd)

    try:
        # Python module discovery lists package names without reading root files.
        allow(_ROOT, list_dir)
        for directory in (_ROOT / "vsai", _ROOT / "tests"):
            allow(directory, read | list_dir)
        allow(_ROOT / "pyproject.toml", read)
        allow(scratch, regular_temp)
        allow(Path(sys.executable).resolve(), read | execute)
        prefix = Path(sys.executable).parent.parent
        # In Python <=3.13, -S may leave sys.prefix pointing at base Python.
        for directory in {Path("/usr/lib"), Path("/lib"), Path("/lib64"),
                          Path(sys.base_prefix) / "lib", prefix / "lib"}:
            if directory.is_dir():
                allow(directory, read | list_dir | execute)
        for file in (prefix / "pyvenv.cfg", Path("/etc/ld.so.cache"), Path("/etc/localtime"),
                     Path("/dev/urandom"), scratch.parent / "readonly"):
            if file.is_file() or file.is_char_device():
                allow(file, read)
        allow(Path("/dev/null"), read | write)
        # libseccomp in the launcher already sets no_new_privs.
        call(b"landlock_restrict_self", ruleset, 0)
    finally:
        os.close(ruleset)


def _verify_child(scratch: Path) -> str:
    import mmap
    import resource

    limits = []
    for kind, maximum in _limits():
        soft, hard = resource.getrlimit(kind)
        if soft != hard or not 0 < hard <= maximum:
            raise RuntimeError("resource limit not inherited")
        limits.append(hard)
    # Request an address range without touching any pages. The kernel should
    # reject even the reservation because the interpreter already uses space.
    try:
        with mmap.mmap(-1, limits[1], flags=mmap.MAP_PRIVATE, prot=mmap.PROT_READ):
            raise RuntimeError("address space limit not enforced")
    except OSError as exc:
        if exc.errno != errno.ENOMEM:
            raise
    # Only exercise the supervisor's disposable probe files. Never resolve
    # outside-link itself: the denial of that read is part of the check.
    if scratch.is_symlink() or scratch.name != "work" or scratch.resolve(strict=True) != Path(os.environ["TMPDIR"]):
        raise RuntimeError("unexpected probe directory")
    readonly = scratch.parent / "readonly"
    if readonly.read_bytes() != b"public":
        raise RuntimeError("read-only control unavailable")
    for path, mode in [(readonly, "ab"), (scratch.parent / "private", "rb"),
                       (scratch / "outside-link", "rb"), (scratch.parent / "new-file", "xb")]:
        try:
            with path.open(mode=mode):
                raise RuntimeError("unexpected file access")
        except PermissionError as exc:
            if exc.errno != errno.EACCES:
                raise
    sample = scratch / "write-check"
    sample.write_bytes(b"ok")
    if sample.read_bytes() != b"ok":
        raise RuntimeError("temporary storage unavailable")
    sample.unlink()
    return (f"child={_check_sockets()} files=verified cpu_seconds={limits[0]} "
            f"address_space_bytes={limits[1]}")


def _worker(scratch: Path, verify_only: bool) -> int:
    _limit_resources()
    _restrict_files(scratch)
    probe = subprocess.run(
        [sys.executable, "-I", "-S", "-c",
         "import runpy,sys,pathlib; print(runpy.run_path(sys.argv[1])['_verify_child'](pathlib.Path(sys.argv[2])))",
         str(_SCRIPT), str(scratch)],
        stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=10, check=True,
    )
    if not probe.stdout.startswith("child=3 files=verified ") or probe.stdout.strip() != _verify_child(scratch):
        raise RuntimeError("child verification incomplete")
    print("Socket creation denied: parent=3 " + probe.stdout.strip(), flush=True)
    if verify_only:
        return 0
    os.execv(sys.executable, [sys.executable, "-I", "-B", "-m", "pytest", "tests", "--confcutdir=tests",
                              "-q", "-p", "no:cacheprovider", "--strict-markers", "-m", "fast"])


def main(argv=None) -> int:
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--verify-only", action="store_true")
    args = cli.parse_args(argv)
    try:
        _install_filter()
        if _check_sockets() != 3:
            raise RuntimeError("parent socket check incomplete")
        # The supervisor owns cleanup and never imports the project.
        with tempfile.TemporaryDirectory(prefix="vsai-offline-") as tmp:
            base = Path(tmp).resolve(strict=True)
            scratch = base / "work"
            scratch.mkdir(mode=0o700)
            (base / "readonly").write_bytes(b"public")
            (base / "private").write_bytes(b"synthetic")
            (scratch / "outside-link").symlink_to(base / "private")
            env = {"PATH": os.defpath, "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1",
                   "PYTHON_DOTENV_DISABLED": "1", "HF_HUB_OFFLINE": "1",
                   "TMPDIR": str(scratch), "HOME": str(scratch), "OPENBLAS_NUM_THREADS": "1"}
            with subprocess.Popen(
                [sys.executable, "-I", "-S", "-c",
                 "import runpy,sys,pathlib; sys.exit(runpy.run_path(sys.argv[1])['_worker']("
                 "pathlib.Path(sys.argv[2]), sys.argv[3]=='verify'))",
                 str(_SCRIPT), str(scratch), "verify" if args.verify_only else "test"],
                cwd=_ROOT, env=env, stdin=subprocess.DEVNULL, start_new_session=True,
            ) as worker:
                try:
                    return worker.wait(timeout=_WALL_SECONDS)
                except (subprocess.TimeoutExpired, KeyboardInterrupt):
                    try:
                        os.killpg(worker.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    raise
    except (AttributeError, OSError, RuntimeError, subprocess.SubprocessError) as exc:
        print(f"Offline checks stopped: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
