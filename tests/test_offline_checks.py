"""The Linux guard is exercised only in a disposable subprocess."""
import errno
import socket
import subprocess
import sys
from pathlib import Path

import pytest

from vsai.web import offline_checks

pytestmark = pytest.mark.fast


@pytest.mark.parametrize("cause", [OSError("library unavailable"), RuntimeError("filter rejected")])
def test_filter_failure_never_runs_tests(monkeypatch, cause):
    def fail():
        raise cause

    monkeypatch.setattr(offline_checks, "_install_filter", fail)
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: pytest.fail("unexpected subprocess"))
    assert offline_checks.main([]) != 0


def test_unrelated_socket_error_is_not_a_pass(monkeypatch):
    def denied(*args):
        raise PermissionError(errno.EPERM, "ambient policy")

    monkeypatch.setattr(socket, "socket", denied)
    with pytest.raises(PermissionError):
        offline_checks._check_sockets()


@pytest.mark.skipif(sys.platform != "linux", reason="Linux seccomp only")
def test_kernel_filter_is_inherited_after_exec():
    script = Path(offline_checks.__file__).resolve()
    proc = subprocess.run(
        [sys.executable, "-I", "-S", str(script), "--verify-only"],
        text=True, capture_output=True, timeout=15, check=True,
    )
    assert "parent=3 child=3" in proc.stdout
    assert "files=verified" in proc.stdout
    assert "cpu_seconds=" in proc.stdout and "address_space_bytes=" in proc.stdout


def test_failed_child_probe_aborts_before_pytest(monkeypatch, tmp_path):
    calls = []

    def incomplete(command, **kwargs):
        calls.append(command)
        assert "pytest" not in command
        return subprocess.CompletedProcess(command, 0, stdout="2\n")

    monkeypatch.setattr(offline_checks, "_limit_resources", lambda: None)
    monkeypatch.setattr(offline_checks, "_restrict_files", lambda *args: None)
    monkeypatch.setattr(subprocess, "run", incomplete)
    with pytest.raises(RuntimeError, match="child verification"):
        offline_checks._worker(tmp_path, False)
    assert len(calls) == 1


def test_budget_keeps_stricter_parent_caps():
    assert offline_checks._cap(60, (-1, -1)) == 60
    assert offline_checks._cap(60, (30, 90)) == 30
    assert offline_checks._cap(60, (0, 0)) == 0


def test_filesystem_failure_stops_before_test_import(monkeypatch, tmp_path):
    def fail(*args):
        raise OSError("filesystem restriction unavailable")

    monkeypatch.setattr(offline_checks, "_restrict_files", fail)
    monkeypatch.setattr(offline_checks, "_limit_resources", lambda: None)
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **k: pytest.fail("unexpected subprocess"))
    with pytest.raises(OSError, match="filesystem restriction"):
        offline_checks._worker(tmp_path, False)


@pytest.mark.skipif(sys.platform != "linux", reason="Linux resource limits")
def test_real_process_preserves_lower_limits_and_removes_scratch(tmp_path):
    script = Path(offline_checks.__file__).resolve()
    proc = subprocess.run(
        [sys.executable, "-I", "-S", "-c",
         "import os,resource,sys; "
         "resource.setrlimit(resource.RLIMIT_CPU,(5,5)); "
         "resource.setrlimit(resource.RLIMIT_AS,(268435456,268435456)); "
         "os.execv(sys.executable,[sys.executable,'-I','-S',sys.argv[1],'--verify-only'])",
         str(script)],
        env={"TMPDIR": str(tmp_path)}, text=True, capture_output=True, timeout=15, check=True,
    )
    assert "cpu_seconds=5 address_space_bytes=268435456" in proc.stdout
    assert not list(tmp_path.glob("vsai-offline-*"))


@pytest.mark.skipif(sys.platform != "linux", reason="Linux process groups")
def test_timeout_stops_only_the_test_group_and_cleans_up(tmp_path, monkeypatch):
    import signal

    stopped = []

    class HangingWorker:
        pid = 999
        def __init__(self, *args, **kwargs):
            assert kwargs["start_new_session"]
            assert "SYNTHETIC_PARENT_ONLY" not in kwargs["env"]
            assert Path(kwargs["env"]["TMPDIR"]).is_dir()

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def wait(self, timeout):
            raise subprocess.TimeoutExpired("simulated", timeout)

    monkeypatch.setattr(offline_checks.tempfile, "tempdir", str(tmp_path))
    monkeypatch.setattr(offline_checks, "_install_filter", lambda: None)
    monkeypatch.setattr(offline_checks, "_check_sockets", lambda: 3)
    monkeypatch.setenv("SYNTHETIC_PARENT_ONLY", "not-inherited")
    monkeypatch.setattr(subprocess, "Popen", HangingWorker)
    monkeypatch.setattr(offline_checks.os, "killpg", lambda pid, sig: stopped.append((pid, sig)))
    assert offline_checks.main([]) == 2
    assert stopped == [(HangingWorker.pid, signal.SIGKILL)]
    assert not list(tmp_path.iterdir())
