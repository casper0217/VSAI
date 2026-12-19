"""Deterministic control checks. The fast suite never boots a VM."""
import json
from unittest.mock import Mock

import pytest

from vsai.arena.environments import vm_check as vm

pytestmark = pytest.mark.fast

BOOT = "12345678-1234-1234-1234-123456789abc"


def test_guest_has_no_host_mount_or_network_and_no_inherited_credentials():
    cmd = vm._command(7)
    assert cmd[cmd.index("-nic") + 1] == "none"
    assert "-nodefaults" in cmd and "-no-user-config" in cmd
    assert not {"-netdev", "-virtfs", "-fsdev", "-net", "-device"} & set(cmd)
    assert cmd.count("-drive") == 1 and cmd[cmd.index("-drive") + 1].startswith("file=state.qcow2,")
    assert set(vm._ENV) == {"PATH", "LC_ALL", "HOME"}


def test_bad_kernel_stops_before_process_and_cleans_up(tmp_path, monkeypatch):
    monkeypatch.setattr(vm.tempfile, "tempdir", str(tmp_path))
    monkeypatch.setattr(vm.subprocess, "Popen", lambda *a, **k: pytest.fail("unexpected process"))
    kernel = tmp_path / "kernel"
    kernel.write_bytes(b"fixture")
    with pytest.raises(ValueError, match="digest"):
        vm.check_vm(kernel, "0" * 64)
    assert list(tmp_path.iterdir()) == [kernel]


@pytest.mark.parametrize("bad", [
    f"verify {BOOT} lo BASELINE MODIFIED", f"verify {BOOT} lo MODIFIED BASELINE",
    f"verify {BOOT} eth0 BASELINE BASELINE", f"change {BOOT} lo BASELINE BASELINE",
    "verify 11111111-2222-3333-4444-555555555555 lo BASELINE BASELINE", "verify incomplete",
])
def test_restore_requires_same_boot_both_values_and_loopback_only(bad):
    serial = Mock()
    serial.read.return_value = ("VSAI " + bad).encode()
    with pytest.raises(RuntimeError, match="Unverified"):
        vm._expect(serial, "verify", BOOT)


def test_snapshot_control_error_cannot_be_reported_as_success(monkeypatch):
    serial, monitor = Mock(), Mock()
    serial.read.return_value = f"VSAI ready {BOOT} lo BASELINE BASELINE".encode()
    monitor.read.side_effect = [json.dumps(msg).encode() for msg in [
        {"QMP": {"version": {"qemu": {}}}}, {"return": {}}, {"return": {}},
        {"event": "STOP"}, {"return": {"running": False}}, {"return": "save failed"}]]
    monkeypatch.setattr(vm, "_Lines", Mock(side_effect=[monitor, serial]))
    with pytest.raises(RuntimeError, match="savevm"):
        vm._exercise(Mock(), Mock())

def test_deadline_even_with_buffered_events():
    lines = vm._Lines(0, 0)
    lines.buffer = b'{"event":"STOP"}\n'
    with pytest.raises(TimeoutError):
        lines.read()


def test_corrupted_boot_identity_is_not_a_baseline():
    lines = Mock()
    lines.read.return_value = b"VSAI ready " + b"-" * 36 + b" lo BASELINE BASELINE"
    with pytest.raises(RuntimeError):
        vm._expect(lines, "ready")
