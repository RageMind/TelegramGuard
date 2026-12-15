from __future__ import annotations

import subprocess
from unittest.mock import Mock

import pytest

from telegram_guard.recovery import RecoveryController, command_plan


@pytest.mark.parametrize(
    ("text", "name"),
    [("free -h", "memory"), ("df -h /", "disk"), ("ps", "processes"),
     ("systemctl status ssh", "ssh"), ("ss -lntu", "ports")],
)
def test_safe_read_commands(text: str, name: str) -> None:
    assert command_plan(text) == ("recovery.read", {"name": name}, None)


@pytest.mark.parametrize(
    "text",
    ["free -h; reboot", "bash -c uptime", "cat /etc/shadow", "curl example.com",
     "systemctl start --help.service", "systemctl restart ../../a.service",
     "systemctl start reboot.target", "systemctl start a.service | sh",
     "systemctl start $(id).service", "free -h && reboot"],
)
def test_reject_unknown_and_shell_syntax(text: str) -> None:
    with pytest.raises(ValueError):
        command_plan(text)


def test_mutations_require_confirmation() -> None:
    for text, action in [
        ("reboot", "recovery.reboot"),
        ("systemctl restart ssh", "recovery.ssh.restart"),
        ("systemctl start example.service", "service.start"),
    ]:
        plan = command_plan(text)
        assert plan[0] == action
        assert plan[2]


def test_reboot_disabled_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ALLOW_HOST_REBOOT", raising=False)
    controller = RecoveryController(Mock())
    with pytest.raises(PermissionError):
        controller.reboot()


def test_reboot_uses_fixed_timer_and_cancel(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ALLOW_HOST_REBOOT", "yes")
    run = Mock(return_value=subprocess.CompletedProcess([], 0, stdout="", stderr=""))
    monkeypatch.setattr("telegram_guard.recovery._run", run)
    controller = RecoveryController(Mock(systemctl="/usr/bin/systemctl"))
    active = Mock(side_effect=[False, True, False])
    monkeypatch.setattr(controller, "_active", active)
    assert controller.reboot() == {"queued": True, "seconds": 30}
    argv = run.call_args.args[0]
    assert argv[0] == "/usr/bin/systemd-run"
    assert "--on-active=30s" in argv
    assert argv[-2:] == ["/usr/bin/systemctl", "reboot"]
    assert controller.cancel_reboot() == {"cancelled": True}
    assert run.call_args.args[0] == [
        "/usr/bin/systemctl", "stop", "telegram-guard-reboot.timer"
    ]


def test_bad_sshd_config_prevents_restart(monkeypatch: pytest.MonkeyPatch) -> None:
    run = Mock()
    monkeypatch.setattr("telegram_guard.recovery._run", run)
    controller = RecoveryController(Mock())
    monkeypatch.setattr(controller, "_ssh_unit", lambda: "ssh.service")
    monkeypatch.setattr(controller, "_check_sshd", Mock(side_effect=RuntimeError("invalid")))
    with pytest.raises(RuntimeError):
        controller.restart_ssh()
    run.assert_not_called()


def test_start_requires_local_allowlist(monkeypatch: pytest.MonkeyPatch) -> None:
    system = Mock()
    system._assert_managed.side_effect = PermissionError("not allowed")
    run = Mock()
    monkeypatch.setattr("telegram_guard.recovery._run", run)
    controller = RecoveryController(system)
    with pytest.raises(PermissionError):
        controller.start_service("example.service")
    run.assert_not_called()


def test_invalid_helper_arguments_rejected() -> None:
    controller = RecoveryController(Mock())
    with pytest.raises(ValueError):
        controller.dispatch("recovery.reboot", {"argv": ["reboot"]})
    with pytest.raises(ValueError):
        controller.dispatch("recovery.read", {"name": "arbitrary"})
    with pytest.raises(PermissionError):
        controller.dispatch("recovery.unknown", {})
