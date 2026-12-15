"""Bounded recovery operations; no user-controlled executable or shell."""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from telegram_guard.security import bounded, validate_unit
from telegram_guard.system_info import SystemController, _run

_REBOOT_TIMER = "telegram-guard-reboot.timer"
_REBOOT_UNIT = "telegram-guard-reboot"
_SSH_UNITS = ("ssh.service", "sshd.service")


def command_plan(text: str) -> tuple[str, dict[str, Any], str | None]:
    """Translate a small, explicit command vocabulary to typed helper operations."""
    value = " ".join(text.strip().split())
    fixed = {
        "uptime": "uptime", "free": "memory", "free -h": "memory",
        "df": "disk", "df -h": "disk", "df -h /": "disk",
        "ps": "processes", "top": "processes", "ss -lntu": "ports",
        "systemctl --failed": "failed", "who": "sessions",
        "ssh": "ssh", "sshd -t": "ssh",
        "systemctl status ssh": "ssh", "systemctl status ssh.service": "ssh",
        "journalctl -u ssh": "ssh_events",
        "journalctl -u ssh -n 40": "ssh_events",
    }
    if value in fixed:
        return "recovery.read", {"name": fixed[value]}, None
    if value in {"reboot", "systemctl reboot"}:
        return "recovery.reboot", {}, "Перезагрузить VPS через 30 секунд?"
    if value in {"systemctl restart ssh", "systemctl restart ssh.service",
                 "systemctl restart sshd", "systemctl restart sshd.service"}:
        return "recovery.ssh.restart", {}, "Проверить конфигурацию и перезапустить SSH?"
    parts = value.split()
    if len(parts) == 3 and parts[0] == "systemctl" and parts[1] in {
        "status", "start", "restart"
    }:
        unit = validate_unit(parts[2])
        if unit.startswith("-") or not unit.endswith(".service"):
            raise ValueError("Укажите разрешённый сервис с окончанием .service")
        op = parts[1]
        if op == "status":
            return "service.status", {"unit": unit}, None
        return f"service.{op}", {"unit": unit}, f"Выполнить {op} для {unit}?"
    raise ValueError("Команда не входит в каталог. Откройте список допустимых команд.")


def _size(n: int) -> str:
    return f"{n / (1024 ** 3):.2f} GiB"


class RecoveryController:
    def __init__(self, system: SystemController) -> None:
        self.system = system

    @property
    def reboot_allowed(self) -> bool:
        return os.environ.get("ALLOW_HOST_REBOOT", "no").strip().lower() == "yes"

    def _active(self, unit: str) -> bool:
        result = _run(
            [self.system.systemctl, "is-active", unit],
            timeout=3, check=False,
        )
        return result.stdout.strip() == "active"

    def _ssh_unit(self) -> str:
        for unit in _SSH_UNITS:
            result = _run(
                [self.system.systemctl, "show", unit, "-p", "LoadState", "--value"],
                timeout=3, check=False,
            )
            if result.stdout.strip() == "loaded":
                return unit
        raise RuntimeError("SSH service is not loaded")

    def _check_sshd(self) -> str:
        if not Path("/usr/sbin/sshd").is_file():
            raise RuntimeError("OpenSSH server is unavailable")
        result = _run(["/usr/sbin/sshd", "-t"], timeout=4, check=False)
        if result.returncode:
            raise RuntimeError("sshd -t failed; configuration unchanged")
        return "OK"

    def status(self) -> dict[str, Any]:
        host = self.system.host_status()
        return {
            "host": host["hostname"],
            "uptime": host["uptime_seconds"],
            "memory_available": host["memory_available"],
            "disk_free": host["disk_free"],
            "load": host["load_1"],
            "reboot_allowed": self.reboot_allowed,
            "reboot_pending": self._active(_REBOOT_TIMER),
        }

    def read(self, name: str) -> str:
        if name in {"uptime", "memory", "disk"}:
            h = self.system.host_status()
            if name == "uptime":
                return (f"{h['hostname']}\nUptime: {h['uptime_seconds']} s\n"
                        f"Load: {h['load_1']} / {h['load_5']} / {h['load_15']}\n"
                        f"CPU: {h['cpu_count']} · Processes: {h['process_count']}")
            if name == "memory":
                return (f"RAM total: {_size(h['memory_total'])}\n"
                        f"RAM available: {_size(h['memory_available'])}\n"
                        f"Swap total: {_size(h['swap_total'])}\n"
                        f"Swap free: {_size(h['swap_free'])}")
            return (f"/ total: {_size(h['disk_total'])}\n"
                    f"/ free: {_size(h['disk_free'])}\n"
                    f"Free inodes: {h['inode_free']} / {h['inode_total']}")
        if name == "processes":
            # Never include arguments, environment variables or command output.
            result = _run(
                ["/usr/bin/ps", "-eo", "pid,comm,pcpu,pmem", "--sort=-pmem"],
                timeout=4, max_output=8000,
            )
            return bounded("\n".join(result.stdout.splitlines()[:16]), 2000)
        if name == "ports":
            rows = self.system.network_status()["listeners"]
            return bounded("\n".join(
                f"{p['proto']} {p['local']}" for p in rows
            ) or "No listeners reported", 2000)
        if name == "failed":
            result = _run(
                [self.system.systemctl, "--failed", "--no-legend", "--plain"],
                timeout=5,
            )
            return bounded(result.stdout or "No failed units", 2000)
        if name == "sessions":
            return bounded(self.system.sessions(), 2000)
        if name == "ssh_events":
            h = self.system.ssh_summary(60)
            return "\n".join(f"{key}: {value}" for key, value in h.items())
        if name == "ssh":
            unit = self._ssh_unit()
            service = self._active(unit)
            listener = self._active("ssh.socket")
            try:
                check = self._check_sshd()
            except RuntimeError as exc:
                check = str(exc)
            return (f"{unit}: {'active' if service else 'not active'}\n"
                    f"ssh.socket: {'active' if listener else 'not active'}\n"
                    f"sshd -t: {check}\n"
                    f"Configured port: {self.system.config.ssh_port}\n"
                    "PAM and firewall rules are not modified.")
        raise ValueError("unknown recovery diagnostic")

    def restart_ssh(self) -> dict[str, Any]:
        unit = self._ssh_unit()
        self._check_sshd()
        _run([self.system.systemctl, "--no-block", "restart", unit], timeout=5)
        return {"queued": True, "unit": unit}

    def start_service(self, unit: str) -> dict[str, Any]:
        unit = validate_unit(unit)
        if unit.startswith("-") or not unit.endswith(".service"):
            raise ValueError("invalid service")
        self.system._assert_managed(unit)
        _run([self.system.systemctl, "--no-block", "start", unit], timeout=5)
        return {"queued": True, "unit": unit}

    def reboot(self) -> dict[str, Any]:
        if not self.reboot_allowed:
            raise PermissionError("Host reboot is disabled in local helper configuration")
        if self._active(_REBOOT_TIMER):
            raise RuntimeError("Reboot already scheduled")
        _run(
            ["/usr/bin/systemd-run", "--quiet", "--collect", "--on-active=30s",
             "--timer-property=AccuracySec=1s", f"--unit={_REBOOT_UNIT}",
             "/usr/bin/systemctl", "reboot"],
            timeout=5,
        )
        return {"queued": True, "seconds": 30}

    def cancel_reboot(self) -> dict[str, Any]:
        if not self._active(_REBOOT_TIMER):
            return {"cancelled": False}
        _run([self.system.systemctl, "stop", _REBOOT_TIMER], timeout=5)
        return {"cancelled": not self._active(_REBOOT_TIMER)}

    def dispatch(self, action: str, args: dict[str, Any]) -> Any:
        if action == "recovery.read" and set(args) == {"name"}:
            return self.read(str(args["name"]))
        if action == "service.start" and set(args) == {"unit"}:
            return self.start_service(str(args["unit"]))
        if args:
            raise ValueError("unexpected recovery arguments")
        if action == "recovery.status":
            return self.status()
        if action == "recovery.ssh.restart":
            return self.restart_ssh()
        if action == "recovery.reboot":
            return self.reboot()
        if action == "recovery.reboot.cancel":
            return self.cancel_reboot()
        raise PermissionError("unknown recovery operation")
