from __future__ import annotations

import asyncio
import json
from unittest.mock import AsyncMock

import pytest

from telegram_guard.bot import BotApp
from telegram_guard.security import ValidationError
from telegram_guard.ssh_approval import SshApprovalBroker
from telegram_guard.ssh_ip_allowlist import SshIpAllowlist
from telegram_guard.ssh_trust import SshTrustStore
from telegram_guard.state import StateStore


def test_ip_allowlist_persistence_owner_expiry_and_legacy(tmp_path, monkeypatch):
    db = str(tmp_path / "bot.sqlite3")
    audit = StateStore(db)
    legacy = SshTrustStore(db)
    allowlist = SshIpAllowlist(db)
    legacy.grant("root", "203.0.113.20", "sshd", 3600, 42)
    assert allowlist.contains("203.0.113.20", "root", 42)
    assert not allowlist.contains("203.0.113.20", "other", 42)
    now = 10000000
    monkeypatch.setattr("telegram_guard.ssh_ip_allowlist.time.time", lambda: now)
    assert allowlist.add("::ffff:203.0.113.31", None, 42) == "203.0.113.31"
    allowlist.add("2001:0db8::31", 60, 42)
    assert allowlist.contains("::ffff:203.0.113.31", "owner", 42)
    assert not allowlist.contains("203.0.113.31", "owner", 43)
    assert SshIpAllowlist(db).contains("2001:db8::31", "other", 42)
    now += 60
    assert not allowlist.contains("2001:db8::31", "owner", 42)
    assert allowlist.remove("203.0.113.31", 42) == 1
    assert not allowlist.contains("203.0.113.31", "owner", 42)
    for bad in ("203.0.113.0/24", "::ffff:127.0.0.1", "fe80::1%eth0"):
        with pytest.raises(ValidationError):
            allowlist.add(bad, 60, 42)
    assert [row["outcome"] for row in audit.recent_audit()] == ["removed", "added", "added"]


@pytest.mark.asyncio
async def test_bot_list_add_remove_owner_private_only(tmp_path):
    db = str(tmp_path / "bot.sqlite3")
    app = BotApp.__new__(BotApp)
    app.owner_id = 42
    app.state = StateStore(db)
    app.ssh_trust = SshTrustStore(db)
    app.ssh_ip_allowlist = SshIpAllowlist(db)
    app._show = AsyncMock()
    with pytest.raises(ValidationError):
        await app._manage_ssh_ips(43, 43, ["add", "2001:db8::25"])
    with pytest.raises(ValidationError):
        await app._manage_ssh_ips(43, 42, ["list"])
    await app._manage_ssh_ips(42, 42, ["add", "2001:db8::25", "permanent"])
    assert app.ssh_ip_allowlist.contains("2001:db8::25", "root", 42)
    await app._manage_ssh_ips(42, 42, ["list"])
    await app._manage_ssh_ips(42, 42, ["remove", "2001:db8::25"])
    assert not app.ssh_ip_allowlist.contains("2001:db8::25", "root", 42)


@pytest.mark.asyncio
async def test_store_error_requires_normal_approval(tmp_path, monkeypatch):
    decisions = []

    def broken(_request):
        raise OSError("temporary storage failure")

    async def notify(token, _request):
        broker.decide(token, "deny")

    async def result(_token, _request, decision):
        decisions.append(decision)

    broker = SshApprovalBroker(str(tmp_path / "approval.sock"), 2, notify, result, is_trusted=broken)
    monkeypatch.setattr(broker, "_peer_is_root", lambda _writer: True)
    await broker.start()
    try:
        reader, writer = await asyncio.open_unix_connection(str(broker.socket_path))
        writer.write(b'{"version":1,"user":"root","remote_ip":"2001:db8::5","service":"sshd"}\n')
        await writer.drain()
        assert json.loads(await reader.readline()) == {"ok": False, "decision": "deny"}
        assert decisions == ["deny"]
        writer.close()
        await writer.wait_closed()
    finally:
        await broker.close()
