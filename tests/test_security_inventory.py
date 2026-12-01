from __future__ import annotations

import json
import time
from unittest.mock import AsyncMock

import pytest

from telegram_guard import security_panel
from telegram_guard.bot import BotApp
from telegram_guard.security import ValidationError
from telegram_guard.security_inventory import changes, scanner_result


def finding(identifier: str, severity: str = "HIGH") -> dict:
    return {
        "id": identifier,
        "severity": severity,
        "package": "example<&",
        "installed": "1",
        "fixed": "2",
    }


@pytest.mark.asyncio
async def test_security_callback_requires_owner_private_chat():
    app = BotApp.__new__(BotApp)
    app.owner_id = 42
    app.input_modes = {}
    app._show = AsyncMock()
    for chat, actor, action in [
        (41, 41, "sec:updates:0"),
        (41, 42, "sec:updates:0"),
        (42, 42, "sec:unknown:0"),
        (42, 42, "sec:updates:-1"),
    ]:
        with pytest.raises(ValidationError):
            await app._handle_callback(chat, 1, actor, action)
    await app._handle_callback(42, 1, 42, "sec:updates:999")
    app._show.assert_awaited_once()


@pytest.mark.asyncio
async def test_alert_is_deduplicated_and_accepts_fresh_partial_results(tmp_path, monkeypatch):
    source = tmp_path / "status.json"
    monkeypatch.setattr(security_panel, "SNAPSHOT", source)
    api = AsyncMock()
    ledger = tmp_path / "alert.json"
    data = {"schema": 1, "host_scan": {"checked": int(time.time()), "findings": [finding("CVE-1")]}}
    source.write_text(json.dumps(data))
    await security_panel.notify_new(api, 42, ledger)
    api.send_message.assert_not_called()
    data["images"] = {"unavailable": {"error": "TimeoutExpired"}}
    data["host_scan"]["findings"].append(finding("CVE-2", "CRITICAL"))
    source.write_text(json.dumps(data))
    await security_panel.notify_new(api, 42, ledger)
    await security_panel.notify_new(api, 42, ledger)
    api.send_message.assert_awaited_once()
    assert api.send_message.await_args.args[0] == 42
    assert "CVE-2" in api.send_message.await_args.args[1]


def test_scanner_keeps_worst_severity_and_only_confirms_completed_history():
    raw = json.dumps(
        {
            "Results": [
                {
                    "Vulnerabilities": [
                        {"VulnerabilityID": "CVE-1", "PkgName": "p", "Severity": "LOW"},
                        {"VulnerabilityID": "CVE-1", "PkgName": "p", "Severity": "CRITICAL"},
                    ]
                }
            ]
        }
    )
    old = {"containers": [{"name": "db", "id": "old"}], "images": {"old": scanner_result(raw, 1)}}
    new = {
        "checked": 2,
        "containers": [{"name": "db", "id": "new"}],
        "images": {"new": {"checked": 2, "findings": [], "error": "timeout"}},
    }
    assert changes(old, new) == []
    del new["images"]["new"]["error"]
    assert changes(old, new)[0]["severity"] == "CRITICAL"
