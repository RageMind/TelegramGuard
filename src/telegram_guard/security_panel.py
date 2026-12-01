from __future__ import annotations

import datetime as dt
import html
import json
import os
import tempfile
import time
from pathlib import Path
from typing import Any

from telegram_guard.security_inventory import MODES, read_snapshot
from telegram_guard.telegram_api import TelegramAPI
from telegram_guard.telegram_ui import button, keyboard, screen

SNAPSHOT = Path("/var/lib/telegram-guard-security/status.json")
TABS = {
    "summary": "Обзор",
    "findings": "Уязвимости",
    "updates": "Обновления",
    "projects": "Проекты",
    "containers": "Контейнеры",
    "domains": "Домены",
    "mail": "Почта",
    "backups": "Резервные копии",
    "services": "Службы",
    "access": "Доступ",
    "certs": "Сертификаты",
    "history": "Исправления",
}


def safe(value: object, size: int = 105) -> str:
    return html.escape(str(value)[:size], quote=False)


def timestamp(value: int) -> str:
    return dt.datetime.fromtimestamp(value, tz=dt.UTC).strftime("%d.%m %H:%M UTC")


def scan_fresh(result: dict[str, Any], now: int) -> bool:
    return (
        bool(result.get("checked"))
        and not result.get("error")
        and now - result["checked"] <= 172800
    )


def findings(data: dict[str, Any], fresh_at: int | None = None) -> list[dict[str, Any]]:
    groups: dict[str, set[str]] = {}
    for row in data.get("containers", []):
        if row["status"] == "running":
            groups.setdefault(row["id"], set()).add(row.get("project") or row["name"].lstrip("/"))
    output = []
    for image, projects in groups.items():
        result = data.get("images", {}).get(image, {})
        if fresh_at is not None and not scan_fresh(result, fresh_at):
            continue
        for item in result.get("findings", []):
            output.append({**item, "component": ", ".join(sorted(projects))})
    host_scan = data.get("host_scan", {})
    if fresh_at is None or scan_fresh(host_scan, fresh_at):
        for item in host_scan.get("findings", []):
            output.append({**item, "component": "Ubuntu · VPS"})
    return sorted(output, key=lambda x: (MODES.get(x["severity"], 4), x["id"], x["component"]))


def report(data: dict[str, Any], tab: str, page: int) -> tuple[str, dict[str, Any]]:
    rows = []
    now = int(time.time())
    vulns = findings(data)
    images = data.get("images", {})
    host_scan = data.get("host_scan", {})
    host_fresh = scan_fresh(host_scan, now)
    if not data:
        rows = ["Снимок ещё не получен. Проверьте службу сбора на VPS."]
    elif tab == "summary":
        status = "Снимок актуален" if now - data["checked"] < 2700 else "Снимок устарел"
        counts = {level: sum(f["severity"] == level for f in vulns) for level in MODES}
        updates = data.get("updates", [])
        incomplete = sum(not scan_fresh(x, now) for x in images.values())
        rows = [
            f"<b>{status}</b> · {timestamp(data['checked'])}",
            "Версии · " + " · ".join(
                f"{safe(name)} {safe(version)}"
                for name, version in sorted(data.get("versions", {}).items())
            ),
            f"Ядро <code>{safe(data['kernel'])}</code>",
            f"Перезагрузка {'требуется' if data.get('reboot') else 'не отмечена'}",
            "Уязвимости · " + " / ".join(f"{name} {count}" for name, count in counts.items()),
            f"Образы без свежей проверки · {incomplete} из {len(images)}",
            (
                "Проверка пакетов Ubuntu · "
                + (
                    f"{host_scan.get('packages', 0)} пакетов · {timestamp(host_scan['checked'])}"
                    if host_fresh
                    else "нет свежего результата"
                )
            ),
            f"APT · {len(updates)} пакетов, "
            f"из них {sum(x['security'] for x in updates)} из security",
            f"Контейнеры · {len(data.get('containers', []))} · "
            f"Службы · {len(data.get('services', []))}",
        ]
        if data.get("errors"):
            rows.append("⚠ Ошибки сбора · " + safe(", ".join(data["errors"])))
    elif tab == "findings":
        rows = [
            f"<b>{safe(x['severity'])} · {safe(x['id'])}</b>\n"
            f"{safe(x['component'])} · {safe(x['package'])} "
            f"{safe(x['installed'], 36)}\n"
            f"Исправление · {safe(x['fixed'], 68) if x['fixed'] else 'в базе сканера не указано'}"
            for x in vulns
        ]
        for image, result in images.items():
            if not scan_fresh(result, now):
                rows.insert(0, f"⚠ Образ <code>{safe(image[7:19])}</code> · нет свежего результата")
        if not host_fresh:
            rows.insert(0, "⚠ Ubuntu · нет свежего результата")
    elif tab == "updates":
        rows = [
            f"{'🔒 ' if x['security'] else ''}<code>{safe(x['package'])}</code> · "
            f"{safe(x['installed'], 48)} → {safe(x['candidate'], 48)}"
            + (" · отложено APT" if x.get("kept_back") else "")
            for x in data.get("updates", [])
        ]
    elif tab == "projects":
        projects: dict[str, list[dict[str, Any]]] = {}
        for item in data.get("containers", []):
            projects.setdefault(item.get("project") or "отдельные службы", []).append(item)
        rows = [
            f"<b>{safe(name)}</b> · {sum(x['status'] == 'running' for x in items)}/{len(items)} "
            "работает"
            + (" · ⚠ есть сбой" if any(
                x['status'] != 'running' or x.get('health') == 'unhealthy' for x in items
            ) else "")
            for name, items in sorted(projects.items())
        ]
    elif tab == "containers":
        rows = [
            f"<b>{safe(x['name'].lstrip('/'))}</b>\n"
            f"{safe(x['project'] or 'отдельный контейнер')} · {safe(x['status'])}"
            + (f" · {safe(x['health'])}" if x.get("health") else "")
            for x in sorted(
                data.get("containers", []), key=lambda x: (x["project"] or "", x["name"])
            )
        ]
    elif tab == "services":
        rows = [
            f"<code>{safe(x['name'])}</code> · {safe(x['state'])}/{safe(x['sub'])}"
            for x in data.get("services", [])
        ]
    elif tab == "access":
        info = data.get("access", {})
        if info:
            rows = [
                f"SSH только по ключу · {'да' if info['key_only'] else 'проверить'}",
                f"PAM TelegramGuard · {'включён' if info['pam'] else 'проверить'}",
                f"Строгий режим · {'включён' if info['strict'] else 'проверить'}",
                "Таблица nftables TelegramGuard · "
                + ("есть" if info.get("firewall") else "проверить"),
                f"Таблица nftables RDP · {'есть' if info.get('rdp_firewall') else 'проверить'}",
            ]
            rows.extend(
                f"<code>{safe(x['path'])}</code> · {safe(x['mode'])} {'✓' if x['private'] else '⚠'}"
                for x in info.get("files", [])
            )
    elif tab in {"certs", "domains"}:
        rows = [
            f"<code>{safe(x['host'])}</code> · "
            + (
                f"до {timestamp(x['expires'])}"
                if x["valid"]
                else f"⚠ {safe(x.get('error', 'ошибка'))}"
            )
            for x in data.get("certificates", [])
        ]
    elif tab == "mail":
        mail = data.get("mail", {})
        rows = [
            "Служба · " + ("работает" if mail.get("running") else "недоступна"),
            f"Писем в очереди · {mail.get('queued', 'не проверено')}",
            f"Отложено за 5 ч · {mail.get('deferred_5h', 'не проверено')}",
            f"Возвратов за 5 ч · {mail.get('bounced_5h', 'не проверено')}",
        ]
        if "mail" in data.get("errors", {}):
            rows.append("⚠ Ошибка проверки почтовой очереди")
    elif tab == "backups":
        backup = data.get("backups", {})
        rows = [
            "Расписание · " + ("включено" if backup.get("enabled") else "проверить"),
            f"Зашифрованных копий · {backup.get('encrypted_count', 'не проверено')}",
        ]
        if backup.get("latest_at"):
            rows.append(
                f"Последняя · {timestamp(backup['latest_at'])} · "
                f"{backup['latest_bytes'] // 1024} КиБ"
            )
        if backup.get("mail_attachment_warning"):
            rows.append("⚠ Последний архив близок к лимиту почтового вложения")
        if "backups" in data.get("errors", {}):
            rows.append("⚠ Ошибка проверки резервных копий")
    elif tab == "history":
        rows = [
            f"{timestamp(x['at'])} · {safe(x['component'])}\n"
            f"{safe(x['id'])} · отсутствует в повторном скане"
            for x in reversed(data.get("history", []))
        ]
        rows[:0] = [
            f"{timestamp(x['at'])} · <b>{safe(x['title'])}</b>\n{safe(x['detail'], 210)}"
            for x in reversed(data.get("manual_history", []))
        ]
    per_page = 10
    pages = max(1, (len(rows) + per_page - 1) // per_page)
    page = min(max(0, page), pages - 1)
    nav = [
        [button(TABS[k], f"sec:{k}:0") for k in group]
        for group in (
            ("summary", "findings", "updates"),
            ("projects", "containers", "domains"),
            ("mail", "backups", "services"),
            ("access", "history"),
        )
    ]
    if tab == "access":
        nav.extend(
            [
                [
                    button("Сетевой список IP", "ui:accesslist"),
                    button("Доверие SSH", "ui:ssh_ip_trust"),
                ],
                [
                    button("Активные сессии", "ui:sessions"),
                    button("Управление доступом", "ui:access"),
                ],
            ]
        )
    nav.append(
        [button("События", "ui:events"), button("Журнал", "audit:0"), button("Главная", "ui:home")]
    )
    if pages > 1:
        nav.append(
            [
                button("←", f"sec:{tab}:{max(0, page - 1)}"),
                button(f"{page + 1}/{pages}", f"sec:{tab}:{page}"),
                button("→", f"sec:{tab}:{min(page + 1, pages - 1)}"),
            ]
        )
    content = (
        "\n\n".join(rows[page * per_page : (page + 1) * per_page])
        or "Нет записей в текущем снимке."
    )
    return screen("Безопасность · " + TABS[tab], content), keyboard(*nav)


def alert_state(path: Path) -> set[str] | None:
    try:
        return set(json.loads(path.read_text()))
    except (OSError, ValueError, TypeError):
        return None


def remember_alerts(path: Path, keys: set[str]) -> None:
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as out:
        temp = Path(out.name)
        json.dump(sorted(keys), out)
    try:
        os.chmod(temp, 0o600)
        temp.replace(path)
    finally:
        temp.unlink(missing_ok=True)


async def notify_new(api: TelegramAPI, owner: int | None, path: Path) -> None:
    if owner is None:
        return
    data = read_snapshot(SNAPSHOT)
    if not data:
        return
    now = int(time.time())
    scans = [*data.get("images", {}).values(), data.get("host_scan", {})]
    complete = not data.get("errors", {}).get("containers") and all(
        scan_fresh(x, now) for x in scans
    )
    current = {
        f"{x['component']}|{x['id']}|{x['package']}": x for x in findings(data, fresh_at=now)
    }
    keys = set(current)
    previous = alert_state(path)
    if previous is None and not complete:
        return
    if previous is not None:
        added = [item for key, item in current.items() if key not in previous]
        if added:
            rows = [f"Обнаружено новых записей · {len(added)}"]
            rows.extend(
                f"{safe(x['severity'])} · {safe(x['id'])} · {safe(x['component'])}"
                for x in added[:12]
            )
            await api.send_message(
                owner,
                screen("Новые уязвимости VPS", "\n".join(rows)),
                keyboard([button("Реестр", "sec:findings:0")]),
            )
        if not complete:
            keys |= previous
    if previous != keys:
        remember_alerts(path, keys)
