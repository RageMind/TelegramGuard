from __future__ import annotations

import ipaddress
import json
import sqlite3
import time
from contextlib import closing
from pathlib import Path

from telegram_guard.security import ValidationError, parse_ip

def canonical_ip(value: str) -> str:
    ip = parse_ip(value)
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.scope_id is not None:
            raise ValidationError("Идентификаторы сетевых интерфейсов не поддерживаются.")
        if ip.ipv4_mapped is not None:
            return str(parse_ip(str(ip.ipv4_mapped)))
    return str(ip)


def _forms(ip: str) -> tuple[str, str]:
    if isinstance(ipaddress.ip_address(ip), ipaddress.IPv4Address):
        return ip, str(ipaddress.IPv6Address(f"::ffff:{ip}"))
    return ip, ip


class SshIpAllowlist:
    """Owner-controlled post-key SSH approvals, separate from the firewall."""

    def __init__(self, path: str) -> None:
        self.path = Path(path).resolve(strict=True).as_uri() + "?mode=rw"
        with closing(self._connect()) as conn, conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS ssh_ip_allowlist (
                    remote_ip TEXT PRIMARY KEY,
                    granted_by INTEGER NOT NULL,
                    expires_at INTEGER
                )
            """)

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self.path, uri=True, timeout=1)

    def contains(self, remote_ip: str, user: str, owner: int) -> bool:
        try:
            ip = canonical_ip(remote_ip)
        except ValidationError:
            return False
        now = int(time.time())
        with closing(self._connect()) as conn:
            row = conn.execute("""
                SELECT 1 FROM ssh_ip_allowlist WHERE remote_ip=? AND granted_by=?
                    AND (expires_at IS NULL OR expires_at>?)
                UNION ALL
                SELECT 1 FROM unified_trusted_access WHERE remote_ip IN (?,?) AND granted_by=?
                    AND service='sshd' AND ssh_user=? AND expires_at>?
                LIMIT 1
            """, (ip, owner, now, *_forms(ip), owner, user, now)).fetchone()
        return row is not None

    def listing(self, owner: int, offset: int = 0) -> list[tuple[str, int | None, str | None]]:
        now = int(time.time())
        with closing(self._connect()) as conn:
            return conn.execute("""
                SELECT remote_ip, expires_at, NULL FROM ssh_ip_allowlist
                    WHERE granted_by=? AND (expires_at IS NULL OR expires_at>?)
                UNION ALL
                SELECT remote_ip, expires_at, ssh_user FROM unified_trusted_access
                    WHERE granted_by=? AND service='sshd' AND expires_at>?
                ORDER BY 1,3 LIMIT 21 OFFSET ?
            """, (owner, now, owner, now, offset)).fetchall()

    def add(self, remote_ip: str, seconds: int | None, owner: int) -> str:
        ip = canonical_ip(remote_ip)
        if seconds is not None and not 60 <= seconds <= 7 * 86400:
            raise ValidationError("Допустимый срок от 1 минуты до 7 дней.")
        now = int(time.time())
        until = None if seconds is None else now + seconds
        with closing(self._connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("DELETE FROM ssh_ip_allowlist WHERE expires_at<=?", (now,))
            conn.execute("""
                INSERT INTO ssh_ip_allowlist VALUES(?,?,?) ON CONFLICT(remote_ip) DO UPDATE
                SET granted_by=excluded.granted_by, expires_at=excluded.expires_at
            """, (ip, owner, until))
            self._audit(conn, now, owner, "added", {"ip": ip, "expires_at": until})
        return ip

    def remove(self, remote_ip: str, owner: int) -> int:
        ip = canonical_ip(remote_ip)
        with closing(self._connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            count = conn.execute("DELETE FROM ssh_ip_allowlist WHERE remote_ip=?", (ip,)).rowcount
            count += conn.execute("DELETE FROM unified_trusted_access WHERE remote_ip IN (?,?) AND service='sshd'", _forms(ip)).rowcount
            self._audit(conn, int(time.time()), owner, "removed" if count else "missing", {"ip": ip, "count": count})
            return count

    @staticmethod
    def _audit(conn: sqlite3.Connection, now: int, owner: int, outcome: str, details: dict) -> None:
        conn.execute("INSERT INTO audit(created_at,actor_id,action,outcome,details_json) VALUES(?,?,?,?,?)",
                     (now, owner, "ssh.ip_allowlist", outcome, json.dumps(details)))
