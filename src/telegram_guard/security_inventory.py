"""Local, read-only host inventory and scheduled vulnerability collection."""
from __future__ import annotations

import argparse
import concurrent.futures
import datetime as dt
import fcntl
import grp
import json
import os
import re
import shutil
import socket
import ssl
import stat
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

DIRECTORY = Path("/var/lib/telegram-guard-security")
CERT_CONFIG = Path("/opt/shared-web-edge/edge.json")
SCANNER = "/usr/local/bin/telegram-guard-trivy"
MODES = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}
HOST_TEMPLATE = """
{"Results":[{{range $i, $result := .}}{{if $i}},{{end}}
  {"Type":{{toJson $result.Type}},"PackageCount":{{len $result.Packages}},"Vulnerabilities":[
  {{range $j, $item := $result.Vulnerabilities}}{{if $j}},{{end}}
    {"VulnerabilityID":{{toJson $item.VulnerabilityID}},"PkgName":{{toJson $item.PkgName}},
     "InstalledVersion":{{toJson $item.InstalledVersion}},"FixedVersion":{{toJson $item.FixedVersion}},
     "Severity":{{toJson $item.Severity}}}
  {{end}}]}{{end}}]}
"""


def command(*args: str, timeout: int = 20) -> str:
    result = subprocess.run(args, text=True, capture_output=True, timeout=timeout, check=True,
                            env={**os.environ, "LC_ALL": "C"})
    return result.stdout


def read_snapshot(path: Path) -> dict:
    try:
        with path.open(encoding="utf-8") as source:
            data = json.load(source)
        if isinstance(data, dict) and data.get("schema") == 1:
            return data
    except (OSError, ValueError):
        pass
    return {}


def write_snapshot(data: dict, directory: Path) -> None:
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=directory, delete=False) as target:
        path = Path(target.name)
        os.fchown(target.fileno(), 0, grp.getgrnam("telegram-guard").gr_gid)
        os.fchmod(target.fileno(), 0o640)
        json.dump(data, target, ensure_ascii=False, separators=(",", ":"))
        target.write("\n")
        target.flush()
        os.fsync(target.fileno())
    try:
        path.replace(directory / "status.json")
    finally:
        path.unlink(missing_ok=True)


def updates() -> list[dict]:
    results = {}
    for line in command("/usr/bin/apt-get", "-s", "-o", "Debug::NoLocking=1", "upgrade").splitlines():
        m = re.match(r"^Inst (\S+) \[([^\]]+)\] \((\S+)(.*)\)", line)
        if m:
            package, installed, candidate, release = m.groups()
            results[package] = {"package": package, "installed": installed, "candidate": candidate,
                                "security": "-security" in release}
    for line in command("/usr/bin/apt", "list", "--upgradable").splitlines():
        m = re.match(r"^([^/\s]+)/([^\s]+) (\S+) \S+ \[upgradable from: ([^\]]+)\]", line)
        if m:
            package, suites, candidate, installed = m.groups()
            results.setdefault(package, {"package": package, "installed": installed, "candidate": candidate,
                                         "security": "-security" in suites, "kept_back": True})
    return sorted(results.values(), key=lambda x: (not x["security"], x["package"]))


def containers() -> list[dict]:
    result = []
    for line in command("/usr/bin/docker", "ps", "-aq").splitlines():
        if not re.fullmatch(r"[a-f0-9]{12,64}", line):
            raise ValueError("unexpected container id")
        result.append(line)
    if not result:
        return []
    template = '{{json .Name}}\t{{json .Image}}\t{{json .Config.Image}}\t{{json .State.Status}}\t{{if .State.Health}}{{json .State.Health.Status}}{{else}}null{{end}}\t{{json (index .Config.Labels "com.docker.compose.project")}}'
    rows = command("/usr/bin/docker", "inspect", "--format", template, *result).splitlines()
    keys = ("name", "id", "image", "status", "health", "project")
    return [dict(zip(keys, map(json.loads, line.split("\t")), strict=True)) for line in rows]


def services() -> list[dict]:
    rows = command("/usr/bin/systemctl", "list-units", "--all", "--type=service", "--plain", "--no-legend", "--no-pager")
    return [dict(zip(("name", "state", "sub"), (p[0], p[2], p[3]), strict=True))
            for line in rows.splitlines() if len(p := line.split(maxsplit=4)) >= 4]


def cert(host: str) -> dict:
    try:
        with socket.create_connection((host, 443), timeout=5) as conn:
            with ssl.create_default_context().wrap_socket(conn, server_hostname=host) as tls:
                expires = int(ssl.cert_time_to_seconds(tls.getpeercert()["notAfter"]))
        return {"host": host, "expires": expires, "valid": True}
    except (OSError, KeyError, ValueError) as error:
        return {"host": host, "valid": False, "error": type(error).__name__}


def certificates() -> list[dict]:
    if not CERT_CONFIG.is_file():
        return []
    edge = json.loads(CERT_CONFIG.read_text())
    domains = {host for server in edge["apps"]["http"]["servers"].values()
               for route in server.get("routes", []) for match in route.get("match", [])
               for host in match.get("host", []) if re.fullmatch(r"[a-zA-Z0-9.-]{1,253}", host)}
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        return list(pool.map(cert, sorted(domains)))


def access() -> dict:
    ssh = dict(row.split(maxsplit=1) for row in command("/usr/sbin/sshd", "-T").splitlines() if " " in row)
    paths = (Path("/etc/telegram-guard/bot.env"), Path("/opt/ponylink-next/.env"),
             Path("/root/.ssh/authorized_keys"), Path("/opt/ponylink-next/backups"))
    files = [{"path": str(p), "mode": format(stat.S_IMODE(p.stat().st_mode), "04o"),
              "private": not (p.stat().st_mode & (0o007 if p.name == "bot.env" else 0o077))}
             for p in paths if p.exists()]
    tables = set(command("/usr/sbin/nft", "list", "tables").splitlines())
    return {"key_only": ssh.get("authenticationmethods") == "publickey" and ssh.get("passwordauthentication") == "no"
                       and ssh.get("kbdinteractiveauthentication") == "no",
            "pam": ssh.get("usepam") == "yes" and "telegram-guard-pam" in Path("/etc/pam.d/sshd").read_text(),
            "strict": Path("/etc/telegram-guard/strict-access").is_file(),
            "firewall": "table inet telegram_guard" in tables,
            "rdp_firewall": "table inet telegram_guard_rdp_gate" in tables, "files": files}


def scanner_result(raw: str, now: int, required_os: str | None = None) -> dict:
    data = json.loads(raw)
    package_count = sum(row.get("PackageCount", 0) for row in data.get("Results", []) if row.get("Type") == required_os)
    if required_os and not package_count:
        raise ValueError(f"{required_os} package inventory could not be verified")
    findings = {}
    for item in data.get("Results") or []:
        for finding in item.get("Vulnerabilities") or []:
            key = finding["VulnerabilityID"], finding["PkgName"]
            row = {"id": key[0], "package": key[1], "installed": finding.get("InstalledVersion", ""),
                   "fixed": finding.get("FixedVersion", ""), "severity": finding.get("Severity", "UNKNOWN")}
            if key not in findings or MODES.get(row["severity"], 4) < MODES.get(findings[key]["severity"], 4):
                findings[key] = row
    return {"checked": now, "findings": list(findings.values()), "packages": package_count}

def scan_image(identifier: str, now: int) -> dict:
    if not re.fullmatch(r"sha256:[a-f0-9]{64}", identifier):
        raise ValueError("unexpected image id")
    raw = command(SCANNER, "--cache-dir", str(DIRECTORY / "cache"), "image", "--image-src", "docker",
                  "--scanners", "vuln", "--format", "json", "--parallel", "1", "--quiet", "--disable-telemetry",
                  "--timeout", "150s", identifier, timeout=166)
    return scanner_result(raw, now)


def scan_host(now: int) -> dict:
    with tempfile.TemporaryDirectory(dir=DIRECTORY) as staging:
        root = Path(staging)
        (root / "etc").mkdir()
        (root / "var/lib/dpkg").mkdir(parents=True)
        shutil.copyfile("/etc/os-release", root / "etc/os-release")
        shutil.copyfile("/etc/lsb-release", root / "etc/lsb-release")
        shutil.copyfile("/var/lib/dpkg/status", root / "var/lib/dpkg/status")
        raw = command(SCANNER, "--cache-dir", str(DIRECTORY / "cache"), "rootfs",
                      "--scanners", "vuln", "--pkg-types", "os", "--format", "template", "--template", HOST_TEMPLATE,
                      "--quiet", "--disable-telemetry",
                      "--timeout", "100s", staging, timeout=116)
        return scanner_result(raw, now, required_os="ubuntu")


def changes(previous: dict, current: dict) -> list[dict]:
    stamp = current["checked"]
    history = list(previous.get("history", []))
    before = {row["name"]: row for row in previous.get("containers", [])}
    for row in current["containers"]:
        earlier = before.get(row["name"])
        if not earlier:
            continue
        old = previous.get("images", {}).get(earlier["id"], {})
        new = current["images"].get(row["id"], {})
        if not old.get("checked") or not new.get("checked") or new.get("error"):
            continue
        remaining = {(x["id"], x["package"]) for x in new["findings"]}
        for item in old["findings"]:
            if (item["id"], item["package"]) not in remaining:
                history.append({"at": stamp, "component": row["name"], "id": item["id"],
                                "package": item["package"], "severity": item["severity"]})
    return history[-600:]


def collect(directory: Path, deep: bool) -> dict:
    previous = read_snapshot(directory / "status.json")
    now = int(time.time())
    state: dict[str, Any] = {"schema": 1, "checked": now, "errors": {}, "images": {},
                             "kernel": os.uname().release, "reboot": Path("/run/reboot-required").exists()}
    for label, probe, default in (("updates", updates, []), ("containers", containers, []),
                                  ("services", services, []), ("certificates", certificates, []), ("access", access, {})):
        try:
            state[label] = probe()
        except (OSError, ValueError, subprocess.SubprocessError, KeyError) as error:
            state[label] = previous.get(label, default)
            state["errors"][label] = type(error).__name__
    for identifier in dict.fromkeys(row["id"] for row in state["containers"] if row["status"] == "running"):
        latest = previous.get("images", {}).get(identifier, {})
        state["images"][identifier] = latest
        if deep:
            try:
                state["images"][identifier] = scan_image(identifier, now)
            except (OSError, ValueError, subprocess.SubprocessError, KeyError) as error:
                state["images"][identifier] = {**latest, "error": type(error).__name__}
    state["host_scan"] = previous.get("host_scan", {})
    if deep:
        try:
            state["host_scan"] = scan_host(now)
        except (OSError, ValueError, subprocess.SubprocessError, KeyError) as error:
            state["host_scan"] = {**state["host_scan"], "error": type(error).__name__}
    state["history"] = changes(previous, state)
    try:
        notes = json.loads(Path("/etc/telegram-guard/security-fixes.json").read_text())
        state["manual_history"] = notes if isinstance(notes, list) else []
    except (OSError, ValueError):
        state["manual_history"] = []
    return state


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("quick", "deep"), help="deep mode also scans installed packages and images")
    args = parser.parse_args()
    with (DIRECTORY / "collector.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print("Security inventory collector already running")
            return
        state = collect(DIRECTORY, args.mode == "deep")
        write_snapshot(state, DIRECTORY)
    stamp = dt.datetime.fromtimestamp(state["checked"], dt.UTC).isoformat()
    print(f"Security inventory updated at {stamp}; failed checks: {sorted(state['errors'])}")


if __name__ == "__main__":
    main()
