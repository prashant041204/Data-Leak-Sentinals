#!/usr/bin/env python3
"""DataLeak Sentinel: one-shot defensive scan of Linux processes, sockets and sensitive paths."""

from __future__ import annotations

import argparse
import csv
import json
import os
import socket
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:
    import psutil
except ImportError:
    print("Missing dependency: psutil. Install with: python3 -m pip install -r requirements.txt")
    raise SystemExit(2)

try:
    from rich.console import Console
    from rich.table import Table
    from rich.panel import Panel
    from rich import box
    RICH_AVAILABLE = True
    console = Console()
except ImportError:
    RICH_AVAILABLE = False
    console = None

APP = "DataLeak Sentinel"
DEFAULT_SENSITIVE = [
    "~/.ssh",
    "~/.gnupg",
    "~/.aws",
    "~/.config",
    "~/Documents",
]
SUSPICIOUS_DIRS = ("/tmp/", "/var/tmp/", "/dev/shm/")
NETWORK_TOOLS = {
    "nc", "ncat", "netcat", "socat", "curl", "wget", "ftp", "tftp",
    "ssh", "scp", "rsync", "python", "python3", "perl", "ruby", "php",
}
PERSISTENCE_PATHS = [
    "/etc/cron.d",
    "/etc/cron.daily",
    "/etc/cron.hourly",
    "/etc/systemd/system",
    "/etc/rc.local",
]
SEVERITY_ORDER = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def safe_process_info(proc: psutil.Process) -> dict[str, Any] | None:
    try:
        with proc.oneshot():
            try:
                exe = proc.exe()
            except (psutil.AccessDenied, psutil.NoSuchProcess, OSError):
                exe = ""
            try:
                cmdline = proc.cmdline()
            except (psutil.AccessDenied, psutil.NoSuchProcess):
                cmdline = []
            try:
                username = proc.username()
            except (psutil.AccessDenied, psutil.NoSuchProcess):
                username = "unknown"
            try:
                ppid = proc.ppid()
            except (psutil.AccessDenied, psutil.NoSuchProcess):
                ppid = None
            try:
                created = proc.create_time()
            except (psutil.AccessDenied, psutil.NoSuchProcess):
                created = None
            try:
                status = proc.status()
            except (psutil.AccessDenied, psutil.NoSuchProcess):
                status = "unknown"
            try:
                name = proc.name()
            except (psutil.AccessDenied, psutil.NoSuchProcess):
                name = Path(exe).name if exe else "unknown"
        return {
            "pid": proc.pid, "ppid": ppid, "name": name, "exe": exe,
            "cmdline": cmdline, "username": username, "create_time": created,
            "status": status,
        }
    except (psutil.NoSuchProcess, psutil.ZombieProcess):
        return None


def collect_processes() -> dict[int, dict[str, Any]]:
    result = {}
    for proc in psutil.process_iter():
        item = safe_process_info(proc)
        if item:
            result[item["pid"]] = item
    return result


def collect_connections() -> list[dict[str, Any]]:
    """Map visible inet sockets to owning processes; permissions may hide some entries."""
    rows = []
    try:
        connections = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, OSError) as exc:
        return [{"error": f"Could not enumerate sockets: {exc}"}]
    for conn in connections:
        if not conn.raddr:
            continue
        try:
            remote_ip = conn.raddr.ip
            remote_port = conn.raddr.port
        except AttributeError:
            remote_ip, remote_port = conn.raddr[0], conn.raddr[1]
        try:
            local_ip, local_port = conn.laddr.ip, conn.laddr.port
        except AttributeError:
            local_ip, local_port = (conn.laddr[0], conn.laddr[1]) if conn.laddr else ("", 0)
        try:
            remote_obj = ipaddress.ip_address(remote_ip)
            remote_scope = (
                "private" if remote_obj.is_private else
                "loopback" if remote_obj.is_loopback else
                "link-local" if remote_obj.is_link_local else
                "public"
            )
        except ValueError:
            remote_scope = "unknown"
        rows.append({
            "pid": conn.pid,
            "family": str(conn.family),
            "type": str(conn.type),
            "local": f"{local_ip}:{local_port}",
            "remote": f"{remote_ip}:{remote_port}",
            "remote_ip": remote_ip,
            "remote_port": remote_port,
            "remote_scope": remote_scope,
            "status": conn.status,
        })
    return rows


def inspect_sensitive_paths(paths: list[str]) -> list[dict[str, Any]]:
    """Inspect metadata only; never reads file contents."""
    findings = []
    for raw in paths:
        path = Path(os.path.expandvars(os.path.expanduser(raw)))
        if not path.exists():
            findings.append({"path": str(path), "exists": False, "note": "not present"})
            continue
        targets = [path]
        if path.is_dir():
            try:
                targets = list(path.iterdir())[:500]
            except PermissionError:
                findings.append({"path": str(path), "exists": True, "note": "permission denied"})
                continue
        for target in targets:
            try:
                st = target.lstat()
                mode = st.st_mode
                world_readable = bool(mode & 0o004)
                group_writable = bool(mode & 0o020)
                findings.append({
                    "path": str(target),
                    "exists": True,
                    "is_dir": target.is_dir(),
                    "mode": oct(mode & 0o777),
                    "owner_uid": st.st_uid,
                    "size": st.st_size,
                    "world_readable": world_readable,
                    "group_writable": group_writable,
                    "mtime": datetime.fromtimestamp(st.st_mtime, timezone.utc).isoformat(timespec="seconds"),
                })
            except (PermissionError, FileNotFoundError, OSError) as exc:
                findings.append({"path": str(target), "exists": True, "note": str(exc)})
    return findings


def inspect_persistence_paths() -> list[dict[str, Any]]:
    """List recently modified entries in common persistence locations; no execution or edits."""
    results = []
    for raw in PERSISTENCE_PATHS:
        p = Path(raw)
        if not p.exists():
            continue
        try:
            for child in list(p.iterdir())[:300]:
                try:
                    st = child.lstat()
                    results.append({
                        "path": str(child),
                        "mtime": datetime.fromtimestamp(st.st_mtime, timezone.utc).isoformat(timespec="seconds"),
                        "mode": oct(st.st_mode & 0o777),
                        "is_file": child.is_file(),
                    })
                except OSError:
                    pass
        except PermissionError:
            results.append({"path": raw, "note": "permission denied"})
    return results


def score_processes(processes: dict[int, dict[str, Any]], connections: list[dict[str, Any]]) -> list[dict[str, Any]]:
    by_pid: dict[int, list[dict[str, Any]]] = {}
    for conn in connections:
        if isinstance(conn.get("pid"), int):
            by_pid.setdefault(conn["pid"], []).append(conn)

    alerts = []
    for pid, proc in processes.items():
        score, reasons = 0, []
        exe = (proc.get("exe") or "").lower()
        name = (proc.get("name") or "").lower()
        base = Path(exe).name if exe else name

        if exe and any(exe.startswith(d) for d in SUSPICIOUS_DIRS):
            score += 35
            reasons.append("executable is running from a temporary/shared-memory directory")
        if base in NETWORK_TOOLS and by_pid.get(pid):
            score += 15
            reasons.append("network-capable utility has an active remote connection")
        if proc.get("username") == "root" and exe and not exe.startswith(("/usr/", "/bin/", "/sbin/", "/opt/")):
            score += 15
            reasons.append("root process executable is outside common system/application directories")
        if any("base64" in str(arg).lower() or "curl" in str(arg).lower() or "wget" in str(arg).lower()
               for arg in proc.get("cmdline", [])) and by_pid.get(pid):
            score += 10
            reasons.append("command line contains transfer/encoding-related terms and process has a remote connection")

        if score:
            severity = "HIGH" if score >= 40 else "MEDIUM" if score >= 20 else "LOW"
            alerts.append({
                "severity": severity, "score": min(score, 100), "pid": pid,
                "process": proc.get("name"), "exe": proc.get("exe"),
                "username": proc.get("username"), "reasons": reasons,
            })
    return sorted(alerts, key=lambda x: (-SEVERITY_ORDER[x["severity"]], -x["score"]))


def build_report(sensitive_paths: list[str]) -> dict[str, Any]:
    processes = collect_processes()
    connections = collect_connections()
    file_findings = inspect_sensitive_paths(sensitive_paths)
    persistence = inspect_persistence_paths()
    alerts = score_processes(processes, connections)

    file_alerts = []
    for item in file_findings:
        if item.get("world_readable") and (".ssh" in item["path"] or ".gnupg" in item["path"] or ".aws" in item["path"]):
            file_alerts.append({
                "severity": "HIGH", "score": 45, "path": item["path"],
                "reason": "sensitive configuration/key path is world-readable",
            })
        if item.get("group_writable") and (".ssh" in item["path"] or ".gnupg" in item["path"]):
            file_alerts.append({
                "severity": "MEDIUM", "score": 25, "path": item["path"],
                "reason": "sensitive key/config path is group-writable",
            })

    return {
        "tool": APP, "version": "1.0.0", "scan_time": utc_now(),
        "host": socket.gethostname(), "platform": sys.platform,
        "summary": {
            "processes_seen": len(processes),
            "remote_connections_seen": len([c for c in connections if not c.get("error")]),
            "process_alerts": len(alerts),
            "file_permission_alerts": len(file_alerts),
        },
        "process_alerts": alerts,
        "file_permission_alerts": file_alerts,
        "processes": list(processes.values()),
        "connections": connections,
        "sensitive_path_metadata": file_findings,
        "persistence_entries": persistence,
        "limitations": [
            "A suspicious indicator is not proof of data theft or malware.",
            "Socket ownership is shown where the OS exposes the owning PID; permissions can hide entries.",
            "This scan does not attribute exact byte counts to individual processes.",
            "File checks inspect metadata and permissions only; they do not record file reads.",
            "Persistence entries are listed for review; they are not automatically classified as malicious.",
        ],
    }


def render_terminal(report: dict[str, Any]) -> None:
    s = report["summary"]
    if RICH_AVAILABLE:
        console.print(Panel.fit(
            f"[bold cyan]DATALEAK SENTINEL[/bold cyan]  [dim]v{report['version']}[/dim]\n"
            f"[white]Host:[/white] {report['host']}   [white]Scan:[/white] {report['scan_time']}\n"
            f"[green]Processes:[/green] {s['processes_seen']}   "
            f"[green]Remote sockets:[/green] {s['remote_connections_seen']}   "
            f"[yellow]Process alerts:[/yellow] {s['process_alerts']}   "
            f"[yellow]File alerts:[/yellow] {s['file_permission_alerts']}",
            title="One-shot security assessment", border_style="cyan"
        ))
        table = Table(title="Behaviour-based process alerts", box=box.SIMPLE_HEAVY)
        for col in ("Severity", "Score", "PID", "Process", "Executable", "Reasons"):
            table.add_column(col, overflow="fold")
        for a in report["process_alerts"]:
            table.add_row(a["severity"], str(a["score"]), str(a["pid"]),
                          str(a["process"]), str(a["exe"]), "; ".join(a["reasons"]))
        if not report["process_alerts"]:
            table.add_row("INFO", "0", "-", "No process heuristics triggered", "-", "-")
        console.print(table)

        net = Table(title="Remote network connections (first 40)", box=box.SIMPLE)
        for col in ("PID", "Local", "Remote", "Scope", "State"):
            net.add_column(col)
        for c in [x for x in report["connections"] if not x.get("error")][:40]:
            net.add_row(str(c.get("pid", "?")), c["local"], c["remote"], c["remote_scope"], c["status"])
        console.print(net)

        ftable = Table(title="Sensitive file permission alerts", box=box.SIMPLE)
        ftable.add_column("Severity")
        ftable.add_column("Path")
        ftable.add_column("Reason")
        for a in report["file_permission_alerts"]:
            ftable.add_row(a["severity"], a["path"], a["reason"])
        if not report["file_permission_alerts"]:
            ftable.add_row("INFO", "No permission heuristics triggered", "-")
        console.print(ftable)
        console.print("[dim]Review the JSON report for full process, file metadata and persistence inventory.[/dim]")
    else:
        print(f"{APP} | {report['scan_time']} | host={report['host']}")
        print("Summary:", json.dumps(s, indent=2))
        for alert in report["process_alerts"]:
            print(f"[{alert['severity']}] PID {alert['pid']} {alert['process']}: {', '.join(alert['reasons'])}")
        for alert in report["file_permission_alerts"]:
            print(f"[{alert['severity']}] {alert['path']}: {alert['reason']}")


def write_json(report: dict[str, Any], destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(report, indent=2), encoding="utf-8")


def write_csv(report: dict[str, Any], destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    with destination.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=["severity", "score", "pid", "process", "exe", "username", "reasons"])
        writer.writeheader()
        for alert in report["process_alerts"]:
            row = dict(alert)
            row["reasons"] = "; ".join(row["reasons"])
            writer.writerow({k: row.get(k, "") for k in writer.fieldnames})


def main() -> int:
    parser = argparse.ArgumentParser(description="One-shot defensive scan of Linux processes, sockets and sensitive paths.")
    parser.add_argument("--output", default="reports/scan-report.json", help="JSON report path")
    parser.add_argument("--csv", default="reports/process-alerts.csv", help="CSV process-alert path")
    parser.add_argument("--no-csv", action="store_true", help="Do not write CSV")
    parser.add_argument("--path", action="append", dest="paths",
                        help="Sensitive path to inspect (can be repeated); defaults to common home folders")
    args = parser.parse_args()

    paths = args.paths if args.paths else DEFAULT_SENSITIVE
    report = build_report(paths)
    render_terminal(report)
    write_json(report, Path(args.output))
    if not args.no_csv:
        write_csv(report, Path(args.csv))
    print(f"\nJSON report saved: {args.output}")
    if not args.no_csv:
        print(f"CSV alerts saved: {args.csv}")
    print("Run with sudo only if you need broader process/socket visibility. Inspect findings before taking action.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
