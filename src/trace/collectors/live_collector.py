"""Cross-platform read-only live telemetry collectors (Linux, Windows, macOS)."""

from __future__ import annotations

import getpass
import os
import platform
import shutil
import socket
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

from trace import __version__, fast_json
from trace.analysis.static_analyzer import compute_hashes
from trace.models import UnavailableSource


class LiveCollector:
    """Collects read-only live OS telemetry into a portable TRACE evidence bundle."""

    def collect(self, export_dir: Path, max_events: int = 500) -> Dict[str, Any]:
        export_dir.mkdir(parents=True, exist_ok=True)
        for sub in ("metadata", "logs", "crashes", "files", "network"):
            (export_dir / sub).mkdir(exist_ok=True)

        sys_name = platform.system()
        plat_key = {"Linux": "linux", "Windows": "windows", "Darwin": "macos"}.get(sys_name, sys_name.lower())
        collected_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        unavailable: List[Dict[str, str]] = []
        collected_files: List[Dict[str, Any]] = []

        if plat_key == "linux":
            self._collect_linux(export_dir, max_events, unavailable, collected_files)
        elif plat_key == "windows":
            self._collect_windows(export_dir, max_events, unavailable, collected_files)
        elif plat_key == "macos":
            self._collect_macos(export_dir, max_events, unavailable, collected_files)
        else:
            unavailable.append(
                {"source_name": sys_name, "platform": plat_key, "reason": "Unsupported live collector OS"}
            )

        sys_meta = {
            "hostname": socket.gethostname(),
            "platform": plat_key,
            "os_release": platform.platform(),
            "architecture": platform.machine(),
            "python_version": platform.python_version(),
            "operator": getpass.getuser(),
            "is_privileged": (os.geteuid() == 0) if hasattr(os, "geteuid") else False,
            "collected_at_utc": collected_at,
            "unavailable_sources": unavailable,
        }
        (export_dir / "metadata" / "system.json").write_text(
            fast_json.dumps(sys_meta, indent=True), encoding="utf-8"
        )

        # Build manifest.json with SHA-256 of every collected artifact
        artifact_hashes: List[Dict[str, Any]] = []
        for fpath in sorted(export_dir.rglob("*")):
            if fpath.is_file() and fpath.name != "manifest.json":
                sha256, _, _, size = compute_hashes(fpath)
                artifact_hashes.append(
                    {
                        "relative_path": fpath.relative_to(export_dir).as_posix(),
                        "size_bytes": size,
                        "sha256": sha256,
                    }
                )

        manifest = {
            "trace_version": __version__,
            "bundle_version": "2.0",
            "mode": "Stage 1 Live Read-Only",
            "collected_at_utc": collected_at,
            "system": sys_meta,
            "artifacts": artifact_hashes,
            "containment_actions": [],
            "unavailable_sources": unavailable,
        }
        (export_dir / "manifest.json").write_text(
            fast_json.dumps(manifest, indent=True), encoding="utf-8"
        )
        return manifest

    def _collect_linux(
        self,
        export_dir: Path,
        max_events: int,
        unavailable: List[Dict[str, str]],
        collected_files: List[Dict[str, Any]],
    ) -> None:
        # 1. journalctl
        if shutil.which("journalctl"):
            try:
                proc = subprocess.run(
                    ["journalctl", "-n", str(max_events), "-o", "json", "--no-pager"],
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                if proc.returncode == 0 and proc.stdout.strip():
                    out = export_dir / "logs" / "journal.json"
                    out.write_text(proc.stdout, encoding="utf-8")
                    collected_files.append({"path": str(out)})
                else:
                    unavailable.append(
                        {"source_name": "systemd-journald", "platform": "linux", "reason": proc.stderr.strip() or "No journal entries accessible"}
                    )
            except Exception as exc:
                unavailable.append({"source_name": "systemd-journald", "platform": "linux", "reason": str(exc)})
        else:
            unavailable.append({"source_name": "systemd-journald", "platform": "linux", "reason": "journalctl binary not present"})

        # 2. Traditional syslog / auth.log
        for log_path in (Path("/var/log/syslog"), Path("/var/log/auth.log"), Path("/var/log/messages")):
            if log_path.exists():
                try:
                    lines = log_path.read_text(encoding="utf-8", errors="replace").splitlines()[-max_events:]
                    (export_dir / "logs" / log_path.name).write_text("\n".join(lines), encoding="utf-8")
                except PermissionError:
                    unavailable.append({"source_name": str(log_path), "platform": "linux", "reason": "Permission denied (requires root/adm)"})
                except OSError as exc:
                    unavailable.append({"source_name": str(log_path), "platform": "linux", "reason": str(exc)})

        # 3. Live process snapshot via ps
        if shutil.which("ps"):
            try:
                proc = subprocess.run(
                    ["ps", "-eo", "pid,ppid,user,comm,args", "--no-headers"],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    check=False,
                )
                if proc.returncode == 0 and proc.stdout.strip():
                    ts_now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                    entries = []
                    for line in proc.stdout.splitlines()[:max_events]:
                        parts = line.strip().split(None, 4)
                        if len(parts) >= 4:
                            entries.append(
                                {
                                    "timestamp": ts_now,
                                    "pid": int(parts[0]) if parts[0].isdigit() else None,
                                    "ppid": int(parts[1]) if parts[1].isdigit() else None,
                                    "user": parts[2],
                                    "_COMM": parts[3],
                                    "_CMDLINE": parts[4] if len(parts) > 4 else parts[3],
                                    "event_type": "process_start",
                                    "source_type": "process",
                                    "MESSAGE": f"Live process snapshot: {parts[3]} ({parts[4] if len(parts) > 4 else ''})",
                                }
                            )
                    (export_dir / "logs" / "live_processes_journal.json").write_text(
                        fast_json.dumps(entries, indent=True), encoding="utf-8"
                    )
            except Exception as exc:
                unavailable.append({"source_name": "ps", "platform": "linux", "reason": str(exc)})

        # 4. Live network connections via ss
        if shutil.which("ss"):
            try:
                proc = subprocess.run(["ss", "-tunapH"], capture_output=True, text=True, timeout=10, check=False)
                if proc.returncode == 0 and proc.stdout.strip():
                    ts_now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                    conns = []
                    for line in proc.stdout.splitlines()[:max_events]:
                        parts = line.split()
                        if len(parts) >= 6:
                            proto = parts[0]
                            local_addr, _, local_port = parts[4].rpartition(":")
                            rem_addr, _, rem_port = parts[5].rpartition(":")
                            conns.append(
                                {
                                    "timestamp": ts_now,
                                    "platform": "linux",
                                    "protocol": proto,
                                    "local_ip": local_addr.strip("[]"),
                                    "local_port": int(local_port) if local_port.isdigit() else None,
                                    "remote_ip": rem_addr.strip("[]") if rem_addr not in ("*", "0.0.0.0", "::") else None,
                                    "remote_port": int(rem_port) if rem_port.isdigit() else None,
                                    "event_type": "network_connect",
                                }
                            )
                    (export_dir / "network" / "connections.json").write_text(
                        fast_json.dumps(conns, indent=True), encoding="utf-8"
                    )
            except Exception as exc:
                unavailable.append({"source_name": "ss", "platform": "linux", "reason": str(exc)})

    def _collect_windows(
        self,
        export_dir: Path,
        max_events: int,
        unavailable: List[Dict[str, str]],
        collected_files: List[Dict[str, Any]],
    ) -> None:
        ps_exe = shutil.which("powershell") or shutil.which("pwsh")
        if not ps_exe:
            unavailable.append({"source_name": "PowerShell/Get-WinEvent", "platform": "windows", "reason": "PowerShell not found"})
            return

        for channel in ("System", "Application", "Security"):
            cmd = (
                f"Get-WinEvent -LogName {channel} -MaxEvents {min(max_events, 250)} "
                "| Select-Object Id, TimeCreated, MachineName, ProviderName, Message | ConvertTo-Json -Compress"
            )
            try:
                proc = subprocess.run([ps_exe, "-NoProfile", "-Command", cmd], capture_output=True, text=True, timeout=20, check=False)
                if proc.returncode == 0 and proc.stdout.strip():
                    raw = fast_json.loads(proc.stdout)
                    items = raw if isinstance(raw, list) else [raw]
                    normalized_in = [
                        {
                            "EventID": it.get("Id"),
                            "TimeCreated": it.get("TimeCreated"),
                            "Computer": it.get("MachineName"),
                            "Message": it.get("Message"),
                        }
                        for it in items if isinstance(it, dict)
                    ]
                    (export_dir / "logs" / f"windows_{channel.lower()}.json").write_text(
                        fast_json.dumps(normalized_in, indent=True), encoding="utf-8"
                    )
                else:
                    unavailable.append({"source_name": f"Windows/{channel}", "platform": "windows", "reason": proc.stderr.strip() or "Access denied or empty"})
            except Exception as exc:
                unavailable.append({"source_name": f"Windows/{channel}", "platform": "windows", "reason": str(exc)})

    def _collect_macos(
        self,
        export_dir: Path,
        max_events: int,
        unavailable: List[Dict[str, str]],
        collected_files: List[Dict[str, Any]],
    ) -> None:
        if shutil.which("log"):
            try:
                proc = subprocess.run(
                    ["log", "show", "--last", "30m", "--style", "ndjson"],
                    capture_output=True,
                    text=True,
                    timeout=20,
                    check=False,
                )
                if proc.returncode == 0 and proc.stdout.strip():
                    lines = proc.stdout.splitlines()[:max_events]
                    (export_dir / "logs" / "macos_unified.ndjson").write_text("\n".join(lines), encoding="utf-8")
                else:
                    unavailable.append({"source_name": "macOS Unified Log", "platform": "macos", "reason": proc.stderr.strip() or "No entries"})
            except Exception as exc:
                unavailable.append({"source_name": "macOS Unified Log", "platform": "macos", "reason": str(exc)})
        else:
            unavailable.append({"source_name": "macOS Unified Log", "platform": "macos", "reason": "log binary not present"})
