"""Explicit opt-in tactical containment engine (process freeze, firewall IP drop, encrypted vault)."""

from __future__ import annotations

import ctypes
import getpass
import ipaddress
import os
import platform
import shutil
import signal
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional

from cryptography.fernet import Fernet

from trace import fast_json
from trace.analysis.static_analyzer import compute_hashes
from trace.models import ContainmentAction


class ContainmentError(RuntimeError):
    """Raised when containment preconditions or safety checks fail."""


class ContainmentEngine:
    """Strictly opt-in containment. Never runs automatically; requires confirm=True."""

    def __init__(self, vault_dir: Path) -> None:
        self.vault_dir = vault_dir

    def execute(
        self,
        *,
        confirm: bool,
        pid: Optional[int] = None,
        block_ip: Optional[str] = None,
        vault_file: Optional[Path] = None,
        manifest_path: Optional[Path] = None,
        dry_run: bool = False,
    ) -> List[ContainmentAction]:
        if not confirm:
            raise ContainmentError(
                "Containment aborted: explicit '--confirm' flag is required to alter host state."
            )
        if pid is None and block_ip is None and vault_file is None:
            raise ContainmentError("At least one containment target (--pid, --block-ip, or --vault) must be specified.")

        actions: List[ContainmentAction] = []
        operator = getpass.getuser()
        ts_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        seq = 1

        if pid is not None:
            act = self._freeze_process(pid, operator, ts_utc, seq, dry_run=dry_run)
            actions.append(act)
            seq += 1

        if block_ip is not None:
            act = self._block_ip(block_ip, operator, ts_utc, seq, dry_run=dry_run)
            actions.append(act)
            seq += 1

        if vault_file is not None:
            act = self._vault_binary(vault_file, operator, ts_utc, seq, dry_run=dry_run)
            actions.append(act)
            seq += 1

        if manifest_path is not None:
            self._append_to_manifest(manifest_path, actions)

        return actions

    def _freeze_process(
        self, pid: int, operator: str, ts_utc: str, seq: int, *, dry_run: bool
    ) -> ContainmentAction:
        sys_name = platform.system()
        status = "dry_run" if dry_run else "completed"
        notes = f"Target PID {pid} on {sys_name}"

        if not dry_run:
            if sys_name == "Windows":
                # OpenProcess(PROCESS_SUSPEND_RESUME = 0x0800) + NtSuspendProcess
                kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
                ntdll = ctypes.windll.ntdll  # type: ignore[attr-defined]
                handle = kernel32.OpenProcess(0x0800, False, pid)
                if not handle:
                    raise ContainmentError(f"Failed to open Windows PID {pid} for suspension")
                try:
                    res = ntdll.NtSuspendProcess(handle)
                    if res != 0:
                        raise ContainmentError(f"NtSuspendProcess returned NTSTATUS {res}")
                finally:
                    kernel32.CloseHandle(handle)
            else:
                os.kill(pid, signal.SIGSTOP)

        return ContainmentAction(
            action_id=f"ACT-{seq:06d}",
            timestamp_utc=ts_utc,
            operator=operator,
            action_type="process_freeze",
            target_pid=pid,
            status=status,
            notes=notes,
        )

    def _block_ip(
        self, ip_str: str, operator: str, ts_utc: str, seq: int, *, dry_run: bool
    ) -> ContainmentAction:
        # Strict IP validation prevents command injection
        validated_ip = str(ipaddress.ip_address(ip_str.strip()))
        sys_name = platform.system()

        if sys_name == "Windows":
            cmd = [
                "netsh", "advfirewall", "firewall", "add", "rule",
                f"name=TRACE_Block_{validated_ip}", "dir=out", "action=block", f"remoteip={validated_ip}",
            ]
        elif sys_name == "Darwin":
            cmd = ["pfctl", "-t", "trace_blocked", "-T", "add", validated_ip]
        else:
            if shutil.which("nft"):
                cmd = ["nft", "add", "rule", "inet", "filter", "output", "ip", "daddr", validated_ip, "drop"]
            else:
                cmd = ["iptables", "-I", "OUTPUT", "-d", validated_ip, "-j", "DROP"]

        cmd_str = " ".join(cmd)
        status = "dry_run" if dry_run else "completed"
        if not dry_run:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=10, check=False)
            if proc.returncode != 0:
                raise ContainmentError(f"Firewall rule failed ({cmd_str}): {proc.stderr.strip()}")

        return ContainmentAction(
            action_id=f"ACT-{seq:06d}",
            timestamp_utc=ts_utc,
            operator=operator,
            action_type="firewall_ip_block",
            target_ip=validated_ip,
            firewall_rule_added=cmd_str,
            status=status,
        )

    def _vault_binary(
        self, target: Path, operator: str, ts_utc: str, seq: int, *, dry_run: bool
    ) -> ContainmentAction:
        target = target.resolve()
        if not target.exists() or not target.is_file():
            raise ContainmentError(f"Vault target does not exist or is not a file: {target}")

        sha256, _, _, _ = compute_hashes(target)
        self.vault_dir.mkdir(parents=True, exist_ok=True)
        vault_dest = self.vault_dir / f"{sha256}.quar"

        if not dry_run:
            key = self._load_or_create_key()
            fernet = Fernet(key)
            encrypted = fernet.encrypt(target.read_bytes())
            vault_dest.write_bytes(encrypted)
            try:
                os.chmod(vault_dest, 0o000)
            except OSError:
                pass
            target.unlink()

        return ContainmentAction(
            action_id=f"ACT-{seq:06d}",
            timestamp_utc=ts_utc,
            operator=operator,
            action_type="encrypted_quarantine_vault",
            original_path=str(target),
            vault_path=str(vault_dest),
            sha256_before_vault=sha256,
            status="dry_run" if dry_run else "completed",
        )

    def _load_or_create_key(self) -> bytes:
        key_file = self.vault_dir / ".vault.key"
        if key_file.exists():
            return key_file.read_bytes().strip()
        key = Fernet.generate_key()
        key_file.write_bytes(key)
        try:
            os.chmod(key_file, 0o600)
        except OSError:
            pass
        return key

    @staticmethod
    def _append_to_manifest(manifest_path: Path, actions: List[ContainmentAction]) -> None:
        if manifest_path.exists():
            data = fast_json.loads(manifest_path.read_text(encoding="utf-8", errors="replace"))
        else:
            data = {"containment_actions": []}
        existing = data.setdefault("containment_actions", [])
        existing.extend(fast_json.to_dict(actions))
        manifest_path.write_text(fast_json.dumps(data, indent=True), encoding="utf-8")
