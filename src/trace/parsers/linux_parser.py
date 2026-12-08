"""Linux log parsers: systemd journal (JSON/NDJSON), syslog/auth.log, and auditd."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, Optional

from trace import fast_json
from trace.models import NormalizedEvent, ParserInfo, ProcessInfo, NetworkInfo, FileInfo
from trace.parsers.base import BaseParser, ParseResult, normalize_timestamp

_SYSLOG_LINE_RE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T\S+)\s+"
    r"(?P<host>\S+)\s+(?P<proc>[^\s\[:]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.*)$"
)
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_SSH_FAIL_RE = re.compile(r"Failed (?:password|publickey) for (?:invalid user )?(\S+) from (\S+)")
_SSH_OK_RE = re.compile(r"Accepted (?:password|publickey) for (\S+) from (\S+)")
_SUDO_RE = re.compile(r"^\s*(\S+)\s*:.*COMMAND=(.+)$")
_AUDIT_KV_RE = re.compile(r'(\w+)=("[^"]*"|\S+)')
_AUDIT_TS_RE = re.compile(r"msg=audit\((\d+(?:\.\d+)?):\d+\)")


def _classify_linux_message(proc_name: str, msg: str) -> tuple[str, str, str]:
    """Return (source_type, event_type, severity)."""
    low = msg.lower()
    p_low = proc_name.lower()

    if "failed password" in low or "authentication failure" in low or "invalid user" in low:
        return ("auth", "auth_failure", "medium")
    if "accepted password" in low or "accepted publickey" in low or "session opened" in low:
        return ("auth", "auth_success", "info")
    if "sudo" in p_low and "command=" in low:
        return ("auth", "privilege_escalation", "medium")
    if "segfault" in low or "core dumped" in low or "sigsegv" in low or "sigabrt" in low or "terminated by signal" in low:
        return ("crash", "process_crash", "high")
    if "cron" in p_low or "systemd" in p_low and ("started" in low or "created" in low or "enabled" in low):
        if "crontab" in low or "cron" in p_low or ".service" in low:
            return ("persistence", "persistence_event", "medium")
    if "execve" in low or "spawned" in low or "executed" in low:
        return ("process", "process_start", "info")
    if "drop" in low and ("iptables" in low or "nft" in low or "ufw" in low):
        return ("network", "firewall_drop", "medium")
    return ("system", "system_log", "info")


class LinuxJournalParser(BaseParser):
    name = "linux_journal_parser"
    version = "2.0.0"

    def can_parse(self, file_path: Path, sample_bytes: bytes) -> bool:
        fname = file_path.name.lower()
        if "journal" in fname and fname.endswith((".json", ".ndjson", ".jsonl")):
            return True
        text = sample_bytes.decode("utf-8", errors="ignore").lstrip()
        return ("__REALTIME_TIMESTAMP" in text or "_SYSTEMD_UNIT" in text) and text.startswith(("{", "["))

    def parse(
        self,
        file_path: Path,
        evidence_id: str,
        host_id: str = "unknown-host",
        start_event_seq: int = 1,
    ) -> ParseResult:
        result = ParseResult()
        seq = start_event_seq
        raw_text = file_path.read_text(encoding="utf-8", errors="replace").strip()
        if not raw_text:
            return result

        records: list[Dict[str, Any]] = []
        if raw_text.startswith("["):
            try:
                loaded = fast_json.loads(raw_text)
                if isinstance(loaded, list):
                    records = [r for r in loaded if isinstance(r, dict)]
            except Exception as exc:
                result.warnings.append(f"{file_path.name}: invalid JSON array ({exc})")
                return result
        else:
            for idx, line in enumerate(raw_text.splitlines(), 1):
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = fast_json.loads(line)
                    if isinstance(obj, dict):
                        records.append(obj)
                except Exception as exc:
                    result.warnings.append(f"{file_path.name}:{idx}: malformed JSON line ({exc})")

        for rec in records:
            ts_raw = rec.get("__REALTIME_TIMESTAMP") or rec.get("timestamp") or rec.get("_SOURCE_REALTIME_TIMESTAMP")
            ts_orig, ts_utc, prec = normalize_timestamp(ts_raw)
            proc_name = str(rec.get("SYSLOG_IDENTIFIER") or rec.get("_COMM") or "unknown")
            msg = str(rec.get("MESSAGE") or rec.get("message") or "")
            src_type, evt_type, sev = _classify_linux_message(proc_name, msg)

            # Allow explicit event_type override in structured test/exported journal
            if rec.get("event_type"):
                evt_type = str(rec["event_type"])
            if rec.get("source_type"):
                src_type = str(rec["source_type"])
            if rec.get("severity"):
                sev = str(rec["severity"]).lower()

            pid = _safe_int(rec.get("_PID") or rec.get("pid"))
            ppid = _safe_int(rec.get("_PPID") or rec.get("ppid"))
            exe = rec.get("_EXE") or rec.get("exe")
            cmdline = rec.get("_CMDLINE") or rec.get("cmdline")
            user = rec.get("_UID") or rec.get("user")
            if user is not None:
                user = str(user)

            proc_info = None
            if any(v is not None for v in (pid, ppid, exe, cmdline)) or proc_name != "unknown":
                proc_info = ProcessInfo(
                    pid=pid,
                    parent_pid=ppid,
                    name=proc_name,
                    image_path=str(exe) if exe else None,
                    command_line=str(cmdline) if cmdline else None,
                )

            net_info = None
            ip_match = _IP_RE.search(msg)
            if rec.get("remote_ip") or ip_match:
                net_info = NetworkInfo(
                    remote_ip=str(rec.get("remote_ip") or (ip_match.group(0) if ip_match else "")),
                    remote_port=_safe_int(rec.get("remote_port")),
                    protocol=rec.get("protocol"),
                )

            result.events.append(
                NormalizedEvent(
                    event_id=f"EVT-{seq:06d}",
                    timestamp_original=ts_orig,
                    timestamp_utc=ts_utc,
                    timestamp_precision=prec,
                    source_platform="linux",
                    source_type=src_type,
                    event_type=evt_type,
                    host_id=str(rec.get("_HOSTNAME") or host_id),
                    user=user,
                    process=proc_info,
                    network=net_info,
                    severity=sev,
                    summary=f"[{proc_name}] {msg[:240]}",
                    raw_evidence_ref=f"evidence://{evidence_id}",
                    parser=ParserInfo(name=self.name, version=self.version),
                    metadata={"unit": rec.get("_SYSTEMD_UNIT")} if rec.get("_SYSTEMD_UNIT") else {},
                )
            )
            seq += 1

        return result


class LinuxSyslogParser(BaseParser):
    name = "linux_syslog_parser"
    version = "2.0.0"

    def can_parse(self, file_path: Path, sample_bytes: bytes) -> bool:
        fname = file_path.name.lower()
        if any(k in fname for k in ("syslog", "auth.log", "messages", "secure", "audit.log")):
            return True
        text = sample_bytes.decode("utf-8", errors="ignore")
        first_line = text.splitlines()[0] if text.splitlines() else ""
        return bool(_SYSLOG_LINE_RE.match(first_line) or "type=SYSCALL" in text or "type=EXECVE" in text)

    def parse(
        self,
        file_path: Path,
        evidence_id: str,
        host_id: str = "unknown-host",
        start_event_seq: int = 1,
    ) -> ParseResult:
        result = ParseResult()
        seq = start_event_seq
        for idx, raw_line in enumerate(file_path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            line = raw_line.strip()
            if not line:
                continue

            # auditd line
            if line.startswith("type=") and "msg=audit(" in line:
                evt = self._parse_auditd_line(line, evidence_id, host_id, seq)
                if evt:
                    result.events.append(evt)
                    seq += 1
                continue

            m = _SYSLOG_LINE_RE.match(line)
            if not m:
                result.warnings.append(f"{file_path.name}:{idx}: unrecognized syslog format")
                continue

            ts_orig, ts_utc, prec = normalize_timestamp(m.group("ts"))
            log_host = m.group("host") or host_id
            proc_name = m.group("proc")
            pid = _safe_int(m.group("pid"))
            msg = m.group("msg")

            src_type, evt_type, sev = _classify_linux_message(proc_name, msg)
            user: Optional[str] = None
            net_info: Optional[NetworkInfo] = None

            ssh_fail = _SSH_FAIL_RE.search(msg)
            ssh_ok = _SSH_OK_RE.search(msg)
            sudo_m = _SUDO_RE.search(msg)
            if ssh_fail:
                user = ssh_fail.group(1)
                net_info = NetworkInfo(remote_ip=ssh_fail.group(2))
            elif ssh_ok:
                user = ssh_ok.group(1)
                net_info = NetworkInfo(remote_ip=ssh_ok.group(2))
            elif sudo_m:
                user = sudo_m.group(1)

            result.events.append(
                NormalizedEvent(
                    event_id=f"EVT-{seq:06d}",
                    timestamp_original=ts_orig,
                    timestamp_utc=ts_utc,
                    timestamp_precision=prec,
                    source_platform="linux",
                    source_type=src_type,
                    event_type=evt_type,
                    host_id=log_host,
                    user=user,
                    process=ProcessInfo(pid=pid, name=proc_name),
                    network=net_info,
                    severity=sev,
                    summary=f"[{proc_name}] {msg[:240]}",
                    raw_evidence_ref=f"evidence://{evidence_id}",
                    parser=ParserInfo(name=self.name, version=self.version),
                )
            )
            seq += 1

        return result

    def _parse_auditd_line(
        self, line: str, evidence_id: str, host_id: str, seq: int
    ) -> Optional[NormalizedEvent]:
        kv = {k: v.strip('"') for k, v in _AUDIT_KV_RE.findall(line)}
        ts_m = _AUDIT_TS_RE.search(line)
        ts_orig, ts_utc, prec = normalize_timestamp(ts_m.group(1).split(".")[0] if ts_m else None)
        rec_type = kv.get("type", "AUDIT")
        pid = _safe_int(kv.get("pid"))
        ppid = _safe_int(kv.get("ppid"))
        exe = kv.get("exe")
        comm = kv.get("comm") or (Path(exe).name if exe else "auditd")
        uid = kv.get("uid") or kv.get("auid")
        evt_type = "process_start" if rec_type in ("SYSCALL", "EXECVE") else f"audit_{rec_type.lower()}"

        return NormalizedEvent(
            event_id=f"EVT-{seq:06d}",
            timestamp_original=ts_orig,
            timestamp_utc=ts_utc,
            timestamp_precision=prec,
            source_platform="linux",
            source_type="process" if evt_type == "process_start" else "audit",
            event_type=evt_type,
            host_id=host_id,
            user=uid,
            process=ProcessInfo(pid=pid, parent_pid=ppid, name=comm, image_path=exe),
            file=FileInfo(path=kv.get("name")) if kv.get("name") else None,
            severity="info",
            summary=f"[auditd:{rec_type}] comm={comm} exe={exe or 'n/a'} pid={pid}",
            raw_evidence_ref=f"evidence://{evidence_id}",
            parser=ParserInfo(name=self.name, version=self.version),
        )


def _safe_int(val: Any) -> Optional[int]:
    if val is None or val == "":
        return None
    try:
        return int(val)
    except (ValueError, TypeError):
        return None
