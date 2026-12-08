"""macOS parsers: Unified Logging (JSON/NDJSON), .ips/.crash DiagnosticReports, and launchd plists."""

from __future__ import annotations

import plistlib
from pathlib import Path
from typing import Any, Dict, Optional

from trace import fast_json
from trace.models import NormalizedEvent, ParserInfo, ProcessInfo, FileInfo
from trace.parsers.base import BaseParser, ParseResult, normalize_timestamp


class MacOSUnifiedLogParser(BaseParser):
    name = "macos_unified_log_parser"
    version = "2.0.0"

    def can_parse(self, file_path: Path, sample_bytes: bytes) -> bool:
        fname = file_path.name.lower()
        text = sample_bytes.decode("utf-8", errors="ignore")
        if ("unified" in fname or "oslog" in fname or "macos" in fname) and fname.endswith((".json", ".ndjson")):
            return True
        return "eventMessage" in text and ("processImagePath" in text or "subsystem" in text)

    def parse(
        self,
        file_path: Path,
        evidence_id: str,
        host_id: str = "unknown-host",
        start_event_seq: int = 1,
    ) -> ParseResult:
        result = ParseResult()
        seq = start_event_seq
        raw = file_path.read_text(encoding="utf-8", errors="replace").strip()
        if not raw:
            return result

        records: list[Dict[str, Any]] = []
        if raw.startswith("["):
            try:
                loaded = fast_json.loads(raw)
                if isinstance(loaded, list):
                    records = [r for r in loaded if isinstance(r, dict)]
            except Exception as exc:
                result.warnings.append(f"{file_path.name}: invalid JSON ({exc})")
                return result
        else:
            for idx, line in enumerate(raw.splitlines(), 1):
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
            ts_orig, ts_utc, prec = normalize_timestamp(rec.get("timestamp"))
            msg = str(rec.get("eventMessage") or "")
            img = rec.get("processImagePath")
            proc_name = Path(img).name if img else str(rec.get("process") or "unknown")
            pid = rec.get("processID")
            ppid = rec.get("parentProcessID")

            low = msg.lower()
            src_type, evt_type, sev = ("system", "macos_unified_log", "info")
            if "auth" in low or "sudo" in low or "pam" in low:
                src_type = "auth"
                evt_type = "auth_failure" if "fail" in low or "denied" in low else "auth_success"
                sev = "medium" if evt_type == "auth_failure" else "info"
            elif "exec" in low or "spawn" in low or rec.get("eventType") == "process_start":
                src_type, evt_type = ("process", "process_start")
            elif "launchd" in proc_name.lower() or "launchagent" in low or "launchdaemon" in low:
                src_type, evt_type, sev = ("persistence", "launchd_event", "medium")

            result.events.append(
                NormalizedEvent(
                    event_id=f"EVT-{seq:06d}",
                    timestamp_original=ts_orig,
                    timestamp_utc=ts_utc,
                    timestamp_precision=prec,
                    source_platform="macos",
                    source_type=src_type,
                    event_type=evt_type,
                    host_id=str(rec.get("host") or host_id),
                    user=str(rec.get("userID")) if rec.get("userID") is not None else None,
                    process=ProcessInfo(
                        pid=int(pid) if isinstance(pid, int) else None,
                        parent_pid=int(ppid) if isinstance(ppid, int) else None,
                        name=proc_name,
                        image_path=str(img) if img else None,
                    ),
                    severity=sev,
                    summary=f"[{proc_name}] {msg[:240]}",
                    raw_evidence_ref=f"evidence://{evidence_id}",
                    parser=ParserInfo(name=self.name, version=self.version),
                )
            )
            seq += 1

        return result


class MacOSDiagnosticParser(BaseParser):
    name = "macos_diagnostic_parser"
    version = "2.0.0"

    def can_parse(self, file_path: Path, sample_bytes: bytes) -> bool:
        ext = file_path.suffix.lower()
        return ext in (".ips", ".plist") or (ext == ".crash" and b"Process:" in sample_bytes)

    def parse(
        self,
        file_path: Path,
        evidence_id: str,
        host_id: str = "unknown-host",
        start_event_seq: int = 1,
    ) -> ParseResult:
        result = ParseResult()
        ext = file_path.suffix.lower()

        if ext == ".plist":
            try:
                data = plistlib.loads(file_path.read_bytes())
                label = data.get("Label", file_path.stem)
                prog = data.get("Program") or (
                    " ".join(data.get("ProgramArguments", [])) if isinstance(data.get("ProgramArguments"), list) else None
                )
                result.events.append(
                    NormalizedEvent(
                        event_id=f"EVT-{start_event_seq:06d}",
                        timestamp_original="unknown",
                        timestamp_utc="unknown",
                        timestamp_precision="unknown",
                        source_platform="macos",
                        source_type="persistence",
                        event_type="launchd_plist",
                        host_id=host_id,
                        process=ProcessInfo(name=str(label), command_line=prog),
                        file=FileInfo(path=str(file_path)),
                        severity="medium",
                        summary=f"launchd persistence plist '{label}' -> {prog or 'unspecified'}",
                        raw_evidence_ref=f"evidence://{evidence_id}",
                        parser=ParserInfo(name=self.name, version=self.version),
                    )
                )
            except Exception as exc:
                result.warnings.append(f"{file_path.name}: failed to parse plist ({exc})")
            return result

        if ext == ".ips":
            raw_lines = file_path.read_text(encoding="utf-8", errors="replace").splitlines()
            if not raw_lines:
                return result
            try:
                # Modern .ips files have a 1-line JSON header followed by a JSON body
                if len(raw_lines) >= 2 and raw_lines[0].strip().startswith("{") and raw_lines[1].strip().startswith("{"):
                    header = fast_json.loads(raw_lines[0])
                    body = fast_json.loads("\n".join(raw_lines[1:]))
                else:
                    body = fast_json.loads("\n".join(raw_lines))
                    header = body

                ts_orig, ts_utc, prec = normalize_timestamp(body.get("captureTime") or header.get("timestamp"))
                proc_name = str(body.get("procName") or header.get("app_name") or "unknown")
                pid = body.get("pid")
                ppid = body.get("parentPid")
                exc_info = body.get("exception") or {}
                exc_type = exc_info.get("type") or exc_info.get("signal") or "CRASH"
                fault_mod = None
                used_imgs = body.get("usedImages") or []
                if isinstance(used_imgs, list) and used_imgs:
                    fault_mod = used_imgs[0].get("name") or used_imgs[0].get("path")

                result.events.append(
                    NormalizedEvent(
                        event_id=f"EVT-{start_event_seq:06d}",
                        timestamp_original=ts_orig,
                        timestamp_utc=ts_utc,
                        timestamp_precision=prec,
                        source_platform="macos",
                        source_type="crash",
                        event_type="process_crash",
                        host_id=host_id,
                        process=ProcessInfo(
                            pid=int(pid) if isinstance(pid, int) else None,
                            parent_pid=int(ppid) if isinstance(ppid, int) else None,
                            name=proc_name,
                            image_path=body.get("procPath"),
                        ),
                        severity="high",
                        summary=f"macOS crash: {proc_name} (PID {pid}) signal/exception={exc_type}",
                        raw_evidence_ref=f"evidence://{evidence_id}",
                        parser=ParserInfo(name=self.name, version=self.version),
                        metadata={"FaultingModuleName": fault_mod, "ExceptionCode": exc_type},
                    )
                )
            except Exception as exc:
                result.warnings.append(f"{file_path.name}: invalid .ips JSON ({exc})")
            return result

        # Legacy .crash text
        text = file_path.read_text(encoding="utf-8", errors="replace")
        proc_name, pid, ts_raw, exc_type = "unknown", None, None, None
        for line in text.splitlines()[:40]:
            if line.startswith("Process:"):
                val = line.split(":", 1)[1].strip()
                proc_name = val.split("[")[0].strip()
                if "[" in val and "]" in val:
                    try:
                        pid = int(val.split("[")[1].split("]")[0])
                    except ValueError:
                        pass
            elif line.startswith("Date/Time:"):
                ts_raw = line.split(":", 1)[1].strip()
            elif line.startswith("Exception Type:"):
                exc_type = line.split(":", 1)[1].strip()

        ts_orig, ts_utc, prec = normalize_timestamp(ts_raw)
        result.events.append(
            NormalizedEvent(
                event_id=f"EVT-{start_event_seq:06d}",
                timestamp_original=ts_orig,
                timestamp_utc=ts_utc,
                timestamp_precision=prec,
                source_platform="macos",
                source_type="crash",
                event_type="process_crash",
                host_id=host_id,
                process=ProcessInfo(pid=pid, name=proc_name),
                severity="high",
                summary=f"macOS crash: {proc_name} (PID {pid}) {exc_type or ''}".strip(),
                raw_evidence_ref=f"evidence://{evidence_id}",
                parser=ParserInfo(name=self.name, version=self.version),
                metadata={"ExceptionCode": exc_type},
            )
        )
        return result
