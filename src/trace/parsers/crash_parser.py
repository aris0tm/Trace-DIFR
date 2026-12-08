"""Crash report & dump metadata parser (.wer, Windows .dmp MDMP header, Linux coredump JSON)."""

from __future__ import annotations

from pathlib import Path
from typing import Dict

from trace import fast_json
from trace.models import NormalizedEvent, ParserInfo, ProcessInfo
from trace.parsers.base import BaseParser, ParseResult, normalize_timestamp


class GenericCrashParser(BaseParser):
    name = "crash_metadata_parser"
    version = "2.0.0"

    def can_parse(self, file_path: Path, sample_bytes: bytes) -> bool:
        ext = file_path.suffix.lower()
        fname = file_path.name.lower()
        if ext in (".wer", ".dmp"):
            return True
        if sample_bytes.startswith(b"MDMP"):
            return True
        return "coredump" in fname or ("crash" in fname and ext in (".json", ".txt", ".log"))

    def parse(
        self,
        file_path: Path,
        evidence_id: str,
        host_id: str = "unknown-host",
        start_event_seq: int = 1,
    ) -> ParseResult:
        result = ParseResult()
        ext = file_path.suffix.lower()

        if ext == ".dmp" or file_path.read_bytes()[:4] == b"MDMP":
            size = file_path.stat().st_size
            result.events.append(
                NormalizedEvent(
                    event_id=f"EVT-{start_event_seq:06d}",
                    timestamp_original="unknown",
                    timestamp_utc="unknown",
                    timestamp_precision="unknown",
                    source_platform="windows",
                    source_type="crash",
                    event_type="minidump_artifact",
                    host_id=host_id,
                    process=ProcessInfo(name=file_path.stem),
                    severity="medium",
                    summary=f"Windows Minidump (MDMP) artifact: {file_path.name} ({size} bytes)",
                    raw_evidence_ref=f"evidence://{evidence_id}",
                    parser=ParserInfo(name=self.name, version=self.version),
                    metadata={"FaultingModuleName": file_path.name, "ExceptionCode": "MDMP_DUMP"},
                )
            )
            return result

        if ext == ".wer":
            kv: Dict[str, str] = {}
            for line in file_path.read_text(encoding="utf-8", errors="replace").splitlines():
                if "=" in line:
                    k, v = line.split("=", 1)
                    kv[k.strip()] = v.strip()
            ts_orig, ts_utc, prec = normalize_timestamp(kv.get("EventTime") or kv.get("Timestamp"))
            app_name = kv.get("AppName") or kv.get("TargetAppId") or file_path.stem
            app_path = kv.get("AppPath")
            fault_mod = kv.get("FaultModuleName") or kv.get("Sig[3].Value")
            exc_code = kv.get("ExceptionCode") or kv.get("Sig[6].Value")
            result.events.append(
                NormalizedEvent(
                    event_id=f"EVT-{start_event_seq:06d}",
                    timestamp_original=ts_orig,
                    timestamp_utc=ts_utc,
                    timestamp_precision=prec,
                    source_platform="windows",
                    source_type="crash",
                    event_type="process_crash",
                    host_id=host_id,
                    process=ProcessInfo(name=app_name, image_path=app_path),
                    severity="high",
                    summary=f"WER Crash: {app_name} fault_module={fault_mod or 'unknown'} code={exc_code or 'unknown'}",
                    raw_evidence_ref=f"evidence://{evidence_id}",
                    parser=ParserInfo(name=self.name, version=self.version),
                    metadata={"FaultingModuleName": fault_mod, "ExceptionCode": exc_code},
                )
            )
            return result

        # JSON or text crash log
        raw = file_path.read_text(encoding="utf-8", errors="replace").strip()
        if raw.startswith("{"):
            try:
                rec = fast_json.loads(raw)
                ts_orig, ts_utc, prec = normalize_timestamp(rec.get("timestamp") or rec.get("timestamp_utc"))
                proc_name = str(rec.get("process") or rec.get("comm") or file_path.stem)
                pid = rec.get("pid")
                sig = rec.get("signal") or rec.get("exception")
                fault_mod = rec.get("faulting_module")
                platform = str(rec.get("platform") or "linux")
                result.events.append(
                    NormalizedEvent(
                        event_id=f"EVT-{start_event_seq:06d}",
                        timestamp_original=ts_orig,
                        timestamp_utc=ts_utc,
                        timestamp_precision=prec,
                        source_platform=platform,
                        source_type="crash",
                        event_type="process_crash",
                        host_id=str(rec.get("host_id") or host_id),
                        process=ProcessInfo(
                            pid=int(pid) if isinstance(pid, int) else None,
                            name=proc_name,
                            image_path=rec.get("exe"),
                        ),
                        severity="high",
                        summary=f"Crash: {proc_name} (PID {pid}) signal={sig} module={fault_mod or 'unknown'}",
                        raw_evidence_ref=f"evidence://{evidence_id}",
                        parser=ParserInfo(name=self.name, version=self.version),
                        metadata={"FaultingModuleName": fault_mod, "ExceptionCode": sig},
                    )
                )
            except Exception as exc:
                result.warnings.append(f"{file_path.name}: malformed crash JSON ({exc})")
        return result
