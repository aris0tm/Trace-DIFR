"""Windows Event Log (EVTX / XML / JSON) and WER crash parsers."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Dict, Optional

from trace import fast_json
from trace.models import NormalizedEvent, ParserInfo, ProcessInfo, NetworkInfo, FileInfo
from trace.parsers.base import BaseParser, ParseResult, normalize_timestamp

_EVENT_MAP: Dict[int, tuple[str, str, str]] = {
    4624: ("auth", "auth_success", "info"),
    4625: ("auth", "auth_failure", "medium"),
    4672: ("auth", "privilege_escalation", "medium"),
    4688: ("process", "process_start", "info"),
    4698: ("persistence", "scheduled_task_created", "high"),
    4699: ("persistence", "scheduled_task_deleted", "medium"),
    7045: ("persistence", "service_installed", "high"),
    1: ("process", "process_start", "info"),       # Sysmon
    3: ("network", "network_connect", "info"),     # Sysmon
    11: ("file", "file_create", "info"),           # Sysmon
    22: ("network", "dns_query", "info"),          # Sysmon
    1000: ("crash", "process_crash", "high"),      # Application Error
    1001: ("crash", "wer_report", "medium"),       # Windows Error Reporting
    1116: ("av", "defender_detection", "critical"),
}


class WindowsEventParser(BaseParser):
    name = "windows_evtx_parser"
    version = "2.0.0"

    def can_parse(self, file_path: Path, sample_bytes: bytes) -> bool:
        fname = file_path.name.lower()
        if fname.endswith(".evtx"):
            return True
        if sample_bytes.startswith(b"ElfFile\x00"):
            return True
        if fname.endswith((".xml", ".json", ".ndjson")) and any(
            k in fname for k in ("security", "system", "sysmon", "evtx", "windows", "application")
        ):
            return True
        text = sample_bytes.decode("utf-8", errors="ignore")
        return "<Events>" in text or "<Event xmlns=" in text or '"EventID"' in text

    def parse(
        self,
        file_path: Path,
        evidence_id: str,
        host_id: str = "unknown-host",
        start_event_seq: int = 1,
    ) -> ParseResult:
        result = ParseResult()
        header = file_path.read_bytes()[:16]

        # Binary EVTX
        if header.startswith(b"ElfFile\x00") or file_path.suffix.lower() == ".evtx":
            return self._parse_binary_evtx(file_path, evidence_id, host_id, start_event_seq)

        raw_text = file_path.read_text(encoding="utf-8", errors="replace").strip()
        if not raw_text:
            return result

        if raw_text.startswith("<"):
            return self._parse_xml_events(raw_text, file_path.name, evidence_id, host_id, start_event_seq)

        return self._parse_json_events(raw_text, file_path.name, evidence_id, host_id, start_event_seq)

    def _parse_binary_evtx(
        self, file_path: Path, evidence_id: str, host_id: str, start_seq: int
    ) -> ParseResult:
        result = ParseResult()
        try:
            import Evtx.Evtx as evtx  # type: ignore

            seq = start_seq
            with evtx.Evtx(str(file_path)) as log:
                for record in log.records():
                    try:
                        xml_str = record.xml()
                        sub = self._parse_xml_events(xml_str, file_path.name, evidence_id, host_id, seq)
                        result.events.extend(sub.events)
                        result.warnings.extend(sub.warnings)
                        seq += len(sub.events)
                    except Exception as exc:
                        result.warnings.append(f"{file_path.name}: EVTX record error ({exc})")
            return result
        except ImportError:
            result.warnings.append(
                f"{file_path.name}: binary EVTX detected (ElfFile header verified); "
                "install optional 'python-evtx' for full binary record decoding."
            )
            return result

    def _parse_xml_events(
        self, xml_text: str, fname: str, evidence_id: str, host_id: str, start_seq: int
    ) -> ParseResult:
        result = ParseResult()
        seq = start_seq
        try:
            root = ET.fromstring(xml_text)
        except ET.ParseError as exc:
            result.warnings.append(f"{fname}: invalid XML ({exc})")
            return result

        events_nodes = [root] if root.tag.endswith("Event") else root.findall(".//{*}Event")
        for node in events_nodes:
            sys_node = node.find("{*}System")
            if sys_node is None:
                continue
            eid_text = _xml_text(sys_node, "{*}EventID")
            eid = _safe_int(eid_text) or 0
            ts_node = sys_node.find("{*}TimeCreated")
            ts_raw = ts_node.attrib.get("SystemTime") if ts_node is not None else None
            computer = _xml_text(sys_node, "{*}Computer") or host_id

            data_map: Dict[str, str] = {}
            ev_data = node.find("{*}EventData")
            if ev_data is not None:
                for d in ev_data.findall("{*}Data"):
                    name = d.attrib.get("Name")
                    if name:
                        data_map[name] = d.text or ""

            result.events.append(
                self._build_event(seq, eid, ts_raw, computer, data_map, evidence_id)
            )
            seq += 1

        return result

    def _parse_json_events(
        self, raw_text: str, fname: str, evidence_id: str, host_id: str, start_seq: int
    ) -> ParseResult:
        result = ParseResult()
        seq = start_seq
        records: list[Dict[str, Any]] = []

        if raw_text.startswith("["):
            try:
                loaded = fast_json.loads(raw_text)
                if isinstance(loaded, list):
                    records = [r for r in loaded if isinstance(r, dict)]
            except Exception as exc:
                result.warnings.append(f"{fname}: invalid JSON ({exc})")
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
                    result.warnings.append(f"{fname}:{idx}: malformed JSON line ({exc})")

        for rec in records:
            eid = _safe_int(rec.get("EventID") or rec.get("event_id")) or 0
            ts_raw = rec.get("TimeCreated") or rec.get("UtcTime") or rec.get("timestamp")
            computer = str(rec.get("Computer") or rec.get("host_id") or host_id)
            data_map = {str(k): str(v) for k, v in rec.items() if v is not None}
            result.events.append(
                self._build_event(seq, eid, ts_raw, computer, data_map, evidence_id)
            )
            seq += 1

        return result

    def _build_event(
        self,
        seq: int,
        eid: int,
        ts_raw: Optional[str],
        computer: str,
        data: Dict[str, str],
        evidence_id: str,
    ) -> NormalizedEvent:
        ts_orig, ts_utc, prec = normalize_timestamp(ts_raw)
        src_type, evt_type, sev = _EVENT_MAP.get(eid, ("system", f"windows_event_{eid}", "info"))

        image = data.get("NewProcessName") or data.get("Image") or data.get("FaultingApplicationPath")
        cmdline = data.get("CommandLine")
        pid = _safe_int(data.get("NewProcessId") or data.get("ProcessId") or data.get("Pid"))
        ppid = _safe_int(data.get("ProcessId") if "NewProcessId" in data else data.get("ParentProcessId"))
        user = data.get("SubjectUserName") or data.get("TargetUserName") or data.get("User")
        proc_name = Path(image).name if image else data.get("ProcessName")

        proc_info = None
        if any(v is not None for v in (pid, ppid, image, cmdline, proc_name)):
            proc_info = ProcessInfo(
                pid=pid,
                parent_pid=ppid,
                name=proc_name,
                image_path=image,
                command_line=cmdline,
            )

        net_info = None
        if data.get("DestinationIp") or data.get("IpAddress") or data.get("QueryName"):
            net_info = NetworkInfo(
                remote_ip=data.get("DestinationIp") or data.get("IpAddress"),
                remote_port=_safe_int(data.get("DestinationPort")),
                protocol=data.get("Protocol"),
                domain=data.get("QueryName"),
            )

        file_info = None
        if data.get("TargetFilename"):
            file_info = FileInfo(path=data.get("TargetFilename"))

        summary = data.get("Message") or (
            f"EventID={eid} ({evt_type})"
            + (f" proc={proc_name}" if proc_name else "")
            + (f" cmd={cmdline[:100]}" if cmdline else "")
            + (f" dst={net_info.remote_ip}" if net_info and net_info.remote_ip else "")
        )

        return NormalizedEvent(
            event_id=f"EVT-{seq:06d}",
            timestamp_original=ts_orig,
            timestamp_utc=ts_utc,
            timestamp_precision=prec,
            source_platform="windows",
            source_type=src_type,
            event_type=evt_type,
            host_id=computer,
            user=user,
            process=proc_info,
            network=net_info,
            file=file_info,
            severity=sev,
            summary=summary[:260],
            raw_evidence_ref=f"evidence://{evidence_id}",
            parser=ParserInfo(name=self.name, version=self.version),
            metadata={"event_id_num": eid, **{k: v for k, v in data.items() if k in ("FaultingModuleName", "ExceptionCode", "ServiceName", "TaskName")}},
        )


def _xml_text(parent: ET.Element, tag: str) -> Optional[str]:
    node = parent.find(tag)
    return node.text if node is not None else None


def _safe_int(val: Any) -> Optional[int]:
    if val is None or val == "":
        return None
    s = str(val).strip()
    try:
        return int(s, 16) if s.lower().startswith("0x") else int(s)
    except ValueError:
        return None
