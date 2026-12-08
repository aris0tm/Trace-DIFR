"""Network, DNS, and firewall log parser (JSON, NDJSON, CSV)."""

from __future__ import annotations

import csv
from pathlib import Path
from typing import Any, Dict, Optional

from trace import fast_json
from trace.models import NormalizedEvent, ParserInfo, ProcessInfo, NetworkInfo
from trace.parsers.base import BaseParser, ParseResult, normalize_timestamp


class NetworkLogParser(BaseParser):
    name = "network_log_parser"
    version = "2.0.0"

    def can_parse(self, file_path: Path, sample_bytes: bytes) -> bool:
        fname = file_path.name.lower()
        if any(k in fname for k in ("connection", "network", "dns", "firewall", "netflow")):
            return fname.endswith((".json", ".ndjson", ".jsonl", ".csv"))
        text = sample_bytes.decode("utf-8", errors="ignore")
        return '"remote_ip"' in text or '"dst_ip"' in text or '"query_name"' in text

    def parse(
        self,
        file_path: Path,
        evidence_id: str,
        host_id: str = "unknown-host",
        start_event_seq: int = 1,
    ) -> ParseResult:
        result = ParseResult()
        seq = start_event_seq
        ext = file_path.suffix.lower()
        records: list[Dict[str, Any]] = []

        if ext == ".csv":
            with file_path.open("r", encoding="utf-8", errors="replace", newline="") as fh:
                reader = csv.DictReader(fh)
                for row in reader:
                    records.append(dict(row))
        else:
            raw = file_path.read_text(encoding="utf-8", errors="replace").strip()
            if not raw:
                return result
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
                        result.warnings.append(f"{file_path.name}:{idx}: malformed JSON ({exc})")

        for rec in records:
            ts_orig, ts_utc, prec = normalize_timestamp(
                rec.get("timestamp") or rec.get("timestamp_utc") or rec.get("time")
            )
            remote_ip = rec.get("remote_ip") or rec.get("dst_ip") or rec.get("dest_ip")
            domain = rec.get("domain") or rec.get("query_name") or rec.get("qname")
            evt_type = str(rec.get("event_type") or ("dns_query" if domain and not remote_ip else "network_connect"))
            proc_name = rec.get("process_name") or rec.get("process")
            pid = _safe_int(rec.get("pid"))
            bytes_out = _safe_int(rec.get("bytes_out") or rec.get("tx_bytes"))
            bytes_in = _safe_int(rec.get("bytes_in") or rec.get("rx_bytes"))
            rport = _safe_int(rec.get("remote_port") or rec.get("dst_port"))
            lport = _safe_int(rec.get("local_port") or rec.get("src_port"))

            net_info = NetworkInfo(
                local_ip=rec.get("local_ip") or rec.get("src_ip"),
                local_port=lport,
                remote_ip=str(remote_ip) if remote_ip else None,
                remote_port=rport,
                protocol=rec.get("protocol") or rec.get("proto"),
                domain=str(domain) if domain else None,
                bytes_out=bytes_out,
                bytes_in=bytes_in,
            )
            proc_info = ProcessInfo(pid=pid, name=str(proc_name)) if (pid or proc_name) else None
            platform = str(rec.get("platform") or rec.get("source_platform") or "cross-platform")
            sev = str(rec.get("severity") or ("medium" if bytes_out and bytes_out > 5_000_000 else "info")).lower()

            target_desc = domain or f"{remote_ip}:{rport or '*'}"
            summary = f"[{evt_type}] {proc_name or 'socket'} -> {target_desc}"
            if bytes_out:
                summary += f" ({bytes_out} bytes out)"

            result.events.append(
                NormalizedEvent(
                    event_id=f"EVT-{seq:06d}",
                    timestamp_original=ts_orig,
                    timestamp_utc=ts_utc,
                    timestamp_precision=prec,
                    source_platform=platform,
                    source_type="network",
                    event_type=evt_type,
                    host_id=str(rec.get("host_id") or host_id),
                    user=rec.get("user"),
                    process=proc_info,
                    network=net_info,
                    severity=sev,
                    summary=summary[:240],
                    raw_evidence_ref=f"evidence://{evidence_id}",
                    parser=ParserInfo(name=self.name, version=self.version),
                )
            )
            seq += 1

        return result


def _safe_int(val: Any) -> Optional[int]:
    if val is None or val == "":
        return None
    try:
        return int(val)
    except (ValueError, TypeError):
        return None
