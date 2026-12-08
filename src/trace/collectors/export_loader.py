"""Export Mode loader for portable evidence directories and .zip bundles."""

from __future__ import annotations

import tempfile
import zipfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

from trace import fast_json
from trace.analysis.static_analyzer import analyze_executable, compute_hashes, is_candidate_executable
from trace.models import (
    ContainmentAction,
    EvidenceRecord,
    ExecutableAnalysis,
    NormalizedEvent,
    UnavailableSource,
)
from trace.parsers.registry import ParserRegistry

_MAX_ZIP_EXTRACT_BYTES = 250 * 1024 * 1024  # 250 MB zip-bomb guard


@dataclass
class LoadedBundle:
    host_metadata: Dict[str, Any] = field(default_factory=dict)
    evidence_records: List[EvidenceRecord] = field(default_factory=list)
    events: List[NormalizedEvent] = field(default_factory=list)
    executables: List[ExecutableAnalysis] = field(default_factory=list)
    containment_actions: List[ContainmentAction] = field(default_factory=list)
    unavailable_sources: List[UnavailableSource] = field(default_factory=list)
    diagnostics: List[str] = field(default_factory=list)
    manifest_present: bool = False


class ExportBundleLoader:
    def __init__(self, registry: ParserRegistry | None = None) -> None:
        self.registry = registry or ParserRegistry()

    def load(self, source_path: Path) -> LoadedBundle:
        source_path = source_path.resolve()
        if not source_path.exists():
            raise FileNotFoundError(f"Evidence source not found: {source_path}")

        if source_path.is_file() and source_path.suffix.lower() == ".zip":
            with tempfile.TemporaryDirectory(prefix="trace_bundle_") as tmpdir:
                extract_root = Path(tmpdir)
                self._safe_extract_zip(source_path, extract_root)
                return self._load_directory(extract_root)

        if source_path.is_dir():
            return self._load_directory(source_path)

        # Single file mode
        bundle = LoadedBundle()
        self._process_single_file(source_path, source_path.parent, bundle, seq_base=1)
        return bundle

    def _safe_extract_zip(self, zip_path: Path, dest: Path) -> None:
        total_uncompressed = 0
        with zipfile.ZipFile(zip_path, "r") as zf:
            for info in zf.infolist():
                total_uncompressed += info.file_size
                if total_uncompressed > _MAX_ZIP_EXTRACT_BYTES:
                    raise ValueError("Archive exceeds maximum safe extraction size (zip-bomb guard)")
                target = (dest / info.filename).resolve()
                if not str(target).startswith(str(dest.resolve())):
                    raise ValueError(f"Path traversal blocked in archive entry: {info.filename}")
            zf.extractall(dest)

    def _load_directory(self, root: Path) -> LoadedBundle:
        bundle = LoadedBundle()
        manifest_path = root / "manifest.json"
        if manifest_path.exists():
            bundle.manifest_present = True
            try:
                manifest = fast_json.loads(manifest_path.read_text(encoding="utf-8", errors="replace"))
                if isinstance(manifest, dict):
                    bundle.host_metadata.update(manifest.get("system", {}))
                    for act in manifest.get("containment_actions", []):
                        try:
                            bundle.containment_actions.append(ContainmentAction(**act))
                        except Exception as exc:
                            bundle.diagnostics.append(f"Invalid containment record in manifest: {exc}")
                    for unavail in manifest.get("unavailable_sources", []):
                        try:
                            bundle.unavailable_sources.append(UnavailableSource(**unavail))
                        except Exception:
                            pass
            except Exception as exc:
                bundle.diagnostics.append(f"Failed to parse manifest.json: {exc}")

        sys_meta_path = root / "metadata" / "system.json"
        if sys_meta_path.exists():
            try:
                sys_meta = fast_json.loads(sys_meta_path.read_text(encoding="utf-8", errors="replace"))
                if isinstance(sys_meta, dict):
                    bundle.host_metadata.update(sys_meta)
                    for unavail in sys_meta.get("unavailable_sources", []):
                        if isinstance(unavail, dict) and "source_name" in unavail:
                            bundle.unavailable_sources.append(UnavailableSource(**unavail))
            except Exception as exc:
                bundle.diagnostics.append(f"Failed to parse metadata/system.json: {exc}")

        seq_base = 1
        all_files = sorted(p for p in root.rglob("*") if p.is_file())
        for fpath in all_files:
            rel = fpath.relative_to(root).as_posix()
            if rel in ("manifest.json", "metadata/system.json") or rel.startswith("vault/"):
                continue
            seq_base = self._process_single_file(fpath, root, bundle, seq_base)

        return bundle

    def _process_single_file(
        self, fpath: Path, root: Path, bundle: LoadedBundle, seq_base: int
    ) -> int:
        ev_id = f"EV-{len(bundle.evidence_records) + 1:06d}"
        rel = fpath.relative_to(root).as_posix() if fpath.is_relative_to(root) else fpath.name
        sha256, _, _, size = compute_hashes(fpath)
        header = fpath.read_bytes()[:4096]
        host_id = str(bundle.host_metadata.get("hostname") or "unknown-host")
        collected_at = str(
            bundle.host_metadata.get("collected_at_utc")
            or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        )

        # Static executable inspection
        if "files/" in rel or is_candidate_executable(fpath, header):
            exe_analysis = analyze_executable(fpath, evidence_id=ev_id)
            bundle.executables.append(exe_analysis)
            if "files/" in rel or exe_analysis.binary_format != "Unknown/Data":
                bundle.evidence_records.append(
                    EvidenceRecord(
                        evidence_id=ev_id,
                        source_path=str(fpath),
                        relative_path=rel,
                        evidence_type="executable" if exe_analysis.binary_format != "Unknown/Data" else "file",
                        format_name=exe_analysis.binary_format,
                        source_platform=self._infer_platform(rel, exe_analysis.binary_format),
                        collection_method="export_bundle",
                        collected_at_utc=collected_at,
                        file_size=size,
                        sha256=sha256,
                        parser_name="static_executable_analyzer",
                        events_extracted=0,
                    )
                )
                return seq_base

        parser = self.registry.detect(fpath)
        if parser is None:
            bundle.diagnostics.append(f"Skipped unsupported/unrecognized file: {rel}")
            bundle.evidence_records.append(
                EvidenceRecord(
                    evidence_id=ev_id,
                    source_path=str(fpath),
                    relative_path=rel,
                    evidence_type="unparsed",
                    format_name="unknown",
                    source_platform=self._infer_platform(rel, ""),
                    collection_method="export_bundle",
                    collected_at_utc=collected_at,
                    file_size=size,
                    sha256=sha256,
                    parser_name="none",
                    integrity_status="verified",
                    events_extracted=0,
                    warnings=["No matching parser"],
                )
            )
            return seq_base

        parsed = parser.parse(fpath, evidence_id=ev_id, host_id=host_id, start_event_seq=seq_base)
        bundle.events.extend(parsed.events)
        bundle.diagnostics.extend(parsed.warnings)
        platform = parsed.events[0].source_platform if parsed.events else self._infer_platform(rel, parser.name)

        bundle.evidence_records.append(
            EvidenceRecord(
                evidence_id=ev_id,
                source_path=str(fpath),
                relative_path=rel,
                evidence_type=parsed.events[0].source_type if parsed.events else "log",
                format_name=parser.name,
                source_platform=platform,
                collection_method="export_bundle",
                collected_at_utc=collected_at,
                file_size=size,
                sha256=sha256,
                parser_name=parser.name,
                parser_version=parser.version,
                integrity_status="verified",
                events_extracted=len(parsed.events),
                warnings=parsed.warnings,
            )
        )
        return seq_base + len(parsed.events)

    @staticmethod
    def _infer_platform(rel: str, hint: str) -> str:
        low = f"{rel} {hint}".lower()
        if any(k in low for k in ("win", "evtx", "wer", "pe (")):
            return "windows"
        if any(k in low for k in ("mac", "ips", "plist", "mach-o", "oslog")):
            return "macos"
        if any(k in low for k in ("linux", "journal", "syslog", "auth.log", "elf")):
            return "linux"
        return "cross-platform"
