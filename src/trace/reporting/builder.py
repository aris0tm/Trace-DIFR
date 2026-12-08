"""ReportBuilder: assembles a complete, zero-placeholder InvestigationReport from analysis outputs."""

from __future__ import annotations

import getpass
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from trace import __version__
from trace.collectors.export_loader import LoadedBundle
from trace.models import (
    AttackStageAssessment,
    ConfidenceLabel,
    CrashAnalysis,
    FindingRecord,
    InvestigationReport,
    NetworkIndicator,
    NormalizedEvent,
    Severity,
)


class ReportBuilder:
    def build(
        self,
        *,
        bundle: LoadedBundle,
        timeline: List[NormalizedEvent],
        findings: List[FindingRecord],
        crashes: List[CrashAnalysis],
        network_indicators: List[NetworkIndicator],
        attack_chain: List[AttackStageAssessment],
        behavioral_features: Dict[str, float],
        investigation_mode: str,
        case_id: Optional[str] = None,
        operator: Optional[str] = None,
        ml_model_info: Optional[Dict[str, Any]] = None,
        llm_narrative: Optional[Dict[str, Any]] = None,
    ) -> InvestigationReport:
        now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        op = operator or str(bundle.host_metadata.get("operator") or getpass.getuser())
        cid = case_id or f"CASE-{datetime.now(timezone.utc).strftime('%Y%m%d')}-{uuid.uuid4().hex[:6].upper()}"
        platforms = sorted({ev.source_platform for ev in timeline if ev.source_platform} | {ex.binary_format.split()[0].lower() for ex in bundle.executables if ex.binary_format != "Unknown/Data"})
        if not platforms and bundle.host_metadata.get("platform"):
            platforms = [str(bundle.host_metadata["platform"])]
        if not platforms:
            platforms = ["cross-platform"]

        # Severity counts
        crit_cnt = sum(1 for f in findings if f.severity == Severity.CRITICAL)
        high_cnt = sum(1 for f in findings if f.severity == Severity.HIGH)
        med_cnt = sum(1 for f in findings if f.severity == Severity.MEDIUM)
        active_tactics = [a.tactic_name for a in attack_chain if a.status != ConfidenceLabel.NOT_OBSERVED]

        # Synthesize concrete executive summary (zero placeholders)
        if llm_narrative and llm_narrative.get("executive_summary"):
            exec_summary = str(llm_narrative["executive_summary"])
        else:
            host_label = bundle.host_metadata.get("hostname") or "target host"
            if findings:
                top_titles = "; ".join(f.title for f in findings[:3])
                exec_summary = (
                    f"TRACE v{__version__} analyzed {len(bundle.evidence_records)} evidence artifact(s) and "
                    f"{len(timeline)} normalized event(s) from {host_label} ({', '.join(platforms)}) in "
                    f"{investigation_mode} mode. Analysis identified {len(findings)} finding(s) "
                    f"({crit_cnt} Critical, {high_cnt} High, {med_cnt} Medium), including: {top_titles}. "
                    f"Supported MITRE ATT&CK tactics: {', '.join(active_tactics) or 'None mapped'}. "
                    f"Containment actions recorded: {len(bundle.containment_actions)}."
                )
            else:
                exec_summary = (
                    f"TRACE v{__version__} analyzed {len(bundle.evidence_records)} evidence artifact(s) and "
                    f"{len(timeline)} normalized event(s) from {host_label} ({', '.join(platforms)}) in "
                    f"{investigation_mode} mode. Deterministic correlation rules produced 0 security findings "
                    f"and {len(crashes)} crash record(s). Absence of findings reflects only the telemetry present "
                    f"in the analyzed bundle."
                )

        scope_statement = (
            f"On-demand DFIR triage covering {len(bundle.evidence_records)} source artifact(s) across "
            f"platform(s): {', '.join(platforms)}. "
            + (
                f"{len(bundle.unavailable_sources)} telemetry source(s) were reported unavailable."
                if bundle.unavailable_sources
                else "All submitted bundle sources were accessible."
            )
        )

        # Evidence gaps
        gaps: List[str] = []
        for u in bundle.unavailable_sources:
            gaps.append(f"Unavailable source [{u.platform}] {u.source_name}: {u.reason}")
        if not crashes:
            gaps.append("No crash dumps or faulting-module telemetry were present in the analyzed evidence.")
        if not bundle.executables:
            gaps.append("No standalone executable binaries were submitted for static PE/ELF/Mach-O inspection.")
        if not network_indicators:
            gaps.append("No network connection or DNS query logs were present; C2 and exfiltration remain Unknown / insufficient evidence.")
        if any(e.timestamp_utc == "unknown" for e in timeline):
            gaps.append("One or more records lacked parseable timestamps and were placed at the end of the timeline.")

        # Recommended next steps
        next_steps: List[str] = []
        seen_steps = set()
        for f in findings:
            if f.recommended_next_step not in seen_steps:
                next_steps.append(f.recommended_next_step)
                seen_steps.add(f.recommended_next_step)
        if not next_steps:
            next_steps.append("Preserve the evidence bundle manifest and expand telemetry collection if suspicious activity is still suspected.")

        return InvestigationReport(
            report_id=f"RPT-{uuid.uuid4().hex[:8].upper()}",
            generated_at_utc=now_utc,
            tool_version=__version__,
            operator=op,
            case_id=cid,
            investigation_mode=investigation_mode,
            target_platforms=platforms,
            host_metadata=bundle.host_metadata,
            executive_summary=exec_summary,
            scope_statement=scope_statement,
            unavailable_sources=bundle.unavailable_sources,
            evidence_inventory=bundle.evidence_records,
            containment_actions=bundle.containment_actions,
            findings=findings,
            timeline=timeline,
            attack_chain=attack_chain,
            crash_analyses=crashes,
            executable_analyses=bundle.executables,
            network_indicators=network_indicators,
            behavioral_features=behavioral_features,
            ml_model_info=ml_model_info,
            llm_narrative=llm_narrative,
            evidence_gaps=gaps,
            recommended_next_steps=next_steps,
            parser_diagnostics=bundle.diagnostics,
        )
