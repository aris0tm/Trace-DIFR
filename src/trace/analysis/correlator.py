"""Deterministic correlation, timeline, ATT&CK mapping, and behavioral feature engine."""

from __future__ import annotations

import ipaddress
import re
from collections import defaultdict
from datetime import datetime, timezone
from typing import Dict, List, Optional, Set, Tuple

from trace.analysis.static_analyzer import string_entropy
from trace.models import (
    AttackStageAssessment,
    ConfidenceLabel,
    CrashAnalysis,
    ExecutableAnalysis,
    FindingRecord,
    NetworkIndicator,
    NormalizedEvent,
    Severity,
)

_TEMP_PATH_RE = re.compile(
    r"(/tmp/|/dev/shm/|/var/tmp/|\\temp\\|appdata\\local\\temp|programdata|/users/shared/)",
    re.IGNORECASE,
)
_PARENT_RISKY = {"nginx", "apache2", "httpd", "w3wp.exe", "winword.exe", "excel.exe", "outlook.exe", "postgres", "mysqld"}
_CHILD_SHELLS = {"sh", "bash", "dash", "zsh", "cmd.exe", "powershell.exe", "pwsh", "python", "python3", "perl", "curl", "wget"}

_ALL_TACTICS: List[Tuple[str, str]] = [
    ("TA0001", "Initial Access"),
    ("TA0002", "Execution"),
    ("TA0003", "Persistence"),
    ("TA0004", "Privilege Escalation"),
    ("TA0005", "Defense Evasion"),
    ("TA0006", "Credential Access"),
    ("TA0007", "Discovery"),
    ("TA0008", "Lateral Movement"),
    ("TA0011", "Command and Control"),
    ("TA0009", "Collection"),
    ("TA0010", "Exfiltration"),
    ("TA0040", "Impact"),
]

_TECHNIQUE_TO_TACTIC: Dict[str, str] = {
    "T1190": "TA0001",
    "T1078": "TA0001",
    "T1059.004": "TA0002",
    "T1059.001": "TA0002",
    "T1059": "TA0002",
    "T1053.005": "TA0003",
    "T1053.003": "TA0003",
    "T1543.003": "TA0003",
    "T1543.001": "TA0003",
    "T1548.003": "TA0004",
    "T1027": "TA0005",
    "T1036": "TA0005",
    "T1110": "TA0006",
    "T1071.001": "TA0011",
    "T1071.004": "TA0011",
    "T1560": "TA0009",
    "T1041": "TA0010",
    "T1499": "TA0040",
}


def _parse_utc(ts: str) -> Optional[datetime]:
    if not ts or ts == "unknown":
        return None
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00")).astimezone(timezone.utc)
    except ValueError:
        return None


def _is_external_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        return not (ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_multicast)
    except ValueError:
        return False


def _ev_id_from_ref(ref: str) -> str:
    return ref.replace("evidence://", "") if ref.startswith("evidence://") else ref


class CorrelationEngine:
    """Runs deterministic DFIR rules over normalized events and static executable results."""

    def correlate(
        self,
        events: List[NormalizedEvent],
        executables: List[ExecutableAnalysis],
    ) -> Tuple[
        List[NormalizedEvent],
        List[FindingRecord],
        List[CrashAnalysis],
        List[NetworkIndicator],
        List[AttackStageAssessment],
        Dict[str, float],
    ]:
        # 1. Sort timeline chronologically (unknown timestamps last)
        timeline = sorted(
            events,
            key=lambda e: (1 if e.timestamp_utc == "unknown" else 0, e.timestamp_utc, e.event_id),
        )

        findings: List[FindingRecord] = []
        crashes: List[CrashAnalysis] = []
        f_seq = 1

        # Build PID -> process name map (per platform/host)
        pid_to_proc: Dict[int, NormalizedEvent] = {}
        for ev in timeline:
            if ev.process and ev.process.pid is not None and ev.event_type == "process_start":
                pid_to_proc[ev.process.pid] = ev

        # 2. Crash analysis & Crash-to-Execution correlation
        crash_events = [e for e in timeline if e.source_type == "crash"]
        min_crash_delta = 9999.0
        for ce in crash_events:
            c_dt = _parse_utc(ce.timestamp_utc)
            post_ids: List[str] = []
            post_ev_refs: Set[str] = {_ev_id_from_ref(ce.raw_evidence_ref)}
            for oe in timeline:
                if oe.event_id == ce.event_id or oe.event_type != "process_start":
                    continue
                o_dt = _parse_utc(oe.timestamp_utc)
                if c_dt and o_dt:
                    delta = (o_dt - c_dt).total_seconds()
                    if 0 <= delta <= 15.0:
                        post_ids.append(oe.event_id)
                        post_ev_refs.add(_ev_id_from_ref(oe.raw_evidence_ref))
                        min_crash_delta = min(min_crash_delta, delta)

            proc_name = ce.process.name if ce.process and ce.process.name else "unknown"
            crashes.append(
                CrashAnalysis(
                    event_id=ce.event_id,
                    timestamp_utc=ce.timestamp_utc,
                    platform=ce.source_platform,
                    process_name=proc_name,
                    pid=ce.process.pid if ce.process else None,
                    faulting_module=ce.metadata.get("FaultingModuleName"),
                    signal_or_exception=ce.metadata.get("ExceptionCode"),
                    raw_evidence_ref=ce.raw_evidence_ref,
                    correlated_post_crash_events=post_ids,
                    notes=(
                        f"{len(post_ids)} process launch(es) observed within 15s post-crash"
                        if post_ids
                        else "No immediate post-crash process launch observed within 15s"
                    ),
                )
            )
            if post_ids:
                findings.append(
                    FindingRecord(
                        finding_id=f"FND-{f_seq:06d}",
                        title=f"Process Execution Immediately Following {proc_name} Crash",
                        classification="Crash-to-Execution Correlation",
                        severity=Severity.HIGH,
                        status=ConfidenceLabel.STRONGLY_SUPPORTED,
                        description=(
                            f"Service/application '{proc_name}' crashed at {ce.timestamp_utc}, followed within "
                            f"{min_crash_delta:.1f}s by new process execution ({', '.join(post_ids)})."
                        ),
                        supporting_evidence_ids=sorted(post_ev_refs),
                        supporting_event_ids=[ce.event_id] + post_ids,
                        mitre_attack=["T1190", "T1059", "T1499"],
                        confidence_rationale=(
                            "Temporal proximity (<=15s) between crash telemetry and subsequent process start "
                            "is directly observed across independent log records."
                        ),
                        recommended_next_step=(
                            "Inspect crash dump/faulting module and verify whether post-crash child process "
                            "matches expected service recovery behavior."
                        ),
                    )
                )
                f_seq += 1

        # 3. Temp/Staging Execution & High-Entropy Binary
        temp_exec_events = [
            e for e in timeline
            if e.process and e.process.image_path and _TEMP_PATH_RE.search(e.process.image_path)
        ]
        high_ent_exes = [ex for ex in executables if ex.high_entropy_flag]
        if temp_exec_events or high_ent_exes:
            ev_ids = sorted(
                {_ev_id_from_ref(e.raw_evidence_ref) for e in temp_exec_events}
                | {ex.evidence_id for ex in high_ent_exes}
            )
            evt_ids = [e.event_id for e in temp_exec_events]
            sev = Severity.HIGH if (temp_exec_events and high_ent_exes) else Severity.MEDIUM
            status = ConfidenceLabel.STRONGLY_SUPPORTED if (temp_exec_events and high_ent_exes) else ConfidenceLabel.OBSERVED
            paths = sorted({e.process.image_path for e in temp_exec_events if e.process and e.process.image_path})
            ent_desc = ", ".join(f"{ex.file_name} (H={ex.shannon_entropy})" for ex in high_ent_exes)
            findings.append(
                FindingRecord(
                    finding_id=f"FND-{f_seq:06d}",
                    title="Execution or Staging of Binary in Temporary Directory" + (" with High Entropy" if high_ent_exes else ""),
                    classification="Suspicious Binary / Execution Path",
                    severity=sev,
                    status=status,
                    description=(
                        f"Observed activity involving temporary/staging paths ({', '.join(paths) or 'file artifacts'}). "
                        + (f"Static analysis flagged high-entropy binaries: {ent_desc}." if ent_desc else "")
                    ),
                    supporting_evidence_ids=ev_ids,
                    supporting_event_ids=evt_ids,
                    mitre_attack=["T1059.004", "T1027"],
                    confidence_rationale=(
                        "Execution path and/or static SHA-256 + Shannon entropy (>=7.2) directly measured from collected evidence."
                    ),
                    recommended_next_step="Preserve binary in quarantine vault and perform isolated reverse engineering or hash lookup.",
                )
            )
            f_seq += 1

        # 4. Suspicious Parent-Child Lineage
        susp_lineage: List[NormalizedEvent] = []
        for ev in timeline:
            if not ev.process:
                continue
            cname = (ev.process.name or "").lower()
            if cname in _CHILD_SHELLS and ev.process.parent_pid in pid_to_proc:
                parent = pid_to_proc[ev.process.parent_pid]
                pname = (parent.process.name or "").lower() if parent.process else ""
                if pname in _PARENT_RISKY:
                    susp_lineage.append(ev)

        if susp_lineage:
            findings.append(
                FindingRecord(
                    finding_id=f"FND-{f_seq:06d}",
                    title="Server or Application Spawning Command Shell / Script Interpreter",
                    classification="Suspicious Process Lineage",
                    severity=Severity.HIGH,
                    status=ConfidenceLabel.STRONGLY_SUPPORTED,
                    description=(
                        f"Detected {len(susp_lineage)} shell/interpreter process(es) spawned by server/application parents: "
                        + ", ".join(f"{e.process.name} (PID {e.process.pid}, PPID {e.process.parent_pid})" for e in susp_lineage if e.process)
                    ),
                    supporting_evidence_ids=sorted({_ev_id_from_ref(e.raw_evidence_ref) for e in susp_lineage}),
                    supporting_event_ids=[e.event_id for e in susp_lineage],
                    mitre_attack=["T1059.004", "T1059.001"],
                    confidence_rationale="Parent-child PID linkage directly observed in normalized process telemetry.",
                    recommended_next_step="Review full command-line arguments and inspect parent service for RCE or web-shell indicators.",
                )
            )
            f_seq += 1

        # 5. Authentication Anomalies & Privilege Escalation
        auth_fails = [e for e in timeline if e.event_type == "auth_failure"]
        auth_succ = [e for e in timeline if e.event_type == "auth_success"]
        priv_esc = [e for e in timeline if e.event_type == "privilege_escalation"]
        if len(auth_fails) >= 3:
            fail_ips = {e.network.remote_ip for e in auth_fails if e.network and e.network.remote_ip}
            succ_from_same = [
                e for e in auth_succ if e.network and e.network.remote_ip and e.network.remote_ip in fail_ips
            ]
            sev = Severity.HIGH if succ_from_same else Severity.MEDIUM
            findings.append(
                FindingRecord(
                    finding_id=f"FND-{f_seq:06d}",
                    title="Repeated Authentication Failures" + (" Followed by Successful Logon" if succ_from_same else ""),
                    classification="Authentication / Credential Access",
                    severity=sev,
                    status=ConfidenceLabel.STRONGLY_SUPPORTED if succ_from_same else ConfidenceLabel.OBSERVED,
                    description=(
                        f"Observed {len(auth_fails)} failed authentication attempt(s) across IP(s): "
                        f"{', '.join(sorted(fail_ips)) or 'local'}. "
                        + (f"Subsequently observed {len(succ_from_same)} successful login(s) from matching IP(s)." if succ_from_same else "")
                    ),
                    supporting_evidence_ids=sorted({_ev_id_from_ref(e.raw_evidence_ref) for e in auth_fails + succ_from_same}),
                    supporting_event_ids=[e.event_id for e in (auth_fails + succ_from_same)[:20]],
                    mitre_attack=["T1110", "T1078"] if succ_from_same else ["T1110"],
                    confidence_rationale="Authentication failure and logon records directly observed in system/security logs.",
                    recommended_next_step="Verify source IP legitimacy, rotate affected credentials, and audit post-login commands.",
                )
            )
            f_seq += 1

        if priv_esc:
            findings.append(
                FindingRecord(
                    finding_id=f"FND-{f_seq:06d}",
                    title="Privileged Execution / Escalation Telemetry Observed",
                    classification="Privilege Escalation",
                    severity=Severity.MEDIUM,
                    status=ConfidenceLabel.OBSERVED,
                    description=f"Recorded {len(priv_esc)} privilege elevation event(s) (sudo / special privileges).",
                    supporting_evidence_ids=sorted({_ev_id_from_ref(e.raw_evidence_ref) for e in priv_esc}),
                    supporting_event_ids=[e.event_id for e in priv_esc[:15]],
                    mitre_attack=["T1548.003"],
                    confidence_rationale="Elevation events recorded in authentication/security telemetry.",
                    recommended_next_step="Confirm whether privileged commands were authorized by change management.",
                )
            )
            f_seq += 1

        # 6. Persistence Mechanisms
        persist_events = [
            e for e in timeline
            if e.source_type == "persistence"
            or e.event_type in ("scheduled_task_created", "service_installed", "launchd_plist", "launchd_event", "persistence_event")
        ]
        if persist_events:
            findings.append(
                FindingRecord(
                    finding_id=f"FND-{f_seq:06d}",
                    title="Persistence Mechanism Creation or Modification",
                    classification="Persistence",
                    severity=Severity.HIGH,
                    status=ConfidenceLabel.OBSERVED,
                    description=(
                        f"Detected {len(persist_events)} persistence-related artifact/event(s): "
                        + "; ".join(e.summary[:90] for e in persist_events[:5])
                    ),
                    supporting_evidence_ids=sorted({_ev_id_from_ref(e.raw_evidence_ref) for e in persist_events}),
                    supporting_event_ids=[e.event_id for e in persist_events],
                    mitre_attack=["T1053.005", "T1543.003", "T1543.001"],
                    confidence_rationale="Persistence configuration or creation event directly present in logs/plists.",
                    recommended_next_step="Audit target binary/script referenced by the scheduled task, service, or LaunchAgent.",
                )
            )
            f_seq += 1

        # 7. Network & DNS Aggregation + Exfiltration / C2 Assessment
        net_map: Dict[Tuple[str, str], NetworkIndicator] = {}
        max_dns_ent = 0.0
        total_bytes_out = 0
        for ev in timeline:
            if not ev.network:
                continue
            ev_ref = _ev_id_from_ref(ev.raw_evidence_ref)
            if ev.network.remote_ip:
                key = ("ip", ev.network.remote_ip)
                ind = net_map.setdefault(
                    key,
                    NetworkIndicator(indicator=ev.network.remote_ip, indicator_type="ip"),
                )
                ind.connection_count += 1
                ind.bytes_out_total += ev.network.bytes_out or 0
                total_bytes_out += ev.network.bytes_out or 0
                if ev.network.remote_port and ev.network.remote_port not in ind.ports:
                    ind.ports.append(ev.network.remote_port)
                if ev.process and ev.process.name and ev.process.name not in ind.associated_processes:
                    ind.associated_processes.append(ev.process.name)
                if ev_ref not in ind.evidence_ids:
                    ind.evidence_ids.append(ev_ref)
                if _is_external_ip(ev.network.remote_ip) and (ind.bytes_out_total >= 5_000_000 or any(p in (4444, 1337, 8443, 9001) for p in ind.ports)):
                    ind.flagged = True
                    ind.flag_reason = "High outbound transfer or suspicious C2 port to external IP"

            if ev.network.domain:
                key = ("domain", ev.network.domain)
                d_ent = string_entropy(ev.network.domain.split(".")[0])
                max_dns_ent = max(max_dns_ent, d_ent)
                ind = net_map.setdefault(
                    key,
                    NetworkIndicator(indicator=ev.network.domain, indicator_type="domain", entropy=d_ent),
                )
                ind.connection_count += 1
                if ev.process and ev.process.name and ev.process.name not in ind.associated_processes:
                    ind.associated_processes.append(ev.process.name)
                if ev_ref not in ind.evidence_ids:
                    ind.evidence_ids.append(ev_ref)
                if d_ent >= 3.8:
                    ind.flagged = True
                    ind.flag_reason = f"High-entropy DNS label ({d_ent} >= 3.8), possible DGA or DNS tunneling"

        network_indicators = sorted(net_map.values(), key=lambda x: (not x.flagged, -x.connection_count, x.indicator))
        flagged_net = [n for n in network_indicators if n.flagged]
        if flagged_net:
            findings.append(
                FindingRecord(
                    finding_id=f"FND-{f_seq:06d}",
                    title="Suspicious External Network Activity / High-Entropy DNS",
                    classification="Command & Control / Potential Exfiltration",
                    severity=Severity.HIGH,
                    status=ConfidenceLabel.SUSPECTED,
                    description=(
                        f"Flagged {len(flagged_net)} network indicator(s): "
                        + "; ".join(f"{n.indicator} ({n.flag_reason})" for n in flagged_net[:5])
                    ),
                    supporting_evidence_ids=sorted({eid for n in flagged_net for eid in n.evidence_ids}),
                    supporting_event_ids=[
                        e.event_id for e in timeline
                        if e.network and ((e.network.remote_ip in {n.indicator for n in flagged_net}) or (e.network.domain in {n.indicator for n in flagged_net}))
                    ][:20],
                    contradicting_or_limiting_evidence=(
                        "Outbound transfer volume or high-entropy DNS alone does not confirm data exfiltration "
                        "without packet payload inspection or file-access correlation."
                    ),
                    mitre_attack=["T1071.001", "T1071.004", "T1041"],
                    confidence_rationale=(
                        "Network connection/DNS records observed, but payload contents were not captured; "
                        "classified as Suspected per TRACE uncertainty policy."
                    ),
                    recommended_next_step="Check firewall/proxy logs, sinkhole suspicious external IPs, and inspect process socket descriptors.",
                )
            )
            f_seq += 1

        # 8. Build 12-stage MITRE ATT&CK Matrix
        tactic_findings: Dict[str, List[FindingRecord]] = defaultdict(list)
        tactic_techs: Dict[str, Set[str]] = defaultdict(set)
        for fnd in findings:
            for tech in fnd.mitre_attack:
                tactic_id = _TECHNIQUE_TO_TACTIC.get(tech)
                if tactic_id:
                    tactic_findings[tactic_id].append(fnd)
                    tactic_techs[tactic_id].add(tech)

        attack_chain: List[AttackStageAssessment] = []
        for tid, tname in _ALL_TACTICS:
            matched = tactic_findings.get(tid, [])
            if not matched:
                attack_chain.append(
                    AttackStageAssessment(
                        tactic_id=tid,
                        tactic_name=tname,
                        status=ConfidenceLabel.NOT_OBSERVED,
                        summary=f"No telemetry in the analyzed bundle supported {tname}.",
                    )
                )
            else:
                # Pick highest confidence among matched findings
                best_status = ConfidenceLabel.SUSPECTED
                if any(f.status == ConfidenceLabel.STRONGLY_SUPPORTED for f in matched):
                    best_status = ConfidenceLabel.STRONGLY_SUPPORTED
                elif any(f.status == ConfidenceLabel.OBSERVED for f in matched):
                    best_status = ConfidenceLabel.OBSERVED
                ev_ids = sorted({eid for f in matched for eid in f.supporting_evidence_ids})
                attack_chain.append(
                    AttackStageAssessment(
                        tactic_id=tid,
                        tactic_name=tname,
                        status=best_status,
                        techniques=sorted(tactic_techs[tid]),
                        supporting_finding_ids=[f.finding_id for f in matched],
                        supporting_evidence_ids=ev_ids,
                        summary="; ".join(f.title for f in matched[:3]),
                    )
                )

        # 9. Behavioral Feature Vector (Section 13.3)
        unique_ext_ips = sum(1 for n in network_indicators if n.indicator_type == "ip" and _is_external_ip(n.indicator))
        max_bin_ent = max((ex.shannon_entropy for ex in executables), default=0.0)
        behavioral_features: Dict[str, float] = {
            "exec_from_temp_dir": 1.0 if temp_exec_events else 0.0,
            "crash_to_spawn_delta_sec": round(min_crash_delta, 2) if min_crash_delta < 9999.0 else -1.0,
            "max_binary_entropy": round(max_bin_ent, 4),
            "suspicious_parent_child_count": float(len(susp_lineage)),
            "auth_failure_count": float(len(auth_fails)),
            "persistence_event_count": float(len(persist_events)),
            "unique_external_ips": float(unique_ext_ips),
            "max_dns_entropy": round(max_dns_ent, 4),
            "total_bytes_out_mb": round(total_bytes_out / (1024.0 * 1024.0), 3),
        }

        return timeline, findings, crashes, network_indicators, attack_chain, behavioral_features
