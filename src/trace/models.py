"""Core Pydantic data models for TRACE v2.0 (Common Event, Containment, Finding, Report)."""

from __future__ import annotations

from enum import Enum
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"
    UNKNOWN = "UNKNOWN"


class ConfidenceLabel(str, Enum):
    OBSERVED = "Observed"
    STRONGLY_SUPPORTED = "Strongly supported"
    SUSPECTED = "Suspected"
    NOT_OBSERVED = "Not observed"
    UNKNOWN = "Unknown / insufficient evidence"
    CONTRADICTED = "Contradicted"


class ProcessInfo(BaseModel):
    pid: Optional[int] = None
    parent_pid: Optional[int] = None
    name: Optional[str] = None
    image_path: Optional[str] = None
    command_line: Optional[str] = None
    entropy: Optional[float] = None
    signed: Optional[bool] = None


class NetworkInfo(BaseModel):
    local_ip: Optional[str] = None
    local_port: Optional[int] = None
    remote_ip: Optional[str] = None
    remote_port: Optional[int] = None
    protocol: Optional[str] = None
    domain: Optional[str] = None
    bytes_out: Optional[int] = None
    bytes_in: Optional[int] = None


class FileInfo(BaseModel):
    path: Optional[str] = None
    sha256: Optional[str] = None
    size: Optional[int] = None
    entropy: Optional[float] = None


class ParserInfo(BaseModel):
    name: str
    version: str = "2.0.0"


class NormalizedEvent(BaseModel):
    event_id: str
    timestamp_original: str
    timestamp_utc: str
    timestamp_precision: str = "second"
    source_platform: str
    source_type: str
    event_type: str
    host_id: str = "unknown-host"
    user: Optional[str] = None
    process: Optional[ProcessInfo] = None
    network: Optional[NetworkInfo] = None
    file: Optional[FileInfo] = None
    severity: str = "info"
    summary: str = ""
    raw_evidence_ref: str
    parser: ParserInfo
    metadata: Dict[str, Any] = Field(default_factory=dict)


class EvidenceRecord(BaseModel):
    evidence_id: str
    source_path: str
    relative_path: str
    evidence_type: str
    format_name: str
    source_platform: str
    collection_method: str
    collected_at_utc: str
    file_size: int
    sha256: str
    parser_name: str
    parser_version: str = "2.0.0"
    integrity_status: str = "verified"
    events_extracted: int = 0
    warnings: List[str] = Field(default_factory=list)


class ContainmentAction(BaseModel):
    action_id: str
    timestamp_utc: str
    operator: str
    action_type: str
    target_pid: Optional[int] = None
    target_ip: Optional[str] = None
    original_path: Optional[str] = None
    vault_path: Optional[str] = None
    sha256_before_vault: Optional[str] = None
    firewall_rule_added: Optional[str] = None
    status: str = "completed"
    notes: Optional[str] = None


class MLAssessment(BaseModel):
    model_name: str
    model_sha256: str
    calibrated_probability: float
    anomaly_score: Optional[float] = None
    top_contributors: List[str] = Field(default_factory=list)


class FindingRecord(BaseModel):
    finding_id: str
    title: str
    classification: str
    severity: Severity
    status: ConfidenceLabel
    description: str
    supporting_evidence_ids: List[str] = Field(default_factory=list)
    supporting_event_ids: List[str] = Field(default_factory=list)
    contradicting_or_limiting_evidence: Optional[str] = None
    ml_assessment: Optional[MLAssessment] = None
    mitre_attack: List[str] = Field(default_factory=list)
    confidence_rationale: str
    recommended_next_step: str


class AttackStageAssessment(BaseModel):
    tactic_id: str
    tactic_name: str
    status: ConfidenceLabel
    techniques: List[str] = Field(default_factory=list)
    supporting_finding_ids: List[str] = Field(default_factory=list)
    supporting_evidence_ids: List[str] = Field(default_factory=list)
    summary: str


class ExecutableAnalysis(BaseModel):
    evidence_id: str
    file_path: str
    file_name: str
    file_size: int
    sha256: str
    sha1: str
    md5: str
    binary_format: str
    architecture: Optional[str] = None
    shannon_entropy: float
    high_entropy_flag: bool
    signed: Optional[bool] = None
    signature_detail: str
    sections: List[Dict[str, Any]] = Field(default_factory=list)
    suspicious_indicators: List[str] = Field(default_factory=list)


class CrashAnalysis(BaseModel):
    event_id: str
    timestamp_utc: str
    platform: str
    process_name: str
    pid: Optional[int] = None
    faulting_module: Optional[str] = None
    signal_or_exception: Optional[str] = None
    raw_evidence_ref: str
    correlated_post_crash_events: List[str] = Field(default_factory=list)
    notes: str = ""


class NetworkIndicator(BaseModel):
    indicator: str
    indicator_type: str  # ip, domain
    connection_count: int = 0
    bytes_out_total: int = 0
    ports: List[int] = Field(default_factory=list)
    associated_processes: List[str] = Field(default_factory=list)
    entropy: Optional[float] = None
    flagged: bool = False
    flag_reason: Optional[str] = None
    evidence_ids: List[str] = Field(default_factory=list)


class UnavailableSource(BaseModel):
    source_name: str
    platform: str
    reason: str


class InvestigationReport(BaseModel):
    report_id: str
    generated_at_utc: str
    tool_name: str = "TRACE"
    tool_version: str = "2.0.0"
    operator: str
    case_id: str
    investigation_mode: str  # "Live Read-Only" | "Live + Containment" | "Export / Analyst"
    target_platforms: List[str] = Field(default_factory=list)
    host_metadata: Dict[str, Any] = Field(default_factory=dict)
    executive_summary: str
    scope_statement: str
    unavailable_sources: List[UnavailableSource] = Field(default_factory=list)
    evidence_inventory: List[EvidenceRecord] = Field(default_factory=list)
    containment_actions: List[ContainmentAction] = Field(default_factory=list)
    findings: List[FindingRecord] = Field(default_factory=list)
    timeline: List[NormalizedEvent] = Field(default_factory=list)
    attack_chain: List[AttackStageAssessment] = Field(default_factory=list)
    crash_analyses: List[CrashAnalysis] = Field(default_factory=list)
    executable_analyses: List[ExecutableAnalysis] = Field(default_factory=list)
    network_indicators: List[NetworkIndicator] = Field(default_factory=list)
    behavioral_features: Dict[str, float] = Field(default_factory=dict)
    ml_model_info: Optional[Dict[str, Any]] = None
    llm_narrative: Optional[Dict[str, Any]] = None
    evidence_gaps: List[str] = Field(default_factory=list)
    recommended_next_steps: List[str] = Field(default_factory=list)
    parser_diagnostics: List[str] = Field(default_factory=list)
