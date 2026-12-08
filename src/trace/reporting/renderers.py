"""Report renderers: Self-contained HTML IR dashboard, fast JSON, and plain text."""

from __future__ import annotations

from pathlib import Path
from jinja2 import Environment, FileSystemLoader, select_autoescape

from trace import fast_json
from trace.models import InvestigationReport

_TEMPLATES_DIR = Path(__file__).resolve().parent.parent / "templates"


class JsonReportRenderer:
    def render(self, report: InvestigationReport, output_path: Path, *, indent: bool = True) -> Path:
        data = fast_json.to_dict(report)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(fast_json.dumps(data, indent=indent), encoding="utf-8")
        return output_path


class HtmlReportRenderer:
    def __init__(self) -> None:
        self.env = Environment(
            loader=FileSystemLoader(str(_TEMPLATES_DIR)),
            autoescape=select_autoescape(["html", "xml"]),
        )

    def render(self, report: InvestigationReport, output_path: Path) -> Path:
        report_dict = fast_json.to_dict(report)
        # Escape '</' so embedded JSON cannot prematurely close <script>
        compact_json = fast_json.dumps(report_dict, indent=False).replace("</", "<\\/")

        template = self.env.get_template("ir_report.html")
        html_out = template.render(
            report=report_dict,
            report_json=compact_json,
            json_backend=fast_json.BACKEND,
        )
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(html_out, encoding="utf-8")
        return output_path


class TextReportRenderer:
    def render(self, report: InvestigationReport, output_path: Path) -> Path:
        lines = [
            "=" * 78,
            f"TRACE v{report.tool_version} - INCIDENT RESPONSE REPORT ({report.report_id})",
            "=" * 78,
            f"Case ID:      {report.case_id}",
            f"Generated:    {report.generated_at_utc}",
            f"Operator:     {report.operator}",
            f"Mode:         {report.investigation_mode}",
            f"Platforms:    {', '.join(report.target_platforms)}",
            "",
            "1. EXECUTIVE SUMMARY",
            "-" * 78,
            report.executive_summary,
            "",
            f"2. KEY FINDINGS ({len(report.findings)})",
            "-" * 78,
        ]
        if not report.findings:
            lines.append("No security findings triggered by deterministic rules.")
        for f in report.findings:
            lines.append(f"[{f.severity.value}] {f.finding_id}: {f.title} ({f.status.value})")
            lines.append(f"  Evidence: {', '.join(f.supporting_evidence_ids)} | ATT&CK: {', '.join(f.mitre_attack) or 'None'}")
            lines.append(f"  {f.description}")
            lines.append("")

        lines.extend([
            f"3. CONTAINMENT ACTIONS ({len(report.containment_actions)})",
            "-" * 78,
        ])
        if not report.containment_actions:
            lines.append("No containment actions executed (Read-Only Mode).")
        for act in report.containment_actions:
            lines.append(f"{act.action_id} | {act.timestamp_utc} | {act.action_type} | status={act.status}")

        lines.extend([
            "",
            f"4. TIMELINE ({len(report.timeline)} events)",
            "-" * 78,
        ])
        for ev in report.timeline[:200]:
            lines.append(f"{ev.timestamp_utc} | {ev.source_platform:8s} | {ev.event_type:22s} | {ev.summary}")

        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text("\n".join(lines), encoding="utf-8")
        return output_path
