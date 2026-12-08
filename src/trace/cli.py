"""TRACE v2.0 Command-Line Interface (CLI-only, cross-platform Linux/Windows/macOS)."""

from __future__ import annotations

import argparse
import sys
import webbrowser
from pathlib import Path
from typing import List, Optional

from trace import __version__, fast_json
from trace.ai.model_registry import ModelRegistry
from trace.ai.ollama_adapter import OllamaAdapter
from trace.analysis.correlator import CorrelationEngine
from trace.analysis.static_analyzer import analyze_executable, compute_hashes
from trace.collectors.export_loader import ExportBundleLoader
from trace.collectors.live_collector import LiveCollector
from trace.config import TraceConfig
from trace.containment.engine import ContainmentEngine, ContainmentError
from trace.models import InvestigationReport
from trace.reporting.builder import ReportBuilder
from trace.reporting.renderers import HtmlReportRenderer, JsonReportRenderer, TextReportRenderer


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="trace",
        description="TRACE v2.0 — Threat Reconstruction and Analysis of Compromised Environments (CLI)",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # trace scan
    p_scan = sub.add_parser("scan", help="Stage 1: Read-only live acquisition and optional analysis")
    p_scan.add_argument("--export", type=Path, required=True, help="Directory to write portable evidence bundle")
    p_scan.add_argument("--max-events", type=int, default=500, help="Max events per live source")
    p_scan.add_argument("--report", type=Path, help="Optional HTML report path to generate after scan")
    p_scan.add_argument("--json", type=Path, help="Optional JSON report path to generate after scan")

    # trace contain
    p_contain = sub.add_parser("contain", help="Stage 1: Explicit opt-in tactical containment")
    p_contain.add_argument("--pid", type=int, help="Suspend target PID (SIGSTOP / NtSuspendProcess)")
    p_contain.add_argument("--block-ip", type=str, help="Block outbound IP at host firewall")
    p_contain.add_argument("--vault", type=Path, help="Encrypt and quarantine target binary")
    p_contain.add_argument("--manifest", type=Path, help="Append containment record to bundle manifest.json")
    p_contain.add_argument("--confirm", action="store_true", help="Required explicit confirmation flag")
    p_contain.add_argument("--dry-run", action="store_true", help="Simulate containment without altering host")

    # trace analyze
    p_an = sub.add_parser("analyze", help="Stage 2: Analyze exported evidence bundle and generate IR reports")
    p_an.add_argument("--source", type=Path, required=True, help="Path to evidence directory, .zip bundle, or log file")
    p_an.add_argument("--report", type=Path, default=Path("ir_report.html"), help="Output offline HTML IR report path")
    p_an.add_argument("--json", type=Path, help="Output fast JSON report path")
    p_an.add_argument("--txt", type=Path, help="Output plain-text IR report path")
    p_an.add_argument("--case-id", type=str, help="Case identifier")
    p_an.add_argument("--operator", type=str, help="Analyst/operator name")
    p_an.add_argument("--ml-model", type=str, help="Sideloaded .onnx model name or path")
    p_an.add_argument("--llm", type=str, help="Optional local LLM adapter (e.g. ollama:llama3.1:8b)")
    p_an.add_argument("--gui", action="store_true", help="Open generated HTML report in default browser")

    # trace report (re-render from existing JSON)
    p_rep = sub.add_parser("report", help="Render HTML/TXT report from an existing TRACE JSON report")
    p_rep.add_argument("--input", type=Path, required=True, help="Input TRACE JSON report path")
    p_rep.add_argument("--output", type=Path, required=True, help="Output report file path")
    p_rep.add_argument("--format", choices=["html", "json", "txt"], default="html")

    # trace inspect
    p_insp = sub.add_parser("inspect", help="Static executable inspection without execution")
    p_insp.add_argument("file", type=Path, help="Path to executable or file")

    # trace hash
    p_hash = sub.add_parser("hash", help="Compute SHA-256, SHA-1, and MD5 hashes")
    p_hash.add_argument("file", type=Path, help="Path to file")

    # trace model
    p_mod = sub.add_parser("model", help="Manage sideloaded behavioral ONNX models")
    mod_sub = p_mod.add_subparsers(dest="model_cmd", required=True)
    p_mi = mod_sub.add_parser("install", help="Install and SHA-256 index an .onnx model")
    p_mi.add_argument("path", type=Path)
    mod_sub.add_parser("list", help="List installed sideloaded models")
    p_mv = mod_sub.add_parser("verify", help="Verify SHA-256 integrity of an installed model")
    p_mv.add_argument("name", type=str)

    # trace version
    sub.add_parser("version", help="Display TRACE version and JSON backend")
    return parser


def _run_analysis(
    *,
    source: Path,
    report_html: Optional[Path],
    report_json: Optional[Path],
    report_txt: Optional[Path],
    case_id: Optional[str],
    operator: Optional[str],
    ml_model: Optional[str],
    llm: Optional[str],
    mode: str,
    cfg: TraceConfig,
    open_gui: bool = False,
) -> InvestigationReport:
    loader = ExportBundleLoader()
    bundle = loader.load(source)

    correlator = CorrelationEngine()
    timeline, findings, crashes, net_inds, attack_chain, features = correlator.correlate(
        bundle.events, bundle.executables
    )

    ml_info = None
    if ml_model:
        reg = ModelRegistry(cfg.models_dir)
        ml_info = reg.score(ml_model, features)

    llm_narrative = None
    if llm and llm.startswith("ollama:"):
        model_name = llm.split(":", 1)[1]
        adapter = OllamaAdapter(model=model_name, base_url=cfg.ollama_url)
        platforms = sorted({e.source_platform for e in timeline}) or ["cross-platform"]
        llm_narrative = adapter.draft_narrative(findings, platforms, len(timeline))

    builder = ReportBuilder()
    report = builder.build(
        bundle=bundle,
        timeline=timeline,
        findings=findings,
        crashes=crashes,
        network_indicators=net_inds,
        attack_chain=attack_chain,
        behavioral_features=features,
        investigation_mode=mode,
        case_id=case_id,
        operator=operator,
        ml_model_info=ml_info,
        llm_narrative=llm_narrative,
    )

    if report_html:
        HtmlReportRenderer().render(report, report_html)
        print(f"[+] HTML IR report written: {report_html}")
        if open_gui:
            webbrowser.open(report_html.resolve().as_uri())

    if report_json:
        JsonReportRenderer().render(report, report_json)
        print(f"[+] JSON report written: {report_json}")

    if report_txt:
        TextReportRenderer().render(report, report_txt)
        print(f"[+] Text report written: {report_txt}")

    return report


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    cfg = TraceConfig()
    cfg.ensure_dirs()

    if args.command == "version":
        print(f"TRACE v{__version__} (JSON backend: {fast_json.BACKEND})")
        return 0

    if args.command == "hash":
        if not args.file.is_file():
            print(f"Error: file not found: {args.file}", file=sys.stderr)
            return 1
        sha256, sha1, md5, size = compute_hashes(args.file)
        print(fast_json.dumps({"file": str(args.file), "size_bytes": size, "sha256": sha256, "sha1": sha1, "md5": md5}, indent=True))
        return 0

    if args.command == "inspect":
        if not args.file.is_file():
            print(f"Error: file not found: {args.file}", file=sys.stderr)
            return 1
        res = analyze_executable(args.file)
        print(fast_json.dumps(fast_json.to_dict(res), indent=True))
        return 0

    if args.command == "scan":
        manifest = LiveCollector().collect(args.export, max_events=args.max_events)
        print(f"[+] Live bundle exported to: {args.export} ({len(manifest['artifacts'])} artifacts)")
        if args.report or args.json:
            _run_analysis(
                source=args.export,
                report_html=args.report,
                report_json=args.json,
                report_txt=None,
                case_id=None,
                operator=None,
                ml_model=None,
                llm=None,
                mode="Stage 1 Live Read-Only",
                cfg=cfg,
            )
        return 0

    if args.command == "contain":
        engine = ContainmentEngine(cfg.vault_dir)
        try:
            actions = engine.execute(
                confirm=args.confirm,
                pid=args.pid,
                block_ip=args.block_ip,
                vault_file=args.vault,
                manifest_path=args.manifest,
                dry_run=args.dry_run,
            )
            print(fast_json.dumps(fast_json.to_dict(actions), indent=True))
            return 0
        except ContainmentError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2

    if args.command == "analyze":
        report = _run_analysis(
            source=args.source,
            report_html=args.report,
            report_json=args.json,
            report_txt=args.txt,
            case_id=args.case_id,
            operator=args.operator,
            ml_model=args.ml_model,
            llm=args.llm,
            mode="Stage 2 Export / Analyst",
            cfg=cfg,
            open_gui=args.gui,
        )
        print(f"[+] Analysis complete: {len(report.timeline)} events, {len(report.findings)} findings.")
        return 0

    if args.command == "report":
        data = fast_json.loads(args.input.read_text(encoding="utf-8"))
        report = InvestigationReport(**data)
        if args.format == "html":
            HtmlReportRenderer().render(report, args.output)
        elif args.format == "json":
            JsonReportRenderer().render(report, args.output)
        else:
            TextReportRenderer().render(report, args.output)
        print(f"[+] Rendered {args.format.upper()} report: {args.output}")
        return 0

    if args.command == "model":
        reg = ModelRegistry(cfg.models_dir)
        if args.model_cmd == "install":
            entry = reg.install(args.path)
            print(fast_json.dumps(entry, indent=True))
        elif args.model_cmd == "list":
            print(fast_json.dumps(reg.list_models(), indent=True))
        elif args.model_cmd == "verify":
            res = reg.verify(args.name)
            print(fast_json.dumps(res or {"error": "Model not found"}, indent=True))
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
