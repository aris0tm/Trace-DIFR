"""Comprehensive unit and integration tests for TRACE v2.0."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from trace.analysis.correlator import CorrelationEngine
from trace.analysis.static_analyzer import analyze_executable, shannon_entropy
from trace.cli import main as cli_main
from trace.collectors.export_loader import ExportBundleLoader
from trace.containment.engine import ContainmentEngine, ContainmentError
from trace.reporting.builder import ReportBuilder
from trace.reporting.renderers import HtmlReportRenderer, JsonReportRenderer, TextReportRenderer

SAMPLE_BUNDLE = Path(__file__).resolve().parent.parent / "examples" / "sample_incident"


class TestTraceEndToEnd(unittest.TestCase):
    def test_sample_bundle_parsing_and_correlation(self) -> None:
        loader = ExportBundleLoader()
        bundle = loader.load(SAMPLE_BUNDLE)

        self.assertTrue(bundle.manifest_present)
        self.assertGreaterEqual(len(bundle.evidence_records), 7)
        self.assertGreaterEqual(len(bundle.events), 12)
        self.assertEqual(len(bundle.executables), 1)
        self.assertEqual(len(bundle.containment_actions), 1)
        self.assertEqual(len(bundle.unavailable_sources), 1)

        platforms = {e.source_platform for e in bundle.events}
        self.assertIn("linux", platforms)
        self.assertIn("windows", platforms)
        self.assertIn("macos", platforms)

        correlator = CorrelationEngine()
        timeline, findings, crashes, net_inds, attack_chain, features = correlator.correlate(
            bundle.events, bundle.executables
        )

        # Verify crash-to-spawn, temp execution + high entropy, parent-child, auth brute force, persistence, network
        self.assertGreaterEqual(len(findings), 5)
        self.assertEqual(len(crashes), 2)  # Linux nginx segfault + macOS worker.ips
        self.assertGreaterEqual(len(net_inds), 2)
        self.assertEqual(len(attack_chain), 12)
        self.assertEqual(features["exec_from_temp_dir"], 1.0)
        self.assertGreaterEqual(features["max_binary_entropy"], 7.2)

        # Every finding must cite valid evidence IDs
        valid_ev_ids = {ev.evidence_id for ev in bundle.evidence_records}
        for f in findings:
            self.assertTrue(f.supporting_evidence_ids)
            for eid in f.supporting_evidence_ids:
                self.assertIn(eid, valid_ev_ids)

    def test_html_and_json_reports_have_zero_placeholders(self) -> None:
        loader = ExportBundleLoader()
        bundle = loader.load(SAMPLE_BUNDLE)
        timeline, findings, crashes, net_inds, attack_chain, features = CorrelationEngine().correlate(
            bundle.events, bundle.executables
        )
        report = ReportBuilder().build(
            bundle=bundle,
            timeline=timeline,
            findings=findings,
            crashes=crashes,
            network_indicators=net_inds,
            attack_chain=attack_chain,
            behavioral_features=features,
            investigation_mode="Stage 2 Export / Analyst",
            case_id="CASE-TEST-001",
            operator="unit-tester",
        )

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            html_path = tmp_path / "ir_report.html"
            json_path = tmp_path / "ir_report.json"
            txt_path = tmp_path / "ir_report.txt"

            HtmlReportRenderer().render(report, html_path)
            JsonReportRenderer().render(report, json_path)
            TextReportRenderer().render(report, txt_path)

            html_text = html_path.read_text(encoding="utf-8")
            self.assertIn("CASE-TEST-001", html_text)
            self.assertIn("prod-web-01", html_text)
            self.assertIn("trace-report-json", html_text)
            self.assertNotIn("[TBD]", html_text)
            self.assertNotIn("[Insert", html_text)
            self.assertNotIn("Lorem Ipsum", html_text)

            parsed_json = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(parsed_json["case_id"], "CASE-TEST-001")
            self.assertEqual(len(parsed_json["findings"]), len(findings))
            self.assertTrue(txt_path.exists())

    def test_containment_requires_confirm_and_vaults_safely(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            suspect = tmp_path / "suspect.bin"
            suspect.write_bytes(b"\x7fELF" + b"\x90" * 128)

            engine = ContainmentEngine(tmp_path / "vault")
            with self.assertRaises(ContainmentError):
                engine.execute(confirm=False, vault_file=suspect)

            actions = engine.execute(confirm=True, vault_file=suspect, block_ip="198.51.100.42", dry_run=True)
            self.assertEqual(len(actions), 2)
            self.assertEqual(actions[0].status, "dry_run")
            self.assertTrue(suspect.exists())

            # Real vaulting
            real_actions = engine.execute(confirm=True, vault_file=suspect, dry_run=False)
            self.assertEqual(real_actions[0].status, "completed")
            self.assertFalse(suspect.exists())
            self.assertTrue(Path(real_actions[0].vault_path).exists())

    def test_zip_path_traversal_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            zpath = Path(tmp) / "evil.zip"
            with zipfile.ZipFile(zpath, "w") as zf:
                zf.writestr("../../etc/passwd", "root:x:0:0::/root:/bin/bash")
            with self.assertRaises(ValueError):
                ExportBundleLoader().load(zpath)

    def test_cli_analyze_and_inspect(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_html = Path(tmp) / "out.html"
            out_json = Path(tmp) / "out.json"
            rc = cli_main([
                "analyze",
                "--source", str(SAMPLE_BUNDLE),
                "--report", str(out_html),
                "--json", str(out_json),
                "--case-id", "CLI-VERIFY",
            ])
            self.assertEqual(rc, 0)
            self.assertTrue(out_html.exists())
            self.assertTrue(out_json.exists())

            rc_insp = cli_main(["inspect", str(SAMPLE_BUNDLE / "files" / "payload.elf")])
            self.assertEqual(rc_insp, 0)


if __name__ == "__main__":
    unittest.main()
