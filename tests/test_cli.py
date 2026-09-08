"""Unit tests for AgentRadar CLI commands, specifically testing scan rendering and AI audit panels."""

from pathlib import Path
from unittest.mock import MagicMock, patch
import pytest
from click.testing import CliRunner

from cvemining.cli import cli
from cvemining.scanner.scanner import ScanReport
from cvemining.scanner.auditors.base import AuditFinding


class TestCLIScanCommand:
    def test_scan_with_ai_audit_panel_rendering(self, tmp_path: Path):
        """Test that CLI scan command renders table and AI Deep Audit panel without NameError."""
        runner = CliRunner()

        mock_finding = AuditFinding(
            id="FINDING-001",
            auditor_name="InsecureToolAuditor",
            title="Command Injection in @tool",
            severity="CRITICAL",
            category="Insecure Tool Calling",
            file_path="tools/exec.py",
            line_number=15,
            code_snippet="os.system(user_cmd)",
            details="Direct execution of unsanitized input.",
            remediation="Use subprocess without shell=True.",
            llm_verdict="VULNERABLE",
            llm_analysis="Input reaches os.system directly without validation.",
            llm_remediation="Replace with shlex.split and validate arguments.",
            rag_references=["CVE-2023-44467", "CVE-2024-3095"],
        )

        mock_report = ScanReport(target_path=str(tmp_path))
        mock_report.findings.append(mock_finding)

        with patch("cvemining.scanner.AgentScanner.scan", return_value=mock_report):
            with patch("cvemining.cli.settings") as mock_settings:
                mock_settings.openai_api_key = "sk-test-key"
                mock_settings.llm_model = "gpt-4o"

                result = runner.invoke(cli, ["scan", str(tmp_path)])
                assert result.exit_code == 0
                assert "AI Security Auditor Deep Analysis & Exploit Hypotheses" in result.output
                assert "VULNERABLE" in result.output
                assert "CVE-2023-44467" in result.output

    def test_scan_with_audit_pack_export(self, tmp_path: Path):
        """Test that CLI scan command properly exports audit pack."""
        runner = CliRunner()
        pack_file = tmp_path / "test_pack.md"

        mock_finding = AuditFinding(
            id="FINDING-002",
            auditor_name="SSRFAuditor",
            title="Unrestricted HTTP fetch",
            severity="HIGH",
            category="SSRF",
            file_path="tools/fetch.py",
            line_number=20,
            code_snippet="requests.get(url)",
            details="Missing IP validation",
            remediation="Validate URL destination IP",
        )

        mock_report = ScanReport(target_path=str(tmp_path))
        mock_report.findings.append(mock_finding)

        with patch("cvemining.scanner.AgentScanner.scan", return_value=mock_report):
            result = runner.invoke(cli, ["scan", str(tmp_path), "--export-audit-pack", str(pack_file), "--skip-llm"])
            assert result.exit_code == 0
            assert "Exported Audit Prompt Pack" in result.output
            assert pack_file.exists()

    def test_scan_with_ai_limit(self, tmp_path: Path):
        """Test that --ai-limit correctly restricts the number of displayed AI audit panels."""
        runner = CliRunner()
        mock_report = ScanReport(target_path=str(tmp_path))
        for i in range(8):
            mock_report.findings.append(
                AuditFinding(
                    id=f"FINDING-{i}",
                    auditor_name="SSRFAuditor",
                    title=f"SSRF {i}",
                    severity="HIGH",
                    category="SSRF",
                    file_path=f"fetch_{i}.py",
                    line_number=10,
                    code_snippet="requests.get(url)",
                    details="Unvalidated fetch",
                    remediation="Validate IP",
                    llm_analysis=f"Analysis {i}",
                    llm_verdict="VULNERABLE",
                )
            )

        with patch("cvemining.scanner.AgentScanner.scan", return_value=mock_report):
            # Test default: all 8 should be displayed
            res_all = runner.invoke(cli, ["scan", str(tmp_path)])
            assert res_all.exit_code == 0
            assert "FINDING-7" in res_all.output

            # Test limit=3: only first 3 should be displayed
            res_lim = runner.invoke(cli, ["scan", str(tmp_path), "--ai-limit", "3"])
            assert res_lim.exit_code == 0
            assert "FINDING-0" in res_lim.output
            assert "FINDING-2" in res_lim.output
            # FINDING-3 should not be in AI deep audit panels
            assert "FINDING-3 - AI Deep Audit" not in res_lim.output

    def test_scan_export_with_include_false_positives(self, tmp_path: Path):
        """Test that CLI --include-false-positives correctly controls whether FP findings are written."""
        runner = CliRunner()
        pack_file = tmp_path / "cli_pack.md"

        fp_finding = AuditFinding(
            id="FINDING-FP-01",
            auditor_name="SSRFAuditor",
            title="Localhost call",
            severity="HIGH",
            category="SSRF",
            file_path="client.py",
            line_number=5,
            code_snippet="requests.get('http://127.0.0.1:8080/health')",
            details="Internal health check",
            remediation="None needed",
            llm_verdict="FALSE_POSITIVE",
        )

        mock_report = ScanReport(target_path=str(tmp_path))
        mock_report.findings.append(fp_finding)

        with patch("cvemining.scanner.AgentScanner.scan", return_value=mock_report):
            # 1. Without flag: should filter FP out
            res_default = runner.invoke(cli, ["scan", str(tmp_path), "-e", str(pack_file), "--skip-llm"])
            assert res_default.exit_code == 0
            assert "FINDING-FP-01" not in pack_file.read_text(encoding="utf-8")

            # 2. With flag: should include FP
            res_with_fp = runner.invoke(cli, ["scan", str(tmp_path), "-e", str(pack_file), "--skip-llm", "--include-false-positives"])
            assert res_with_fp.exit_code == 0
            assert "FINDING-FP-01" in pack_file.read_text(encoding="utf-8")

