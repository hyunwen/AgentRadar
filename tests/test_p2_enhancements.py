"""Tests for P2 enhancements: SARIF v2.1.0 export and friendly first-run DB seed guidance."""

from __future__ import annotations

import json
from pathlib import Path

from click.testing import CliRunner

from cvemining.cli import cli
from cvemining.scanner.auditors.base import AuditFinding
from cvemining.scanner.scanner import ScanReport
from cvemining.storage.db import DatabaseManager


class TestSARIFExport:
    def test_scan_report_to_sarif_schema_and_mapping(self, tmp_path: Path):
        target_file = tmp_path / "src" / "loader.py"
        target_file.parent.mkdir(parents=True)
        target_file.write_text("import torch\ntorch.load('a.pt', weights_only=False)\n", encoding="utf-8")

        report = ScanReport(
            target_path=str(tmp_path),
            findings=[
                AuditFinding(
                    id="RCE-TORCH-1234",
                    auditor_name="RCEAuditor",
                    title="Unsafe torch.load(weights_only=False)",
                    severity="CRITICAL",
                    category="RCE",
                    file_path=str(target_file),
                    line_number=2,
                    code_snippet="torch.load('a.pt', weights_only=False)",
                    details="Unsafe deserialization",
                    remediation="Use safetensors",
                    cve_id="CVE-2026-15976",
                ),
                AuditFinding(
                    id="XSS-JSX-5678",
                    auditor_name="XSSAuditor",
                    title="Unsafe JSX innerHTML",
                    severity="MEDIUM",
                    category="XSS",
                    file_path=str(tmp_path / "ui.tsx"),
                    line_number=10,
                    code_snippet="<div innerHTML={x} />",
                    details="Unescaped HTML",
                    remediation="Use DOMPurify",
                ),
                AuditFinding(
                    id="INFO-1",
                    auditor_name="ParityGapDetector",
                    title="Low hint",
                    severity="LOW",
                    category="Parity",
                    file_path="manifest",
                    line_number=0,
                    code_snippet="",
                    details="Minor hint",
                    remediation="Align deps",
                ),
            ],
        )

        sarif = report.to_sarif()
        assert sarif["version"] == "2.1.0"
        assert "$schema" in sarif
        run = sarif["runs"][0]
        assert run["tool"]["driver"]["name"] == "AgentRadar"
        assert len(run["tool"]["driver"]["rules"]) == 3
        assert len(run["results"]) == 3

        r0, r1, r2 = run["results"]
        assert r0["level"] == "error"
        assert r0["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "src/loader.py"
        assert r0["locations"][0]["physicalLocation"]["region"]["startLine"] == 2
        assert r0["properties"]["cveId"] == "CVE-2026-15976"
        assert r1["level"] == "warning"
        assert r2["level"] == "note"
        assert r2["locations"][0]["physicalLocation"]["region"]["startLine"] == 1

    def test_cli_scan_format_sarif_stdout_is_valid_json(self, tmp_path: Path):
        (tmp_path / "bad.py").write_text("import torch\ntorch.load('m.pt', weights_only=False)\n", encoding="utf-8")
        runner = CliRunner()
        res = runner.invoke(cli, ["scan", str(tmp_path), "-m", "rce", "--skip-llm", "--format", "sarif"])
        assert res.exit_code == 0, res.output
        parsed = json.loads(res.output)
        assert parsed["version"] == "2.1.0"
        assert len(parsed["runs"][0]["results"]) >= 1


class TestFirstRunDBGuidance:
    def test_stats_warns_when_db_missing(self, tmp_path: Path, monkeypatch):
        missing_db = tmp_path / "does_not_exist.db"
        monkeypatch.setattr("cvemining.cli.settings.data_dir", tmp_path)
        monkeypatch.setattr("cvemining.storage.db.DatabaseManager.__init__", lambda self, db_path=None: setattr(self, "db_path", missing_db))
        runner = CliRunner()
        res = runner.invoke(cli, ["stats"])
        assert res.exit_code == 0
        assert "agentradar seed" in res.output

    def test_stats_warns_when_db_empty(self, tmp_path: Path, monkeypatch):
        empty_db = DatabaseManager(db_path=tmp_path / "empty.db")
        monkeypatch.setattr("cvemining.cli.DatabaseManager", lambda *a, **k: empty_db)
        runner = CliRunner()
        res = runner.invoke(cli, ["stats"])
        assert res.exit_code == 0
        assert "agentradar seed" in res.output
