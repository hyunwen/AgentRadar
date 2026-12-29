"""Tests for CustomRuleAuditor (--rules rules.yaml)."""

from __future__ import annotations

from pathlib import Path

from click.testing import CliRunner

from cvemining.cli import cli
from cvemining.scanner.scanner import AgentScanner


def test_custom_yaml_rules_match_and_exclude(tmp_path: Path):
    rules_file = tmp_path / "rules.yaml"
    rules_file.write_text(
        """
rules:
  - id: MY-RULE-01
    title: "Custom TLS Disabled"
    severity: HIGH
    languages: [".py"]
    pattern: "verify\\\\s*=\\\\s*False"
    exclude_pattern: "nosec"
    message: "TLS verification disabled."
    remediation: "Enable TLS verification."
""",
        encoding="utf-8",
    )
    (tmp_path / "bad.py").write_text("requests.get(url, verify=False)\n", encoding="utf-8")
    (tmp_path / "ok.py").write_text("requests.get(url, verify=False)  # nosec\n", encoding="utf-8")
    (tmp_path / "ignored.ts").write_text("fetch(url, { verify: false })\n", encoding="utf-8")

    report = AgentScanner().scan(
        target_path=tmp_path,
        modules=["rce"],
        rules_file=rules_file,
        skip_llm=True,
    )
    assert "CustomRuleAuditor" in report.auditors_run
    assert len(report.findings) == 1
    assert report.findings[0].title == "Custom TLS Disabled"
    assert Path(report.findings[0].file_path).name == "bad.py"

    runner = CliRunner()
    res = runner.invoke(cli, ["scan", str(tmp_path), "-m", "rce", "--rules", str(rules_file), "--skip-llm", "--format", "json"])
    assert res.exit_code == 0, res.output
    assert "Custom TLS Disabled" in res.output
