"""Tests for --diff incremental PR scan mode and git_diff parser."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from click.testing import CliRunner

from cvemining.cli import cli
from cvemining.scanner.auditors.base import AuditFinding
from cvemining.scanner.git_diff import filter_findings_by_diff, parse_unified_diff
from cvemining.scanner.scanner import AgentScanner


class TestGitDiffParser:
    def test_parse_unified_diff_multi_file_and_deleted(self):
        diff = """diff --git a/app.py b/app.py
index 111..222 100644
--- a/app.py
+++ b/app.py
@@ -1,2 +1,3 @@
+import torch
@@ -10 +11,2 @@
+x = torch.load(p, weights_only=False)
+y = 1
diff --git a/old.py b/old.py
deleted file mode 100644
--- a/old.py
+++ /dev/null
@@ -1,5 +0,0 @@
-gone
diff --git a/single.ts b/single.ts
--- a/single.ts
+++ b/single.ts
@@ -4,0 +5 @@
+const a = 1;
"""
        parsed = parse_unified_diff(diff)
        assert parsed == {
            "app.py": {1, 2, 3, 11, 12},
            "single.ts": {5},
        }

    def test_filter_findings_by_diff(self, tmp_path: Path):
        f_a = tmp_path / "a.py"
        f_b = tmp_path / "b.py"
        changed = {f_a.resolve().as_posix().lower(): {10, 11}}

        findings = [
            AuditFinding("1", "RCEAuditor", "hit", "CRITICAL", "RCE", str(f_a), 10, "", "", ""),
            AuditFinding("2", "RCEAuditor", "untouched line", "HIGH", "RCE", str(f_a), 3, "", "", ""),
            AuditFinding("3", "RCEAuditor", "file level", "HIGH", "Parity", str(f_a), 0, "", "", ""),
            AuditFinding("4", "RCEAuditor", "other file", "CRITICAL", "RCE", str(f_b), 10, "", "", ""),
        ]
        kept = filter_findings_by_diff(findings, changed)
        assert [x.id for x in kept] == ["1", "3"]


class TestIncrementalDiffScan:
    def _init_repo(self, repo: Path) -> None:
        subprocess.check_call(["git", "init"], cwd=repo, stdout=subprocess.DEVNULL)
        subprocess.check_call(["git", "config", "user.email", "test@example.com"], cwd=repo)
        subprocess.check_call(["git", "config", "user.name", "Test"], cwd=repo)

    def test_scan_diff_reports_only_new_lines(self, tmp_path: Path):
        self._init_repo(tmp_path)
        old_file = tmp_path / "legacy.py"
        old_file.write_text("import torch\ndef f(p):\n    return torch.load(p, weights_only=False)\n", encoding="utf-8")
        new_file = tmp_path / "new_loader.py"
        new_file.write_text("def ok():\n    return 1\n", encoding="utf-8")
        subprocess.check_call(["git", "add", "."], cwd=tmp_path)
        subprocess.check_call(["git", "commit", "-m", "init"], cwd=tmp_path, stdout=subprocess.DEVNULL)

        # Add a new vulnerable line in new_loader.py; legacy.py stays untouched
        new_file.write_text("import torch\ndef ok():\n    return torch.load('x.pt', weights_only=False)\n", encoding="utf-8")

        report = AgentScanner().scan(target_path=tmp_path, modules=["rce"], diff_base="HEAD", skip_llm=True)
        assert report.diff_base == "HEAD"
        assert len(report.findings) == 1
        assert Path(report.findings[0].file_path).name == "new_loader.py"
        assert report.findings[0].line_number == 3

        # CLI --diff HEAD --format sarif should output valid SARIF with only new_loader.py
        runner = CliRunner()
        res = runner.invoke(cli, ["scan", str(tmp_path), "-m", "rce", "--diff", "HEAD", "--skip-llm", "--format", "sarif"])
        assert res.exit_code == 0, res.output
        sarif = json.loads(res.output)
        assert sarif["version"] == "2.1.0"
        results = sarif["runs"][0]["results"]
        assert len(results) == 1
        assert results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "new_loader.py"

    def test_scan_diff_empty_returns_clean_report(self, tmp_path: Path):
        self._init_repo(tmp_path)
        f = tmp_path / "legacy.py"
        f.write_text("import torch\nx = torch.load('a.pt', weights_only=False)\n", encoding="utf-8")
        subprocess.check_call(["git", "add", "."], cwd=tmp_path)
        subprocess.check_call(["git", "commit", "-m", "init"], cwd=tmp_path, stdout=subprocess.DEVNULL)

        report = AgentScanner().scan(target_path=tmp_path, modules=["rce"], diff_base="HEAD", skip_llm=True)
        assert report.findings == []
