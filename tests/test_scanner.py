"""Tests for AgentRadar Security Scanner and Reachability Engine."""

from __future__ import annotations

import json
from pathlib import Path
import pytest

from cvemining.scanner.manifest_parser import Dependency, ManifestParser
from cvemining.scanner.version_matcher import VersionMatcher
from cvemining.scanner.ast_reachability import ASTReachabilityAnalyzer
from cvemining.scanner.audit_packer import AuditPromptPacker
from cvemining.scanner.scanner import AgentScanner
from cvemining.models.cve import AggregatedCVE
from cvemining.models.classification import LLMClassificationResult
from cvemining.storage.db import DatabaseManager


class TestManifestParser:
    def test_parse_requirements_txt(self):
        content = """
        # Core Agent Framework
        langchain==0.0.130
        chromadb>=0.4.15,<0.5.0
        requests  # no version pinned
        -r other_reqs.txt
        """
        deps = ManifestParser.parse_requirements_txt(content)
        assert len(deps) == 3
        assert deps[0].name == "langchain"
        assert deps[0].version == "0.0.130"
        assert deps[1].name == "chromadb"
        assert deps[1].version is None
        assert deps[2].name == "requests"

    def test_parse_pyproject_toml(self):
        content = """
        [project]
        dependencies = [
            "crewai==0.28.8",
            "pydantic>=2.0.0",
        ]

        [tool.poetry.dependencies]
        python = "^3.10"
        flowise = "1.4.0"
        """
        deps = ManifestParser.parse_pyproject_toml(content)
        names = {d.name for d in deps}
        assert "crewai" in names
        assert "pydantic" in names
        assert "flowise" in names
        assert "python" not in names

    def test_parse_package_json(self):
        content = json.dumps({
            "dependencies": {
                "flowise": "^1.4.0",
                "express": "4.18.2"
            }
        })
        deps = ManifestParser.parse_package_json(content)
        assert len(deps) == 2
        flowise_dep = next(d for d in deps if d.name == "flowise")
        assert flowise_dep.version == "1.4.0"


class TestVersionMatcher:
    def test_affected_version_matching(self):
        # Upper bound check
        affected, _ = VersionMatcher.is_affected("0.0.130", "< 0.0.132", "0.0.132")
        assert affected is True

        not_affected, _ = VersionMatcher.is_affected("0.0.135", "< 0.0.132", "0.0.132")
        assert not_affected is False

        # Range check
        in_range, _ = VersionMatcher.is_affected("0.1.5", ">= 0.1.0, < 0.2.0", "0.2.0")
        assert in_range is True

        out_of_range, _ = VersionMatcher.is_affected("0.2.1", ">= 0.1.0, < 0.2.0", "0.2.0")
        assert out_of_range is False

    def test_fixed_fallback(self):
        affected, _ = VersionMatcher.is_affected("1.0.0", None, "1.2.0")
        assert affected is True

        not_affected, _ = VersionMatcher.is_affected("1.2.5", None, "1.2.0")
        assert not_affected is False


class TestASTReachability:
    def test_reachable_detection(self, tmp_path: Path):
        code_file = tmp_path / "agent.py"
        code_file.write_text("""
from langchain.chains import LLMMathChain

def run_agent(query):
    chain = LLMMathChain()
    exec("print('dangerous sink')")
    return chain.run(query)
""", encoding="utf-8")

        report = ASTReachabilityAnalyzer.analyze(tmp_path, "langchain")
        assert report.is_reachable is True
        assert "LLMMathChain" in report.referenced_symbols or any(f.symbol == "LLMMathChain" for f in report.findings)
        assert len(report.dangerous_sinks_found) > 0
        assert report.dangerous_sinks_found[0].symbol == "exec"

    def test_dormant_package(self, tmp_path: Path):
        code_file = tmp_path / "app.py"
        code_file.write_text("""
import os
def main():
    print(os.getenv('ENV'))
""", encoding="utf-8")

        report = ASTReachabilityAnalyzer.analyze(tmp_path, "langchain")
        assert report.is_reachable is False
        assert len(report.findings) == 0


class TestAuditPromptPacker:
    def test_prompt_pack_generation(self, tmp_path: Path):
        code_file = tmp_path / "vuln.py"
        code_file.write_text("import langchain\nchain = langchain.LLMMathChain()", encoding="utf-8")

        reachability = ASTReachabilityAnalyzer.analyze(tmp_path, "langchain")
        dep = Dependency(name="langchain", raw_spec="==0.0.130", version="0.0.130", source_file="requirements.txt")
        cve = AggregatedCVE(
            cve_id="CVE-2023-29374",
            title="LangChain Prompt Injection RCE in LLMMathChain",
            framework="LangChain",
            package_name="langchain",
            severity="CRITICAL",
            cvss_score=9.8,
            affected_versions="< 0.0.132",
            fixed_versions="0.0.132",
            classification=LLMClassificationResult(
                is_llm_agent_related=True,
                vulnerability_category="Prompt Injection / Jailbreak",
                attack_vector="Crafted prompt executing python exec()",
                root_cause_summary="LLMMathChain passes unvalidated prompt to exec()",
                remediation_advice="Upgrade langchain and use isolated sandbox"
            )
        )

        md = AuditPromptPacker.generate_prompt_markdown(
            target_name="TestProject",
            dependency=dep,
            cve=cve,
            reachability=reachability
        )

        assert "CVE-2023-29374" in md
        assert "LLMMathChain" in md
        assert "Downstream AI Security Agent Mission" in md

        pack_dict = AuditPromptPacker.generate_prompt_pack_dict(
            target_name="TestProject",
            dependency=dep,
            cve=cve,
            reachability=reachability
        )
        assert pack_dict["cve"]["id"] == "CVE-2023-29374"
        assert pack_dict["reachability"]["is_reachable"] is True


class TestAgentScanner:
    def test_end_to_end_scan(self, tmp_path: Path):
        # Create mock project
        req_file = tmp_path / "requirements.txt"
        req_file.write_text("langchain==0.0.130\nrequests==2.31.0", encoding="utf-8")

        py_file = tmp_path / "main.py"
        py_file.write_text("""
from langchain.chains import LLMMathChain
def calc():
    return LLMMathChain()
""", encoding="utf-8")

        # Mock database with a known CVE
        db = DatabaseManager(db_path=tmp_path / "test.db")
        cve = AggregatedCVE(
            cve_id="CVE-2023-29374",
            title="LangChain RCE",
            framework="LangChain",
            package_name="langchain",
            severity="CRITICAL",
            cvss_score=9.8,
            affected_versions="< 0.0.132",
            fixed_versions="0.0.132",
            classification=LLMClassificationResult(
                is_llm_agent_related=True,
                vulnerability_category="Prompt Injection / Jailbreak"
            )
        )
        db.upsert_cve(cve)

        scanner = AgentScanner(db=db)
        report = scanner.scan(target_path=tmp_path, enable_reachability=True, skip_llm=True)

        assert report.total_dependencies == 2
        assert len(report.vulnerable_matches) == 1
        match = report.vulnerable_matches[0]
        assert match.cve.cve_id == "CVE-2023-29374"
        assert match.status == "REACHABLE"
        assert report.reachable_count == 1
        assert report.dormant_count == 0

        # Export audit pack test
        export_pack = tmp_path / "audit_pack.md"
        report.export_audit_packs(export_pack)
        assert export_pack.exists()
        assert "CVE-2023-29374" in export_pack.read_text(encoding="utf-8")

    def test_scan_progress_callback(self, tmp_path: Path):
        """Test that scan invokes progress_callback with descriptions and step tracking."""
        tool_file = tmp_path / "my_tool.py"
        tool_file.write_text("import os\ndef run(cmd): os.system(cmd)", encoding="utf-8")

        events = []
        def callback(desc, cur, tot):
            events.append((desc, cur, tot))

        scanner = AgentScanner()
        report = scanner.scan(tmp_path, modules=["tool", "ssrf"], progress_callback=callback)
        assert len(events) >= 3
        # Check that auditor names and steps were reported
        descs = [e[0] for e in events]
        assert any("Auditing" in d for d in descs)
        assert any("Compiling" in d for d in descs)
