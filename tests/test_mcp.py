"""Tests for AgentRadar Model Context Protocol (MCP) Server."""

from __future__ import annotations

from pathlib import Path
import pytest

from cvemining.mcp.server import create_mcp_server
from cvemining.mcp.tools import (
    search_cve_impl,
    get_cve_details_impl,
    scan_project_impl,
    audit_code_snippet_impl,
    check_package_version_impl,
    get_kb_stats_impl,
)
from cvemining.mcp.resources import (
    get_cve_card_resource_impl,
    get_stats_resource_impl,
)
from cvemining.mcp.prompts import (
    get_audit_agent_tool_prompt,
    get_variant_analysis_prompt,
)
from cvemining.models.cve import AggregatedCVE
from cvemining.models.classification import LLMClassificationResult
from cvemining.storage.db import DatabaseManager


@pytest.fixture
def mock_db(tmp_path: Path) -> DatabaseManager:
    db = DatabaseManager(db_path=tmp_path / "mcp_test.db")
    cve = AggregatedCVE(
        cve_id="CVE-2023-29374",
        title="LangChain Prompt Injection in LLMMathChain",
        framework="LangChain",
        package_name="langchain",
        severity="CRITICAL",
        cvss_score=9.8,
        affected_versions="< 0.0.132",
        fixed_versions="0.0.132",
        classification=LLMClassificationResult(
            is_llm_agent_related=True,
            vulnerability_category="Prompt Injection / Jailbreak",
            root_cause_summary="LLMMathChain passes unvalidated prompt to exec()",
            attack_vector="Crafted prompt executing python exec()",
            remediation_advice="Upgrade langchain"
        )
    )
    db.upsert_cve(cve)
    return db


class TestMCPTools:
    def test_search_cve_impl(self, mock_db: DatabaseManager, tmp_path: Path):
        from cvemining.storage.vector_store import VectorStore

        vs = VectorStore(persist_dir=tmp_path / "vector_store", backend="local")
        for cve in mock_db.list_cves(limit=10):
            vs.add_cve(cve)
        results = search_cve_impl(query="math chain prompt injection", vector_store=vs, db=mock_db)
        assert len(results) >= 1
        assert results[0]["cve_id"] == "CVE-2023-29374"

    def test_get_cve_details_impl(self, mock_db: DatabaseManager):
        details = get_cve_details_impl("CVE-2023-29374", db=mock_db)
        assert details["cve_id"] == "CVE-2023-29374"
        assert details["severity"] == "CRITICAL"
        assert "LLMMathChain" in details["root_cause_summary"]

        not_found = get_cve_details_impl("CVE-9999-9999", db=mock_db)
        assert "error" in not_found

    def test_audit_code_snippet_impl(self):
        vulnerable_code = """
from langchain.chains import LLMMathChain
def solve(q):
    chain = LLMMathChain()
    exec("import os")
    return chain.run(q)
"""
        res = audit_code_snippet_impl(vulnerable_code)
        assert res["risk_level"] == "HIGH"
        assert res["is_high_risk"] is True
        assert len(res["dangerous_sinks_detected"]) > 0
        assert res["dangerous_sinks_detected"][0]["symbol"] == "exec"

        safe_code = """
def hello():
    return 'world'
"""
        safe_res = audit_code_snippet_impl(safe_code)
        assert safe_res["risk_level"] == "LOW"
        assert safe_res["is_high_risk"] is False

    def test_check_package_version_impl(self, mock_db: DatabaseManager):
        res = check_package_version_impl("langchain", "0.0.130", db=mock_db)
        assert res["is_vulnerable"] is True
        assert res["matched_vulnerabilities_count"] == 1
        assert res["vulnerabilities"][0]["cve_id"] == "CVE-2023-29374"

        safe_res = check_package_version_impl("langchain", "0.1.0", db=mock_db)
        assert safe_res["is_vulnerable"] is False

    def test_get_kb_stats_impl(self, mock_db: DatabaseManager):
        stats = get_kb_stats_impl(db=mock_db)
        assert stats["total_agent_cves"] == 1
        assert "LangChain" in stats["by_framework"]


class TestMCPResources:
    def test_get_cve_card_resource(self, mock_db: DatabaseManager):
        content = get_cve_card_resource_impl("CVE-2023-29374", db=mock_db)
        assert "CVE-2023-29374" in content
        assert "LangChain" in content

    def test_get_stats_resource(self, mock_db: DatabaseManager):
        content = get_stats_resource_impl(db=mock_db)
        assert "LLM Agents CVE Knowledge Base Overview" in content


class TestMCPPrompts:
    def test_audit_agent_tool_prompt(self):
        prompt = get_audit_agent_tool_prompt("def run(): pass", framework_name="CrewAI")
        assert "CrewAI" in prompt
        assert "Dynamic Execution & Sandbox Escape" in prompt

    def test_variant_analysis_prompt(self):
        prompt = get_variant_analysis_prompt("class CustomREPL: pass", "CVE-2023-29374", "eval injection")
        assert "CVE-2023-29374" in prompt
        assert "eval injection" in prompt


class TestMCPServerCreation:
    def test_server_initialization(self):
        server = create_mcp_server()
        assert server.name == "AgentRadar"
