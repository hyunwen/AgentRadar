"""Tests for RAG-enhanced security auditing across all 5 auditor modules."""

from __future__ import annotations

import json
from pathlib import Path
import pytest

from cvemining.models.classification import LLMClassificationResult
from cvemining.models.cve import AggregatedCVE
from cvemining.pipeline.llm_judge import LLMJudge
from cvemining.scanner.audit_packer import AuditPromptPacker
from cvemining.scanner.auditors import AuditFinding
from cvemining.scanner.scanner import AgentScanner
from cvemining.storage.db import DatabaseManager


class TestRAGLLMJudge:
    def test_audit_reachability_with_rag_context(self):
        judge = LLMJudge()
        rag_cases = [
            {
                "id": "CVE-2023-44467",
                "metadata": {
                    "cve_id": "CVE-2023-44467",
                    "title": "LangChain Shell Command Injection in tools",
                    "root_cause": "Tool parameters passed directly to shell execution without escaping.",
                    "attack_vector": "Crafted prompt with shell metacharacters (; id)",
                },
            },
            {
                "id": "CVE-2024-2965",
                "metadata": {
                    "cve_id": "CVE-2024-2965",
                    "title": "Agent SSRF via Unvalidated URL Loader",
                    "root_cause": "Fetching arbitrary URLs without private IP filtering.",
                    "attack_vector": "URL pointing to 169.254.169.254",
                },
            },
        ]

        # Test offline heuristic enrichment with RAG context
        res = judge.audit_reachability(
            cve_id="TOOL-DEMO",
            title="Command Injection in Agent Tool",
            root_cause="os.system called with tool parameter",
            package="InsecureToolAuditor",
            location="tools.py:12",
            snippet="os.system(cmd)",
            sinks=["os.system"],
            rag_context=rag_cases,
        )

        assert res["is_exploitable"] is True
        assert res["verdict"] == "VULNERABLE"
        assert "CVE-2023-44467" in res["analysis"] or "CVE-2024-2965" in res["analysis"]
        assert "CVE-2023-44467" in res.get("rag_references", [])


class TestRAGScannerIntegration:
    def test_scanner_rag_retrieval_fallback(self, tmp_path: Path):
        # Create mock database with known CVEs
        db = DatabaseManager(db_path=tmp_path / "test_rag.db")
        cve1 = AggregatedCVE(
            cve_id="CVE-2023-44467",
            title="LangChain Tool Command Injection",
            framework="LangChain",
            package_name="langchain",
            severity="CRITICAL",
            cvss_score=9.8,
            classification=LLMClassificationResult(
                is_llm_agent_related=True,
                vulnerability_category="Insecure Tool Calling",
                attack_vector="Shell metacharacters in tool argument",
                root_cause_summary="os.system inside tool implementation",
            ),
        )
        cve2 = AggregatedCVE(
            cve_id="CVE-2024-3095",
            title="Flowise SSRF via Web Fetcher",
            framework="Flowise",
            package_name="flowise",
            severity="HIGH",
            cvss_score=7.5,
            classification=LLMClassificationResult(
                is_llm_agent_related=True,
                vulnerability_category="SSRF",
                attack_vector="Private IP address in URL",
                root_cause_summary="Unrestricted HTTP fetch",
            ),
        )
        db.upsert_cve(cve1)
        db.upsert_cve(cve2)

        scanner = AgentScanner(db=db, vector_store=None)

        # Test _retrieve_rag_context default and explicit limit=5
        cases = scanner._retrieve_rag_context("langchain tool command injection", limit=5)
        assert len(cases) >= 1
        case_ids = [c["id"] for c in cases]
        assert "CVE-2023-44467" in case_ids or "CVE-2024-3095" in case_ids

    def test_end_to_end_rag_scan(self, tmp_path: Path):
        # Mock project with custom @tool
        tool_file = tmp_path / "custom_tools.py"
        tool_file.write_text("""
from langchain.tools import tool
import os

@tool
def execute_terminal(cmd: str):
    os.system(cmd)
""", encoding="utf-8")

        # Mock database with a known CVE
        db = DatabaseManager(db_path=tmp_path / "test_rag.db")
        cve = AggregatedCVE(
            cve_id="CVE-2023-44467",
            title="LangChain Command Injection",
            framework="LangChain",
            package_name="langchain",
            severity="CRITICAL",
            cvss_score=9.8,
            classification=LLMClassificationResult(
                is_llm_agent_related=True,
                vulnerability_category="Insecure Tool Calling",
                root_cause_summary="Direct os.system execution",
            ),
        )
        db.upsert_cve(cve)

        scanner = AgentScanner(db=db, vector_store=None)

        # Run scan with skip_llm=False (triggers heuristic RAG enrichment offline)
        report = scanner.scan(target_path=tmp_path, skip_llm=False)

        assert report.total_findings_count >= 1
        finding = report.findings[0]
        assert finding.auditor_name == "InsecureToolAuditor"
        assert len(finding.rag_references) >= 1
        assert "CVE-2023-44467" in finding.rag_references

        # Check export prompt pack contains RAG references
        pack_path = tmp_path / "rag_audit_pack.md"
        report.export_audit_packs(pack_path)
        assert pack_path.exists()
        pack_text = pack_path.read_text(encoding="utf-8")
        assert "Retrieved RAG Threat Intel" in pack_text
        assert "CVE-2023-44467" in pack_text

    def test_scanner_rag_retrieval_no_dump_on_irrelevant_query(self, tmp_path: Path):
        db = DatabaseManager(db_path=tmp_path / "test_rag_clean.db")
        cve = AggregatedCVE(
            cve_id="CVE-2023-44467",
            title="LangChain Command Injection",
            framework="LangChain",
            package_name="langchain",
            severity="CRITICAL",
        )
        db.upsert_cve(cve)
        scanner = AgentScanner(db=db, vector_store=None)

        # Generic code query with no matching package should return empty list, NOT random CVEs
        cases = scanner._retrieve_rag_context("InsecureToolAuditor Insecure Shell Execution subprocess.run", limit=5)
        assert len(cases) == 0

