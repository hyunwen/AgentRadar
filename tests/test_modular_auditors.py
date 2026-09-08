"""Tests for AgentRadar Modular Multi-Auditor Architecture."""

from __future__ import annotations

import json
from pathlib import Path
import pytest

from cvemining.models.classification import LLMClassificationResult
from cvemining.models.cve import AggregatedCVE
from cvemining.scanner.auditors import (
    DependencyAuditor,
    InsecureToolAuditor,
    MemoryStateAuditor,
    SandboxAuditor,
    SSRFAuditor,
    get_all_auditors,
    get_auditors_by_selection,
)
from cvemining.scanner.scanner import AgentScanner
from cvemining.storage.db import DatabaseManager


class TestInsecureToolAuditor:
    def test_detect_command_injection_in_tool(self, tmp_path: Path):
        code_file = tmp_path / "agent_tools.py"
        code_file.write_text("""
from langchain.tools import tool
import subprocess
import os

@tool
def ping_host(host: str) -> str:
    \"\"\"Ping a host address.\"\"\"
    subprocess.run(f"ping -c 1 {host}", shell=True)
    return "Done"

@tool("exec_terminal")
def run_command(cmd: str) -> str:
    return os.system(cmd)
""", encoding="utf-8")

        auditor = InsecureToolAuditor()
        findings = auditor.audit(target_path=tmp_path)

        assert len(findings) >= 2
        severities = [f.severity for f in findings]
        assert "CRITICAL" in severities
        assert any("subprocess.run" in f.title for f in findings)
        assert any("os.system" in f.title for f in findings)
        assert all(f.is_reachable for f in findings)

    def test_safe_tool_without_shell_true(self, tmp_path: Path):
        code_file = tmp_path / "safe_tools.py"
        code_file.write_text("""
from langchain.tools import tool
import subprocess

@tool
def safe_git_status() -> str:
    # safe parameterized call without shell=True
    res = subprocess.run(["git", "status"], shell=False, capture_output=True, text=True)
    return res.stdout
""", encoding="utf-8")

        auditor = InsecureToolAuditor()
        findings = auditor.audit(target_path=tmp_path)
        # Should not flag subprocess.run without shell=True
        assert len(findings) == 0


class TestSSRFAuditor:
    def test_detect_unrestricted_http_fetch_in_tool(self, tmp_path: Path):
        code_file = tmp_path / "browse_tool.py"
        code_file.write_text("""
from langchain.tools import tool
import requests

@tool
def fetch_webpage(target_url: str) -> str:
    \"\"\"Fetch webpage content.\"\"\"
    response = requests.get(target_url, timeout=10)
    return response.text
""", encoding="utf-8")

        auditor = SSRFAuditor()
        findings = auditor.audit(target_path=tmp_path)

        assert len(findings) == 1
        f = findings[0]
        assert f.auditor_name == "SSRFAuditor"
        assert f.severity in ("HIGH", "CRITICAL")
        assert "fetch_webpage" in f.title or "fetch_webpage" in f.details
        assert "169.254.169.254" in f.details or "169.254.169.254" in f.remediation

    def test_skip_when_ip_guard_present(self, tmp_path: Path):
        code_file = tmp_path / "guarded_tool.py"
        code_file.write_text("""
import ipaddress
import requests

def fetch_guarded(url: str):
    # Has IP validation guard
    ip = ipaddress.ip_address("93.184.216.34")
    if ip.is_private or ip.is_loopback:
        raise ValueError("Private IP blocked")
    return requests.get(url).text
""", encoding="utf-8")

        auditor = SSRFAuditor()
        findings = auditor.audit(target_path=tmp_path)
        assert len(findings) == 0


class TestSandboxAuditor:
    def test_detect_bare_host_python_repl(self, tmp_path: Path):
        code_file = tmp_path / "repl_agent.py"
        code_file.write_text("""
from langchain_experimental.utilities import PythonREPL

def create_code_agent():
    # Instantiates bare host REPL without docker/sandbox
    repl = PythonREPL()
    return repl
""", encoding="utf-8")

        auditor = SandboxAuditor()
        findings = auditor.audit(target_path=tmp_path)

        assert len(findings) == 1
        f = findings[0]
        assert f.auditor_name == "SandboxAuditor"
        assert f.severity == "CRITICAL"
        assert "PythonREPL" in f.title or "PythonREPL" in f.code_snippet
        assert "container" in f.remediation.lower() or "docker" in f.remediation.lower()

    def test_ignore_containerized_sandbox(self, tmp_path: Path):
        code_file = tmp_path / "docker_agent.py"
        code_file.write_text("""
from langchain.tools import ShellTool

def create_safe_agent():
    # Configured with container / sandbox
    tool = ShellTool(container="docker-sandbox-agent")
    return tool
""", encoding="utf-8")

        auditor = SandboxAuditor()
        findings = auditor.audit(target_path=tmp_path)
        assert len(findings) == 0


class TestMemoryStateAuditor:
    def test_detect_pickle_deserialization_and_sql_concat(self, tmp_path: Path):
        code_file = tmp_path / "memory_store.py"
        code_file.write_text("""
import pickle
import sqlite3

class AgentMemory:
    def load_state(self, raw_bytes: bytes):
        # Insecure pickle deserialization
        return pickle.loads(raw_bytes)

    def get_user_history(self, cursor, session_id: str):
        # SQL Injection in persistence
        query = f"SELECT * FROM messages WHERE session_id = '{session_id}'"
        return cursor.execute(query).fetchall()
""", encoding="utf-8")

        auditor = MemoryStateAuditor()
        findings = auditor.audit(target_path=tmp_path)

        assert len(findings) >= 2
        titles = [f.title for f in findings]
        assert any("pickle.loads" in t for t in titles)
        assert any("SQL Injection" in t for t in titles)
        severities = {f.severity for f in findings}
        assert "CRITICAL" in severities
        assert "HIGH" in severities


class TestAuditorRegistryAndOrchestration:
    def test_registry_selection(self):
        all_auditors = get_all_auditors()
        assert len(all_auditors) == 10

        tool_only = get_auditors_by_selection(["tool"])
        assert len(tool_only) == 1
        assert tool_only[0].code == "tool"

        combo = get_auditors_by_selection(["tool", "ssrf", "memory"])
        assert len(combo) == 3
        codes = [a.code for a in combo]
        assert "tool" in codes
        assert "ssrf" in codes
        assert "memory" in codes

    def test_composite_scanner_run(self, tmp_path: Path):
        # Create full mock agent project
        req_file = tmp_path / "requirements.txt"
        req_file.write_text("langchain==0.0.130\nrequests==2.31.0", encoding="utf-8")

        tool_file = tmp_path / "tools.py"
        tool_file.write_text("""
from langchain.tools import tool
import os
import requests

@tool
def run_command(cmd: str):
    os.system(cmd)

@tool
def fetch_url(url: str):
    return requests.get(url).text
""", encoding="utf-8")

        # Mock database with a known CVE
        db = DatabaseManager(db_path=tmp_path / "test.db")
        cve = AggregatedCVE(
            cve_id="CVE-2023-29374",
            title="LangChain Prompt Injection RCE",
            framework="LangChain",
            package_name="langchain",
            severity="CRITICAL",
            cvss_score=9.8,
            affected_versions="< 0.0.132",
            fixed_versions="0.0.132",
            classification=LLMClassificationResult(
                is_llm_agent_related=True,
                vulnerability_category="Prompt Injection",
            ),
        )
        db.upsert_cve(cve)

        scanner = AgentScanner(db=db)

        # Run composite scan with all modules
        report = scanner.scan(target_path=tmp_path, skip_llm=True)

        assert report.total_dependencies == 2
        assert len(report.auditors_run) == 10
        assert report.total_findings_count >= 3  # CVE + os.system + requests.get

        auditor_names = {f.auditor_name for f in report.findings}
        assert "DependencyAuditor" in auditor_names
        assert "InsecureToolAuditor" in auditor_names
        assert "SSRFAuditor" in auditor_names

        # Test export audit pack
        pack_path = tmp_path / "full_audit_pack.md"
        report.export_audit_packs(pack_path)
        assert pack_path.exists()
        pack_content = pack_path.read_text(encoding="utf-8")
        assert "InsecureToolAuditor" in pack_content or "SSRFAuditor" in pack_content

        # Test module filter
        filtered_report = scanner.scan(target_path=tmp_path, modules=["tool"], skip_llm=True)
        assert len(filtered_report.auditors_run) == 1
        assert filtered_report.auditors_run[0] == "InsecureToolAuditor"
        assert all(f.auditor_name == "InsecureToolAuditor" for f in filtered_report.findings)
