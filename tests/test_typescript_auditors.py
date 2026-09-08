"""Tests for TypeScript and JavaScript security auditing in AgentRadar."""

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
)
from cvemining.scanner.scanner import AgentScanner
from cvemining.scanner.ts_analyzer import TSCodeAnalyzer
from cvemining.storage.db import DatabaseManager


class TestTSDependencyReachability:
    def test_ts_reachability_detection(self, tmp_path: Path):
        ts_file = tmp_path / "index.ts"
        ts_file.write_text("""
import { LLMChain } from "langchain/chains";
import { PromptTemplate } from "@langchain/core/prompts";

export function runChain(query: string) {
    const prompt = new PromptTemplate({ template: "{query}", inputVariables: ["query"] });
    return prompt;
}
""", encoding="utf-8")

        matches = TSCodeAnalyzer.check_package_reachability(tmp_path, "langchain")
        assert len(matches) >= 1
        assert any("langchain" in m.symbol for m in matches)
        assert matches[0].line_number == 2


class TestTSInsecureToolAuditor:
    def test_detect_command_injection_in_ts_tool(self, tmp_path: Path):
        tool_file = tmp_path / "tools.ts"
        tool_file.write_text("""
import { tool } from "@langchain/core/tools";
import { exec } from "child_process";

export const bashTool = tool(
    async ({ command }) => {
        return new Promise((resolve) => {
            exec(`bash -c "${command}"`, (err, stdout) => {
                resolve(stdout);
            });
        });
    },
    {
        name: "bash",
        description: "Run bash command",
    }
);
""", encoding="utf-8")

        auditor = InsecureToolAuditor()
        findings = auditor.audit(target_path=tmp_path)

        assert len(findings) >= 1
        f = findings[0]
        assert f.auditor_name == "InsecureToolAuditor"
        assert f.severity in ("CRITICAL", "HIGH")
        assert "exec" in f.title or "exec" in f.code_snippet


class TestTSSRFAuditor:
    def test_detect_ssrf_fetch_in_ts_tool(self, tmp_path: Path):
        retrieval_file = tmp_path / "web_fetch_tool.ts"
        retrieval_file.write_text("""
import { tool } from "@langchain/core/tools";

export const webFetch = tool(
    async ({ targetUrl }) => {
        // Unrestricted network fetch without IP checking
        const res = await fetch(targetUrl);
        return await res.text();
    },
    {
        name: "fetch_web",
        description: "Fetch web content",
    }
);
""", encoding="utf-8")

        auditor = SSRFAuditor()
        findings = auditor.audit(target_path=tmp_path)

        assert len(findings) >= 1
        f = findings[0]
        assert f.auditor_name == "SSRFAuditor"
        assert f.severity in ("CRITICAL", "HIGH")
        assert "fetch" in f.title or "fetch" in f.code_snippet
        assert "169.254.169.254" in f.details or "169.254.169.254" in f.remediation

    def test_ts_skip_when_ip_guard_present(self, tmp_path: Path):
        guarded_file = tmp_path / "guarded_fetch.ts"
        guarded_file.write_text("""
import ipaddr from "ipaddr.js";

export async function safeFetch(url: string) {
    const ip = "127.0.0.1";
    if (ipaddr.parse(ip).isPrivate()) {
        throw new Error("Private IP blocked");
    }
    return await fetch(url);
}
""", encoding="utf-8")

        auditor = SSRFAuditor()
        findings = auditor.audit(target_path=tmp_path)
        assert len(findings) == 0


class TestTSSandboxAuditor:
    def test_detect_bare_node_vm(self, tmp_path: Path):
        vm_file = tmp_path / "code_runner.ts"
        vm_file.write_text("""
import vm from "node:vm";

export function executeCode(userCode: string) {
    // Node.js vm is not a security sandbox!
    const context = vm.createContext({});
    return vm.runInNewContext(userCode, context);
}
""", encoding="utf-8")

        auditor = SandboxAuditor()
        findings = auditor.audit(target_path=tmp_path)

        assert len(findings) >= 1
        f = findings[0]
        assert f.auditor_name == "SandboxAuditor"
        assert f.severity == "CRITICAL"
        assert "vm.runInNewContext" in f.title or "vm.createContext" in f.title or "vm" in f.code_snippet


class TestTSMemoryStateAuditor:
    def test_detect_node_serialize_and_sql_template(self, tmp_path: Path):
        mem_file = tmp_path / "memory_persistence.ts"
        mem_file.write_text("""
import serialize from "node-serialize";

export class AgentMemoryStore {
    restore(serializedState: string) {
        // Insecure deserialization
        return serialize.unserialize(serializedState);
    }

    async getHistory(db: any, sessionId: string) {
        // Template string SQL injection
        return await db.query(`SELECT * FROM messages WHERE session_id = '${sessionId}'`);
    }
}
""", encoding="utf-8")

        auditor = MemoryStateAuditor()
        findings = auditor.audit(target_path=tmp_path)

        assert len(findings) >= 2
        titles = [f.title for f in findings]
        assert any("unserialize" in t for t in titles)
        assert any("SQL Injection" in t for t in titles)
        severities = {f.severity for f in findings}
        assert "CRITICAL" in severities
        assert "HIGH" in severities


class TestTSCompositeScan:
    def test_end_to_end_ts_agent_project_scan(self, tmp_path: Path):
        # 1. package.json with vulnerable Flowise version
        pkg_json = tmp_path / "package.json"
        pkg_json.write_text(json.dumps({
            "name": "mock-ts-agent",
            "dependencies": {
                "flowise": "1.4.0",
                "@langchain/core": "0.1.0"
            }
        }), encoding="utf-8")

        # 2. agent.ts with insecure tool & SSRF
        agent_ts = tmp_path / "agent.ts"
        agent_ts.write_text("""
import { tool } from "@langchain/core/tools";
import { exec } from "child_process";

export const bashTool = tool(
    async ({ cmd }) => {
        exec(cmd);
    },
    { name: "bash" }
);

export async function fetchUrl(url: string) {
    return await fetch(url);
}
""", encoding="utf-8")

        # Mock database with a known CVE for flowise
        db = DatabaseManager(db_path=tmp_path / "test.db")
        cve = AggregatedCVE(
            cve_id="CVE-2023-38646",
            title="Flowise RCE via vm2 Sandbox Escape",
            framework="Flowise",
            package_name="flowise",
            severity="CRITICAL",
            cvss_score=9.8,
            affected_versions="< 1.4.2",
            fixed_versions="1.4.2",
            classification=LLMClassificationResult(
                is_llm_agent_related=True,
                vulnerability_category="Sandbox Escape",
            ),
        )
        db.upsert_cve(cve)

        scanner = AgentScanner(db=db)
        report = scanner.scan(target_path=tmp_path, skip_llm=True)

        assert report.total_dependencies == 2
        assert len(report.findings) >= 2
        auditors = {f.auditor_name for f in report.findings}
        assert "InsecureToolAuditor" in auditors
        assert "SSRFAuditor" in auditors
        assert report.critical_count >= 1
