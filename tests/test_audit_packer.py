"""Tests for AgentRadar AuditPromptPacker & Downstream Agent Attack Chain Dossier."""

from __future__ import annotations

from pathlib import Path
import pytest

from cvemining.scanner.audit_packer import AuditPromptPacker
from cvemining.scanner.auditors.base import AuditFinding
from cvemining.scanner.scanner import ScanReport


class TestAuditPromptPacker:
    def test_generate_attack_chain_dossier_xss_and_daemon_pivot(self):
        findings = [
            AuditFinding(
                id="XSS-JSX-1234",
                auditor_name="XSSAuditor",
                title="Unsafe JSX/SolidJS innerHTML in Agent UI",
                severity="CRITICAL",
                category="Improper Output Handling & Cross-Site Scripting (OWASP LLM05)",
                file_path="packages/web/src/components/share/content-markdown.tsx",
                line_number=53,
                code_snippet='<div innerHTML={html()} />',
                details="Unsanitized JSX innerHTML rendered in SolidJS",
                remediation="Wrap with DOMPurify.sanitize()",
            ),
            AuditFinding(
                id="PARITY-CORS-5678",
                auditor_name="ParityGapDetector",
                title="Auth & CORS Parity Gap: Daemon exposes execution primitives with permissive CORS",
                severity="CRITICAL",
                category="Security Parity Gap & Inconsistent Baseline (OWASP ASI-08 / Monorepo Discrepancy)",
                file_path="packages/server/src/handlers/pty.ts",
                line_number=120,
                code_snippet='app.use(cors({ origin: "*" }))',
                details="Local daemon permits wildcard CORS without authentication",
                remediation="Add token verification",
            ),
        ]

        dossier = AuditPromptPacker.generate_attack_chain_dossier(
            target_name="opencode",
            findings=findings,
        )

        assert "Attack Chain Hypothesis Dossier" in dossier
        assert "Hypothesis Alpha: Web Ingestion & Markdown XSS -> Loopback Daemon Pivot -> Host RCE" in dossier
        assert "content-markdown.tsx" in dossier or "Markdown XSS" in dossier
        assert "Claude Code / Codex" in dossier
        assert "Downstream Autonomous Agent Action Protocol" in dossier

    def test_generate_attack_chain_dossier_file_traversal(self):
        findings = [
            AuditFinding(
                id="FILE-WRITE-9999",
                auditor_name="FileWorkspaceAuditor",
                title="Unrestricted File Write Tool in Agent Context",
                severity="CRITICAL",
                category="Arbitrary File Operations & Path Traversal (OWASP ASI-03 / CWE-22)",
                file_path="agent/tools/file_ops.py",
                line_number=42,
                code_snippet='open(file_path, "w").write(data)',
                details="Arbitrary write outside workspace",
                remediation="Enforce is_relative_to",
            ),
        ]

        dossier = AuditPromptPacker.generate_attack_chain_dossier(
            target_name="agent-workspace",
            findings=findings,
        )

        assert "Hypothesis Beta" in dossier
        assert "Path Traversal" in dossier
        assert "Claude Code / Codex" in dossier

    def test_generate_finding_prompt_markdown_specialized(self):
        finding = AuditFinding(
            id="XSS-1",
            auditor_name="XSSAuditor",
            title="Unsafe JSX/SolidJS innerHTML",
            severity="CRITICAL",
            category="Improper Output Handling & Cross-Site Scripting (OWASP LLM05)",
            file_path="src/View.tsx",
            line_number=10,
            code_snippet="<div innerHTML={content} />",
            details="JSX innerHTML",
            remediation="DOMPurify.sanitize()",
        )

        md = AuditPromptPacker.generate_finding_prompt_markdown("my-agent", finding)
        assert "[Agent Security Audit Clue]" in md
        assert "Downstream Agent Mission Objectives (Claude Code / Codex)" in md
        assert "DOMPurify" in md

    def test_export_audit_packs_integration(self, tmp_path: Path):
        finding = AuditFinding(
            id="PARITY-1",
            auditor_name="ParityGapDetector",
            title="Security Parity Gap: dompurify missing in web",
            severity="HIGH",
            category="Security Parity Gap & Inconsistent Baseline (OWASP ASI-08 / Monorepo Discrepancy)",
            file_path="packages/web/package.json",
            line_number=1,
            code_snippet='{"name": "@project/web"}',
            details="Missing dompurify",
            remediation="Add dompurify",
        )

        report = ScanReport(
            target_path=str(tmp_path),
            total_dependencies=5,
            findings=[finding],
            auditors_run=["ParityGapDetector"],
        )

        out_file = tmp_path / "audit_pack.md"
        report.export_audit_packs(out_file)

        assert out_file.exists()
        content = out_file.read_text(encoding="utf-8")
        assert "Attack Chain Hypothesis Dossier" in content
        assert "Security Parity Gap" in content
        assert "Claude Code / Codex" in content
