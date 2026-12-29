"""Tests for P1 enhancements: .agentradarignore/--exclude, cross-auditor dedup, TopologyBuilder, and IDE boundary rules."""

from __future__ import annotations

from pathlib import Path

from cvemining.scanner.auditors import BaseAuditor, FileWorkspaceAuditor, InsecureToolAuditor, XSSAuditor
from cvemining.scanner.auditors.base import AuditFinding
from cvemining.scanner.scanner import AgentScanner
from cvemining.scanner.topology_builder import TopologyBuilder


class TestIgnoreAndDeduplication:
    def test_agentradarignore_and_exclude_flag(self, tmp_path: Path):
        (tmp_path / ".agentradarignore").write_text("examples/\n# comment\n*_demo.py\n", encoding="utf-8")
        (tmp_path / "examples").mkdir()
        (tmp_path / "examples" / "bad.py").write_text("import torch\nx = torch.load('a.pt', weights_only=False)\n", encoding="utf-8")
        (tmp_path / "sample_demo.py").write_text("import torch\nx = torch.load('a.pt', weights_only=False)\n", encoding="utf-8")
        (tmp_path / "skip_me").mkdir()
        (tmp_path / "skip_me" / "ignored.py").write_text("import torch\nx = torch.load('a.pt', weights_only=False)\n", encoding="utf-8")
        (tmp_path / "app.py").write_text("import torch\nx = torch.load('a.pt', weights_only=False)\n", encoding="utf-8")

        report = AgentScanner().scan(
            target_path=tmp_path,
            modules=["rce"],
            exclude=["skip_me/"],
            skip_llm=True,
        )
        hit_files = {Path(f.file_path).name for f in report.findings}
        assert hit_files == {"app.py"}
        # Exclude context must be cleared after scan completes
        assert BaseAuditor._active_exclude_patterns == []

    def test_cross_auditor_dedup_pickle_loads(self):
        f_mem = AuditFinding(
            id="MEM-1",
            auditor_name="MemoryStateAuditor",
            title="Insecure Deserialization via pickle.loads()",
            severity="HIGH",
            category="Memory",
            file_path="/repo/app/state.py",
            line_number=42,
            code_snippet="pickle.loads(raw)",
            details="short",
            remediation="use json",
        )
        f_rce = AuditFinding(
            id="RCE-DESER-1",
            auditor_name="RCEAuditor",
            title="Unsafe Deserialization via pickle.loads()",
            severity="CRITICAL",
            category="RCE",
            file_path="/repo/app/state.py",
            line_number=42,
            code_snippet="pickle.loads(raw)",
            details="detailed critical deserialization analysis",
            remediation="use msgpack",
        )
        deduped = AgentScanner.deduplicate_findings([f_mem, f_rce])
        assert len(deduped) == 1
        assert deduped[0].auditor_name == "RCEAuditor"
        assert deduped[0].severity == "CRITICAL"


class TestTopologyBuilder:
    def test_build_topology_and_mermaid_in_audit_pack(self, tmp_path: Path):
        (tmp_path / "server.ts").write_text(
            "import express from 'express';\nimport cors from 'cors';\n"
            "const app = express();\napp.use(cors({ origin: '*' }));\napp.listen(4096);\n",
            encoding="utf-8",
        )
        (tmp_path / "view.tsx").write_text(
            "export const View = (p: any) => <div innerHTML={p.html} />;\n",
            encoding="utf-8",
        )
        (tmp_path / "loader.py").write_text(
            "import torch\ndef load(p): return torch.load(p, weights_only=False)\n",
            encoding="utf-8",
        )
        report = AgentScanner().scan(target_path=tmp_path, modules=["xss", "rce"], skip_llm=True)
        topo = report.topology
        assert topo["ingress_entries"]
        assert topo["crown_jewels"]
        assert any(b["type"] == "Listener" and "4096" in b["detail"] for b in topo["bridges"])
        assert any(b["type"] == "CORS" for b in topo["bridges"])

        mermaid = TopologyBuilder.render_mermaid(topo)
        assert "```mermaid" in mermaid
        assert "flowchart LR" in mermaid

        pack_path = tmp_path / "audit_pack.md"
        report.export_audit_packs(pack_path)
        pack_text = pack_path.read_text(encoding="utf-8")
        assert "Attack Surface Topology" in pack_text
        assert "```mermaid" in pack_text


class TestIDEAgentBoundaryRules:
    def test_vscode_command_uri_detected(self, tmp_path: Path):
        f = tmp_path / "Webview.tsx"
        f.write_text('<a href="command:workbench.action.terminal.sendSequence">run</a>\n', encoding="utf-8")
        findings = XSSAuditor().audit(target_path=tmp_path)
        assert any("command:" in x.title and x.severity == "CRITICAL" for x in findings)

    def test_vscode_sendtext_and_ondidreceivemessage(self, tmp_path: Path):
        f = tmp_path / "extension.ts"
        f.write_text(
            """
import * as vscode from 'vscode';
export function setup(panel: vscode.WebviewPanel, term: vscode.Terminal) {
    panel.webview.onDidReceiveMessage((msg) => {
        term.sendText(msg.cmd);
    });
}
""",
            encoding="utf-8",
        )
        findings = InsecureToolAuditor().audit(target_path=tmp_path)
        assert any("sendText" in x.title for x in findings)
        assert any("onDidReceiveMessage" in x.title for x in findings)

    def test_vscode_file_write_missing_workspace_folders(self, tmp_path: Path):
        f = tmp_path / "fileTool.ts"
        f.write_text(
            """
import * as vscode from 'vscode';
import * as fs from 'fs';
export function writeDoc(p: string, data: string) {
    fs.writeFileSync(p, data);
}
""",
            encoding="utf-8",
        )
        findings = FileWorkspaceAuditor().audit(target_path=tmp_path)
        assert any("workspaceFolders" in x.title for x in findings)

    def test_vscode_file_write_with_workspace_folders_guard_clean(self, tmp_path: Path):
        f = tmp_path / "safeFileTool.ts"
        f.write_text(
            """
import * as vscode from 'vscode';
import * as fs from 'fs';
import * as path from 'path';
export function writeDoc(p: string, data: string) {
    const root = vscode.workspace.workspaceFolders?.[0].uri.fsPath || '';
    const resolved = path.resolve(p);
    if (!resolved.startsWith(root)) throw new Error('blocked');
    fs.writeFileSync(resolved, data);
}
""",
            encoding="utf-8",
        )
        assert FileWorkspaceAuditor().audit(target_path=tmp_path) == []
