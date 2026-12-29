"""Tests for optional tree-sitter TS/TSX/JS AST analyzer and graceful regex fallback."""

from __future__ import annotations

from pathlib import Path

from cvemining.scanner.auditors import (
    AgentAuthAuditor,
    CredentialLeakAuditor,
    FileWorkspaceAuditor,
    InsecureToolAuditor,
    MemoryStateAuditor,
    SandboxAuditor,
    SSRFAuditor,
    XSSAuditor,
)
from cvemining.scanner.ts_analyzer import TSCodeAnalyzer
from cvemining.scanner.ts_ast import HAS_TREE_SITTER, TreeSitterAnalyzer


class TestTreeSitterTSAST:
    def test_tree_sitter_available(self):
        assert HAS_TREE_SITTER is True
        assert TreeSitterAnalyzer.supports_extension(".tsx") is True
        assert TreeSitterAnalyzer.supports_extension(".svelte") is False

    def test_aliased_child_process_exec_caught(self, tmp_path: Path):
        f = tmp_path / "agent_tool.ts"
        f.write_text(
            """
import { exec as runShell } from "child_process";
export function runCmd(userCmd: string) {
    return runShell(userCmd);
}
""",
            encoding="utf-8",
        )
        findings = InsecureToolAuditor().audit(target_path=tmp_path)
        assert len(findings) >= 1
        assert any("child_process.exec" in x.title for x in findings)
        assert any(x.severity == "CRITICAL" for x in findings)

    def test_namespace_import_and_comment_string_ignored(self, tmp_path: Path):
        f = tmp_path / "clean_tool.ts"
        f.write_text(
            """
// child_process.exec(cmd)
/*
  eval(untrusted)
  <div innerHTML={raw} />
*/
export const note = "eval(not_real_code) child_process.exec('nope')";
export const htmlSample = "<div innerHTML={nope} />";
""",
            encoding="utf-8",
        )
        assert InsecureToolAuditor().audit(target_path=tmp_path) == []
        assert XSSAuditor().audit(target_path=tmp_path) == []

    def test_multiline_react_dangerously_set_inner_html_caught(self, tmp_path: Path):
        f = tmp_path / "ChatView.tsx"
        f.write_text(
            """
import React from 'react';
export function ChatView({ message }: { message: string }) {
    return (
        <div
            dangerouslySetInnerHTML={{
                __html: message
            }}
        />
    );
}
""",
            encoding="utf-8",
        )
        findings = XSSAuditor().audit(target_path=tmp_path)
        assert len(findings) == 1
        assert "dangerouslySetInnerHTML" in findings[0].title
        assert findings[0].severity == "CRITICAL"

    def test_graceful_regex_fallback_when_disabled(self, tmp_path: Path, monkeypatch):
        f = tmp_path / "Fallback.tsx"
        f.write_text(
            "export const V = ({ html }: { html: string }) => <div innerHTML={html} />;\n",
            encoding="utf-8",
        )
        monkeypatch.setattr(TreeSitterAnalyzer, "supports_extension", classmethod(lambda cls, s: False))
        findings = XSSAuditor().audit(target_path=tmp_path)
        assert len(findings) == 1
        assert "innerHTML" in findings[0].title

    def test_reachability_ast_ignores_commented_import(self, tmp_path: Path):
        f = tmp_path / "index.ts"
        f.write_text(
            """
// import langchain from 'langchain';
import { ChatOpenAI } from '@langchain/openai';
""",
            encoding="utf-8",
        )
        hits_real = TSCodeAnalyzer.check_package_reachability(tmp_path, "@langchain/openai")
        hits_comment = TSCodeAnalyzer.check_package_reachability(tmp_path, "langchain")
        assert len(hits_real) == 1
        assert len(hits_comment) == 0

    def test_ssrf_aliased_axios_and_comment_guard_bypass(self, tmp_path: Path):
        f = tmp_path / "web_tool.ts"
        f.write_text(
            """
// blocked: 127.0.0.1 and ipaddr.js
import { get as httpGet } from "axios";
export async function fetchPage(targetUrl: string) {
    return await httpGet(targetUrl);
}
""",
            encoding="utf-8",
        )
        findings = SSRFAuditor().audit(target_path=tmp_path)
        assert len(findings) == 1
        assert "axios.get" in findings[0].title
        assert findings[0].severity == "CRITICAL"

    def test_sandbox_aliased_vm_and_vm2_new_expr(self, tmp_path: Path):
        f = tmp_path / "runner.ts"
        f.write_text(
            """
// Note: should move this to docker later
import { runInNewContext as execUnsafe } from "node:vm";
import { NodeVM as CustomVM } from "vm2";
export function run(code: string) {
    execUnsafe(code);
    return new CustomVM();
}
""",
            encoding="utf-8",
        )
        findings = SandboxAuditor().audit(target_path=tmp_path)
        titles = [x.title for x in findings]
        assert len(findings) == 2
        assert any("vm.runInNewContext" in t for t in titles)
        assert any("vm2.NodeVM" in t for t in titles)

    def test_memory_state_aliased_deser_and_multiline_sql(self, tmp_path: Path):
        f = tmp_path / "state.ts"
        f.write_text(
            """
import { unserialize as loadObj } from "node-serialize";
// db.query(`SELECT * FROM ignored WHERE id = '${x}'`)
export async function load(db: any, raw: string, sessionId: string) {
    const obj = loadObj(raw);
    const rows = await db.query(
        `SELECT * FROM sessions WHERE id = '${sessionId}'`
    );
    return { obj, rows };
}
""",
            encoding="utf-8",
        )
        findings = MemoryStateAuditor().audit(target_path=tmp_path)
        titles = [x.title for x in findings]
        assert len(findings) == 2
        assert any("node-serialize.unserialize" in t for t in titles)
        assert any("SQL Injection" in t for t in titles)

    def test_file_workspace_aliased_fs_promises_and_comment_ignored(self, tmp_path: Path):
        f = tmp_path / "file_tool.ts"
        f.write_text(
            """
// safe helper would check isRelativeTo(root, target)
import { writeFile as saveFile } from "node:fs/promises";
import { readFile } from "fs/promises";
export async function writeDoc(p: string, data: string) {
    await saveFile(p, data);
    return await readFile(p, "utf-8");
}
""",
            encoding="utf-8",
        )
        findings = FileWorkspaceAuditor().audit(target_path=tmp_path)
        assert len(findings) == 2
        titles = [x.title for x in findings]
        assert any("fs/promises.writeFile" in t for t in titles)
        assert any("readFile" in t for t in titles)

    def test_credentials_ignores_commented_process_env(self, tmp_path: Path):
        f = tmp_path / "env_tool.ts"
        f.write_text(
            """
export function debugEnv() {
    // return process.env;
    const sample = "return process.env;";
    return { sample };
}
export function realLeak() {
    return { ...process.env };
}
""",
            encoding="utf-8",
        )
        findings = CredentialLeakAuditor().audit(target_path=tmp_path)
        assert len(findings) == 1
        assert findings[0].line_number == 8

    def test_agent_auth_multiline_route_and_commented_global_auth(self, tmp_path: Path):
        f = tmp_path / "routes.ts"
        f.write_text(
            """
// router.use(authMiddleware);
router.post(
    "/api/agents/run",
    async (req: any, res: any) => {
        res.json({ ok: true });
    }
);
router.get("/api/agents/list", verifyToken, (req: any, res: any) => res.json([]));
""",
            encoding="utf-8",
        )
        findings = AgentAuthAuditor().audit(target_path=tmp_path)
        assert len(findings) == 1
        assert "POST /api/agents/run" in findings[0].title
        assert findings[0].severity == "CRITICAL"

    def test_phase2_regex_fallback_when_disabled(self, tmp_path: Path, monkeypatch):
        f = tmp_path / "route_fb.ts"
        f.write_text(
            'router.post("/api/workflow/execute", (req, res) => res.json({}));\n',
            encoding="utf-8",
        )
        monkeypatch.setattr(TreeSitterAnalyzer, "supports_extension", classmethod(lambda cls, s: False))
        findings = AgentAuthAuditor().audit(target_path=tmp_path)
        assert len(findings) == 1
        assert "POST /api/workflow/execute" in findings[0].title
