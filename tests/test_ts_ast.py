"""Tests for optional tree-sitter TS/TSX/JS AST analyzer and graceful regex fallback."""

from __future__ import annotations

from pathlib import Path

from cvemining.scanner.auditors import InsecureToolAuditor, XSSAuditor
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
