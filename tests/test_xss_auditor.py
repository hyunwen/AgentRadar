"""Tests for AgentRadar XSSAuditor and Frontend / UI XSS Analysis."""

from __future__ import annotations

from pathlib import Path
import pytest

from cvemining.scanner.auditors import (
    XSSAuditor,
    get_all_auditors,
    get_auditors_by_selection,
)
from cvemining.scanner.scanner import AgentScanner


class TestXSSAuditorPython:
    def test_detect_html_response_fstring(self, tmp_path: Path):
        code_file = tmp_path / "server.py"
        code_file.write_text("""
from fastapi.responses import HTMLResponse

def preview_agent_output(user_prompt: str):
    return HTMLResponse(content=f"<html><body><div>Prompt: {user_prompt}</div></body></html>")
""", encoding="utf-8")

        auditor = XSSAuditor()
        findings = auditor.audit(target_path=tmp_path)

        assert len(findings) >= 1
        assert any("HTMLResponse" in f.title for f in findings)
        assert any(f.severity == "HIGH" for f in findings)
        assert all(f.category == "Improper Output Handling & Cross-Site Scripting (OWASP LLM05)" for f in findings)

    def test_safe_html_response_with_escape(self, tmp_path: Path):
        code_file = tmp_path / "safe_server.py"
        code_file.write_text("""
import html
from fastapi.responses import HTMLResponse

def preview_agent_output(user_prompt: str):
    safe_prompt = html.escape(user_prompt)
    return HTMLResponse(content=f"<html><body><div>Prompt: {html.escape(user_prompt)}</div></body></html>")
""", encoding="utf-8")

        auditor = XSSAuditor()
        findings = auditor.audit(target_path=tmp_path)
        assert len(findings) == 0

    def test_detect_render_template_string_ssti_xss(self, tmp_path: Path):
        code_file = tmp_path / "flask_app.py"
        code_file.write_text("""
from flask import render_template_string

def render_agent_card(agent_code: str):
    return render_template_string(f"<div>Hello {{ {agent_code} }}</div>")
""", encoding="utf-8")

        auditor = XSSAuditor()
        findings = auditor.audit(target_path=tmp_path)

        assert len(findings) >= 1
        assert any("render_template_string" in f.title for f in findings)
        assert any(f.severity == "CRITICAL" for f in findings)

    def test_detect_jinja2_autoescape_disabled(self, tmp_path: Path):
        code_file = tmp_path / "template_engine.py"
        code_file.write_text("""
import jinja2

env = jinja2.Environment(autoescape=False)
""", encoding="utf-8")

        auditor = XSSAuditor()
        findings = auditor.audit(target_path=tmp_path)

        assert len(findings) >= 1
        assert any("Autoescape" in f.title for f in findings)


class TestXSSAuditorFrontend:
    def test_detect_react_dangerously_set_inner_html(self, tmp_path: Path):
        code_file = tmp_path / "ChatMessage.tsx"
        code_file.write_text("""
import React from 'react';

export const ChatMessage = ({ message }: { message: { content: string } }) => {
    return (
        <div className="chat-msg" dangerouslySetInnerHTML={{ __html: message.content }} />
    );
};
""", encoding="utf-8")

        auditor = XSSAuditor()
        findings = auditor.audit(target_path=tmp_path)

        assert len(findings) >= 1
        assert any("dangerouslySetInnerHTML" in f.title for f in findings)
        assert any(f.severity == "CRITICAL" for f in findings)

    def test_safe_react_with_dompurify(self, tmp_path: Path):
        code_file = tmp_path / "SafeChatMessage.tsx"
        code_file.write_text("""
import React from 'react';
import DOMPurify from 'dompurify';

export const ChatMessage = ({ message }: { message: { content: string } }) => {
    return (
        <div className="chat-msg" dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(message.content) }} />
    );
};
""", encoding="utf-8")

        auditor = XSSAuditor()
        findings = auditor.audit(target_path=tmp_path)
        assert len(findings) == 0

    def test_detect_svelte_raw_html_openwebui_pattern(self, tmp_path: Path):
        code_file = tmp_path / "MarkdownTokens.svelte"
        code_file.write_text("""
<script>
    export let token;
</script>

<div class="token-container">
    {@html token.text}
</div>
""", encoding="utf-8")

        auditor = XSSAuditor()
        findings = auditor.audit(target_path=tmp_path)

        assert len(findings) >= 1
        assert any("{@html}" in f.title for f in findings)
        assert any("CVE-2025-46719" in f.details for f in findings)
        assert any(f.severity == "CRITICAL" for f in findings)

    def test_detect_vue_v_html(self, tmp_path: Path):
        code_file = tmp_path / "AgentView.vue"
        code_file.write_text("""
<template>
    <div class="agent-output" v-html="agentGeneratedMarkdown"></div>
</template>
""", encoding="utf-8")

        auditor = XSSAuditor()
        findings = auditor.audit(target_path=tmp_path)

        assert len(findings) >= 1
        assert any("v-html" in f.title for f in findings)

    def test_detect_iframe_sandbox_escape_openwebui_pattern(self, tmp_path: Path):
        code_file = tmp_path / "ArtifactPreview.html"
        code_file.write_text("""
<!DOCTYPE html>
<html>
<body>
    <iframe id="preview-frame" sandbox="allow-scripts allow-same-origin" src="/api/artifacts/render"></iframe>
</body>
</html>
""", encoding="utf-8")

        auditor = XSSAuditor()
        findings = auditor.audit(target_path=tmp_path)

        assert len(findings) >= 1
        assert any("allow-same-origin + allow-scripts" in f.title for f in findings)
        assert any("CVE-2026-70486" in f.details for f in findings)
        assert any(f.severity == "CRITICAL" for f in findings)

    def test_detect_solidjs_jsx_inner_html_opencode_pattern(self, tmp_path: Path):
        code_file = tmp_path / "content-markdown.tsx"
        code_file.write_text("""
import { markedWithShiki } from './markdown';

export function ContentMarkdown(props) {
    const html = () => markedWithShiki.parse(props.text);
    return (
        <div data-slot="markdown" innerHTML={html()} />
    );
}
""", encoding="utf-8")

        auditor = XSSAuditor()
        findings = auditor.audit(target_path=tmp_path)

        assert len(findings) >= 1
        assert any("Unsafe JSX/SolidJS innerHTML" in f.title for f in findings)
        assert any("CVE-2026-22813" in f.details for f in findings)
        assert any(f.severity == "CRITICAL" for f in findings)

    def test_safe_solidjs_jsx_with_dompurify(self, tmp_path: Path):
        code_file = tmp_path / "SafeMarkdown.tsx"
        code_file.write_text("""
import DOMPurify from 'dompurify';
import { marked } from 'marked';

export function SafeMarkdown(props) {
    const html = () => DOMPurify.sanitize(marked.parse(props.text));
    return (
        <div innerHTML={html()} />
    );
}
""", encoding="utf-8")

        auditor = XSSAuditor()
        findings = auditor.audit(target_path=tmp_path)
        assert len(findings) == 0

    def test_detect_unsanitized_markdown_parser_pipeline(self, tmp_path: Path):
        code_file = tmp_path / "parser.ts"
        code_file.write_text("""
import { marked } from 'marked';

export function renderMarkdown(raw: string) {
    return marked.parse(raw);
}
""", encoding="utf-8")

        auditor = XSSAuditor()
        findings = auditor.audit(target_path=tmp_path)

        assert len(findings) >= 1
        assert any("Unsanitized Markdown Parser Output" in f.title for f in findings)
        assert any("marked.parse" in f.title for f in findings)



class TestXSSAuditorScannerIntegration:
    def test_registry_and_selection(self):
        all_auditors = get_all_auditors()
        assert len(all_auditors) >= 7
        assert any(a.code == "xss" for a in all_auditors)

        selected = get_auditors_by_selection(["xss"])
        assert len(selected) == 1
        assert isinstance(selected[0], XSSAuditor)

    def test_scanner_with_xss_module(self, tmp_path: Path):
        code_file = tmp_path / "app.py"
        code_file.write_text("""
from fastapi.responses import HTMLResponse

def render(content: str):
    return HTMLResponse(content=f"<div>{content}</div>")
""", encoding="utf-8")

        scanner = AgentScanner()
        report = scanner.scan(target_path=tmp_path, modules=["xss"], skip_llm=True)

        assert "XSSAuditor" in report.auditors_run
        assert report.total_findings_count >= 1
        assert any(f.auditor_name == "XSSAuditor" for f in report.findings)
