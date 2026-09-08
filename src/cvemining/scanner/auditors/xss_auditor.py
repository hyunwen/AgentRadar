"""Agent Output & UI Cross-Site Scripting (XSS) Security Auditor (OWASP LLM05)."""

from __future__ import annotations

import ast
import hashlib
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from .base import AuditFinding, BaseAuditor


class XSSASTVisitor(ast.NodeVisitor):
    """AST Visitor detecting unsanitized dynamic HTML rendering in Python backends."""

    HTML_SINKS = {
        "HTMLResponse",
        "starlette.responses.HTMLResponse",
        "fastapi.responses.HTMLResponse",
        "render_template_string",
        "flask.render_template_string",
        "Markup",
        "markupsafe.Markup",
        "flask.Markup",
    }

    ESCAPE_FUNCS = {
        "escape",
        "html.escape",
        "markupsafe.escape",
        "bleach.clean",
        "sanitize",
    }

    def __init__(self, file_path: str, source_lines: List[str], file_content: str):
        self.file_path = file_path
        self.source_lines = source_lines
        self.file_content = file_content.lower()
        self.findings: List[AuditFinding] = []

    def _resolve_call_name(self, node: ast.Call) -> str:
        if isinstance(node.func, ast.Name):
            return node.func.id
        elif isinstance(node.func, ast.Attribute):
            parts = []
            curr: ast.expr = node.func
            while isinstance(curr, ast.Attribute):
                parts.append(curr.attr)
                curr = curr.value
            if isinstance(curr, ast.Name):
                parts.append(curr.id)
            return ".".join(reversed(parts))
        return ""

    def _is_escaped(self, node: ast.expr) -> bool:
        """Check if an expression is wrapped in an HTML escaping function."""
        if isinstance(node, ast.Call):
            call_name = self._resolve_call_name(node)
            if any(call_name == esc or call_name.endswith(f".{esc}") for esc in self.ESCAPE_FUNCS):
                return True
        return False

    def _is_dynamic_html(self, node: ast.expr) -> bool:
        """Check if an expression contains dynamic untrusted variables without escaping."""
        if self._is_escaped(node):
            return False

        if isinstance(node, ast.JoinedStr):
            # f-string: check if any formatted value is unescaped
            for val in node.values:
                if isinstance(val, ast.FormattedValue):
                    if not self._is_escaped(val.value):
                        return True
            return False

        if isinstance(node, ast.BinOp):
            if isinstance(node.op, (ast.Add, ast.Mod)):
                return self._is_dynamic_html(node.left) or self._is_dynamic_html(node.right)

        if isinstance(node, ast.Call):
            # .format(...) call on string
            if isinstance(node.func, ast.Attribute) and node.func.attr == "format":
                for arg in node.args:
                    if not self._is_escaped(arg):
                        return True
                for kw in node.keywords:
                    if not self._is_escaped(kw.value):
                        return True

        if isinstance(node, ast.Name):
            # Direct variable passed into HTML sink
            return True

        return False

    def visit_Call(self, node: ast.Call) -> None:
        call_name = self._resolve_call_name(node)
        simple_name = call_name.split(".")[-1]

        # 1. HTMLResponse / render_template_string / Markup
        if simple_name in {"HTMLResponse", "render_template_string", "Markup"}:
            target_arg: Optional[ast.expr] = None
            if node.args:
                target_arg = node.args[0]
            else:
                for kw in node.keywords:
                    if kw.arg in ("content", "source", "template"):
                        target_arg = kw.value
                        break

            if target_arg and self._is_dynamic_html(target_arg):
                line_no = node.lineno
                hash_str = hashlib.md5(f"{self.file_path}:{line_no}:{simple_name}".encode("utf-8")).hexdigest()[:8]
                snippet = BaseAuditor.get_code_snippet(self.source_lines, line_no)

                if simple_name == "render_template_string":
                    title = f"Server-Side Template Injection / XSS in {simple_name}"
                    severity = "CRITICAL"
                    details = (
                        f"Unescaped dynamic string passed to '{simple_name}'. "
                        "If LLM agent output or user queries are interpolated into template strings, "
                        "it allows both Cross-Site Scripting (XSS) and Server-Side Template Injection (SSTI) code execution."
                    )
                    remediation = "Use render_template() with parameterized variables instead of render_template_string()."
                elif simple_name == "Markup":
                    title = f"Jinja2 Autoescape Bypass via {simple_name}"
                    severity = "HIGH"
                    details = (
                        f"Dynamic string wrapped in '{simple_name}', disabling template auto-escaping. "
                        "Untrusted LLM generated content or user data will be rendered verbatim as HTML."
                    )
                    remediation = "Sanitize HTML using bleach.clean() or escape with html.escape() before wrapping in Markup()."
                else:
                    title = f"Reflected / Stored XSS in {simple_name}"
                    severity = "HIGH"
                    details = (
                        f"Dynamic content returned in '{simple_name}' without HTML entity escaping. "
                        "Untrusted agent output or user input rendered in browser context enables arbitrary JavaScript execution."
                    )
                    remediation = "Escape dynamic content with html.escape() or serve JSON responses instead of raw HTML."

                self.findings.append(
                    AuditFinding(
                        id=f"XSS-PY-{hash_str}",
                        auditor_name="XSSAuditor",
                        title=title,
                        severity=severity,
                        category="Improper Output Handling & Cross-Site Scripting (OWASP LLM05)",
                        file_path=self.file_path,
                        line_number=line_no,
                        code_snippet=snippet,
                        details=details,
                        remediation=remediation,
                        is_reachable=True,
                    )
                )

        # 2. Response(content=..., media_type="text/html")
        elif simple_name == "Response":
            is_html = False
            content_node: Optional[ast.expr] = None
            for kw in node.keywords:
                if kw.arg in ("media_type", "mimetype") and isinstance(kw.value, ast.Constant):
                    if "text/html" in str(kw.value.value).lower():
                        is_html = True
                elif kw.arg == "content":
                    content_node = kw.value

            if is_html and content_node and self._is_dynamic_html(content_node):
                line_no = node.lineno
                hash_str = hashlib.md5(f"{self.file_path}:{line_no}:Response_html".encode("utf-8")).hexdigest()[:8]
                snippet = BaseAuditor.get_code_snippet(self.source_lines, line_no)

                self.findings.append(
                    AuditFinding(
                        id=f"XSS-PY-{hash_str}",
                        auditor_name="XSSAuditor",
                        title="Unescaped HTML Response in API Endpoint",
                        severity="HIGH",
                        category="Improper Output Handling & Cross-Site Scripting (OWASP LLM05)",
                        file_path=self.file_path,
                        line_number=line_no,
                        code_snippet=snippet,
                        details="Dynamic content returned with media_type='text/html' without HTML entity escaping.",
                        remediation="Escape dynamic variables using html.escape() or return application/json data.",
                        is_reachable=True,
                    )
                )

        # 3. jinja2.Environment(..., autoescape=False)
        elif simple_name == "Environment":
            for kw in node.keywords:
                if kw.arg == "autoescape":
                    if isinstance(kw.value, ast.Constant) and kw.value.value is False:
                        line_no = node.lineno
                        hash_str = hashlib.md5(f"{self.file_path}:{line_no}:jinja_autoescape_false".encode("utf-8")).hexdigest()[:8]
                        snippet = BaseAuditor.get_code_snippet(self.source_lines, line_no)

                        self.findings.append(
                            AuditFinding(
                                id=f"XSS-PY-{hash_str}",
                                auditor_name="XSSAuditor",
                                title="Jinja2 Autoescape Explicitly Disabled",
                                severity="HIGH",
                                category="Improper Output Handling & Cross-Site Scripting (OWASP LLM05)",
                                file_path=self.file_path,
                                line_number=line_no,
                                code_snippet=snippet,
                                details="Jinja2 Environment initialized with autoescape=False. All template variables will render without HTML escaping.",
                                remediation="Enable autoescape=True or use jinja2.select_autoescape(['html', 'xml']).",
                                is_reachable=True,
                            )
                        )

        self.generic_visit(node)


class XSSAuditor(BaseAuditor):
    """Audits Agent UI templates and backend code for Cross-Site Scripting (XSS) and unsafe HTML rendering."""

    name: str = "XSSAuditor"
    code: str = "xss"
    description: str = "Audits Agent UI templates and backend code for Cross-Site Scripting (XSS) and unsafe HTML rendering."
    category: str = "Improper Output Handling & Cross-Site Scripting (OWASP LLM05)"

    def audit(
        self,
        target_path: Optional[Path] = None,
        scan_env: bool = False,
        enable_reachability: bool = True,
        min_severity: Optional[str] = None,
        context: Optional[Dict[str, Any]] = None,
    ) -> List[AuditFinding]:
        """Scan Python backend and UI frontend templates in target_path for XSS vulnerabilities."""
        if not target_path or not target_path.exists():
            return []

        all_findings: List[AuditFinding] = []
        severity_rank = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
        min_rank = severity_rank.get(min_severity.upper(), 1) if min_severity else 1

        # 1. Scan Python files
        py_files = self.find_python_files(target_path)
        for py_file in py_files:
            try:
                content = py_file.read_text(encoding="utf-8", errors="ignore")
                source_lines = content.splitlines()
                tree = ast.parse(content, filename=str(py_file))
                visitor = XSSASTVisitor(
                    file_path=str(py_file),
                    source_lines=source_lines,
                    file_content=content,
                )
                visitor.visit(tree)

                for finding in visitor.findings:
                    if severity_rank.get(finding.severity.upper(), 1) >= min_rank:
                        all_findings.append(finding)
            except Exception:
                continue

        # 2. Scan UI template and frontend files (TS/JS/Svelte/Vue/HTML)
        try:
            from ..ts_analyzer import TSCodeAnalyzer

            ui_findings = TSCodeAnalyzer.audit_xss(target_path)
            for finding in ui_findings:
                if severity_rank.get(finding.severity.upper(), 1) >= min_rank:
                    all_findings.append(finding)
        except Exception:
            pass

        return all_findings
