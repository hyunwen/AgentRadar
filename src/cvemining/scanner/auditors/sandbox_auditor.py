"""Bare Host Code Interpreter and Sandbox Escape Auditor (OWASP ASI-05)."""

from __future__ import annotations

import ast
import hashlib
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from .base import AuditFinding, BaseAuditor


class SandboxASTVisitor(ast.NodeVisitor):
    """AST Visitor detecting bare host code interpreters and unsandboxed REPL tools."""

    REPL_CLASSES = {
        "pythonrepl": "Python REPL (LangChain / Experimental)",
        "pythonastrepltool": "Python AST REPL Tool",
        "pythonrepltool": "Python REPL Tool",
        "bashprocess": "Bash Process Runner",
        "shelltool": "LangChain Shell Tool",
        "bashrepltool": "Bash REPL Tool",
        "terminaltool": "Terminal Execution Tool",
        "executecodetool": "Code Execution Tool",
        "codeinterpretertool": "Code Interpreter Tool",
    }

    ISOLATION_KEYWORDS = {
        "docker",
        "container",
        "sandbox",
        "gvisor",
        "nsjail",
        "e2b",
        "modal",
        "firecracker",
        "isolate",
    }

    def __init__(self, file_path: str, source_lines: List[str]):
        self.file_path = file_path
        self.source_lines = source_lines
        self.findings: List[AuditFinding] = []

    def _get_call_identifier(self, node: ast.Call) -> str:
        if isinstance(node.func, ast.Name):
            return node.func.id
        elif isinstance(node.func, ast.Attribute):
            return node.func.attr
        return ""

    def _has_isolation_argument(self, node: ast.Call) -> bool:
        """Check if call includes container or sandbox configuration."""
        for kw in node.keywords:
            if kw.arg and any(iso in kw.arg.lower() for iso in self.ISOLATION_KEYWORDS):
                return True
            # Check string values in args/kwargs
            if isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                if any(iso in kw.value.value.lower() for iso in self.ISOLATION_KEYWORDS):
                    return True

        for arg in node.args:
            if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                if any(iso in arg.value.lower() for iso in self.ISOLATION_KEYWORDS):
                    return True
        return False

    def visit_Call(self, node: ast.Call) -> None:
        ident = self._get_call_identifier(node)
        ident_lower = ident.lower()

        matched_class = None
        for repl_key, repl_desc in self.REPL_CLASSES.items():
            if ident_lower == repl_key:
                matched_class = (ident, repl_desc)
                break

        if matched_class:
            has_isolation = self._has_isolation_argument(node)
            if not has_isolation:
                symbol_name, desc = matched_class
                hash_str = hashlib.md5(
                    f"{self.file_path}:{node.lineno}:{symbol_name}".encode("utf-8")
                ).hexdigest()[:8]

                snippet = BaseAuditor.get_code_snippet(self.source_lines, node.lineno)

                details = (
                    f"Code execution tool '{symbol_name}' ({desc}) is instantiated directly on the bare host "
                    "without container or sandbox isolation. Any untrusted code or prompt injection executed by the "
                    "agent will run with the full privileges of the host process, potentially resulting in host compromise."
                )

                remediation = (
                    "Deploy code execution inside isolated sandboxes (e.g., Docker containers, gVisor, or cloud "
                    "sandboxes like E2B or Modal). Ensure strict process and network boundaries."
                )

                self.findings.append(
                    AuditFinding(
                        id=f"SANDBOX-{hash_str}",
                        auditor_name="SandboxAuditor",
                        title=f"Unsandboxed Code Execution ({symbol_name}) on Bare Host",
                        severity="CRITICAL",
                        category="Bare Host REPL / Sandbox Escape",
                        file_path=self.file_path,
                        line_number=node.lineno,
                        code_snippet=snippet,
                        details=details,
                        remediation=remediation,
                        is_reachable=True,
                    )
                )

        self.generic_visit(node)


class SandboxAuditor(BaseAuditor):
    """Audits Python REPL, Bash, and code execution tools running directly on host OS."""

    name: str = "SandboxAuditor"
    code: str = "sandbox"
    description: str = "Audits Python REPL, Bash, and code execution tools running directly on host OS without container isolation."
    category: str = "Bare Host REPL / Sandbox Escape (OWASP ASI-05)"

    def audit(
        self,
        target_path: Optional[Path] = None,
        scan_env: bool = False,
        enable_reachability: bool = True,
        min_severity: Optional[str] = None,
        context: Optional[Dict[str, Any]] = None,
    ) -> List[AuditFinding]:
        """Scan Python files in target_path for bare host code interpreters."""
        if not target_path or not target_path.exists():
            return []

        py_files = self.find_python_files(target_path)
        all_findings: List[AuditFinding] = []

        severity_rank = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
        min_rank = severity_rank.get(min_severity.upper(), 1) if min_severity else 1

        for py_file in py_files:
            try:
                content = py_file.read_text(encoding="utf-8", errors="ignore")
                source_lines = content.splitlines()
                tree = ast.parse(content, filename=str(py_file))
                visitor = SandboxASTVisitor(file_path=str(py_file), source_lines=source_lines)
                visitor.visit(tree)

                for finding in visitor.findings:
                    if severity_rank.get(finding.severity.upper(), 1) >= min_rank:
                        all_findings.append(finding)
            except Exception:
                continue

        # 2. Audit TypeScript and JavaScript files
        try:
            from ..ts_analyzer import TSCodeAnalyzer
            ts_findings = TSCodeAnalyzer.audit_sandbox(target_path)
            for finding in ts_findings:
                if severity_rank.get(finding.severity.upper(), 1) >= min_rank:
                    all_findings.append(finding)
        except Exception:
            pass

        return all_findings

