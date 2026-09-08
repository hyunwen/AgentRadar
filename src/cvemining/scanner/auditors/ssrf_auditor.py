"""SSRF and Private Network Penetration Security Auditor (OWASP ASI-04)."""

from __future__ import annotations

import ast
import hashlib
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from .base import AuditFinding, BaseAuditor


class SSRFASTVisitor(ast.NodeVisitor):
    """AST Visitor detecting unrestricted outbound HTTP requests in Agent tools without IP checks."""

    HTTP_SINKS = {
        "requests.get": "requests",
        "requests.post": "requests",
        "requests.request": "requests",
        "requests.put": "requests",
        "requests.delete": "requests",
        "httpx.get": "httpx",
        "httpx.post": "httpx",
        "httpx.request": "httpx",
        "urllib.request.urlopen": "urllib",
        "urllib.urlopen": "urllib",
        "aiohttp.ClientSession": "aiohttp",
    }

    SAFE_GUARD_PATTERNS = {
        "ipaddress",
        "is_private",
        "is_loopback",
        "169.254.169.254",
        "127.0.0.1",
        "localhost",
        "validate_url",
        "is_safe_url",
        "check_url",
        "safe_download",
    }

    def __init__(self, file_path: str, source_lines: List[str], file_content: str):
        self.file_path = file_path
        self.source_lines = source_lines
        self.file_content = file_content.lower()
        self.findings: List[AuditFinding] = []

        # Check if the entire file contains any IP validation guards
        self.file_has_ip_guards = any(guard in self.file_content for guard in self.SAFE_GUARD_PATTERNS)

        self.in_tool_class: bool = False
        self.current_function_name: Optional[str] = None
        self.current_function_params: Set[str] = set()
        self.is_current_func_tool: bool = False

    def _is_tool_decorator(self, decorator: ast.expr) -> bool:
        if isinstance(decorator, ast.Name):
            return decorator.id.lower() == "tool"
        elif isinstance(decorator, ast.Call):
            if isinstance(decorator.func, ast.Name):
                return decorator.func.id.lower() == "tool"
            elif isinstance(decorator.func, ast.Attribute):
                return decorator.func.attr.lower() == "tool"
        elif isinstance(decorator.attr if isinstance(decorator, ast.Attribute) else None, str):
            return decorator.attr.lower() == "tool"
        return False

    def _is_base_tool_class(self, node: ast.ClassDef) -> bool:
        for base in node.bases:
            if isinstance(base, ast.Name) and "basetool" in base.id.lower():
                return True
            elif isinstance(base, ast.Attribute) and "basetool" in base.attr.lower():
                return True
        return False

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        prev_in_class = self.in_tool_class
        if self._is_base_tool_class(node):
            self.in_tool_class = True
        self.generic_visit(node)
        self.in_tool_class = prev_in_class

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._check_function(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._check_function(node)

    def _check_function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        prev_func_name = self.current_function_name
        prev_params = self.current_function_params
        prev_is_tool = self.is_current_func_tool

        has_tool_dec = any(self._is_tool_decorator(dec) for dec in node.decorator_list)
        is_tool = has_tool_dec or self.in_tool_class

        self.current_function_name = node.name
        self.is_current_func_tool = is_tool
        self.current_function_params = {
            arg.arg for arg in node.args.args if arg.arg not in ("self", "cls")
        }

        self.generic_visit(node)

        self.current_function_name = prev_func_name
        self.current_function_params = prev_params
        self.is_current_func_tool = prev_is_tool

    def _get_call_fullname(self, node: ast.Call) -> str:
        if isinstance(node.func, ast.Name):
            return node.func.id
        elif isinstance(node.func, ast.Attribute):
            val = node.func.value
            if isinstance(val, ast.Name):
                return f"{val.id}.{node.func.attr}"
            elif isinstance(val, ast.Attribute):
                if isinstance(val.value, ast.Name):
                    return f"{val.value.id}.{val.attr}.{node.func.attr}"
            return node.func.attr
        return ""

    def _contains_param_reference(self, node: ast.AST) -> Optional[str]:
        for subnode in ast.walk(node):
            if isinstance(subnode, ast.Name) and subnode.id in self.current_function_params:
                return subnode.id
        return None

    def visit_Call(self, node: ast.Call) -> None:
        call_name = self._get_call_fullname(node)

        matching_sink = None
        for sink in self.HTTP_SINKS:
            if call_name == sink or call_name.endswith(f".{sink}"):
                matching_sink = sink
                break

        if matching_sink:
            # Check if url parameter or first positional arg references a function parameter
            tainted_param = None
            if node.args:
                tainted_param = self._contains_param_reference(node.args[0])
            if not tainted_param:
                for kw in node.keywords:
                    if kw.arg in ("url", "uri", "endpoint"):
                        tainted_param = self._contains_param_reference(kw.value)
                        if tainted_param:
                            break

            # Check whether this is within an agent tool or retrieval function
            func_name_lower = (self.current_function_name or "").lower()
            is_retrieval_func = any(
                k in func_name_lower
                for k in ["fetch", "get_page", "browse", "scrape", "download", "query_web", "search_web", "retrieve"]
            )
            has_url_param = any("url" in p.lower() or "link" in p.lower() or "uri" in p.lower() for p in self.current_function_params)

            is_suspect_context = self.is_current_func_tool or is_retrieval_func or has_url_param

            if is_suspect_context and not self.file_has_ip_guards:
                # Severity determination
                if self.is_current_func_tool and (tainted_param or has_url_param):
                    severity = "CRITICAL"
                elif tainted_param or has_url_param:
                    severity = "HIGH"
                else:
                    severity = "MEDIUM"

                hash_str = hashlib.md5(
                    f"{self.file_path}:{node.lineno}:{matching_sink}".encode("utf-8")
                ).hexdigest()[:8]

                snippet = BaseAuditor.get_code_snippet(self.source_lines, node.lineno)
                func_disp = self.current_function_name or "anonymous"

                details = (
                    f"Agent tool or network retrieval function '{func_disp}' issues outbound HTTP requests "
                    f"via '{matching_sink}' using dynamic parameter "
                    f"'{tainted_param or 'URL argument'}' without verifying the target IP address. "
                    "An attacker or untrusted prompt can exploit this to access internal network services "
                    "(e.g., localhost, 10.0.0.0/8) or cloud instance metadata (169.254.169.254)."
                )

                remediation = (
                    "Resolve target hostname to IP address before sending request. "
                    "Validate with `ipaddress.ip_address(ip).is_private` or `is_loopback` and reject "
                    "RFC 1918 private IPs and cloud metadata endpoint 169.254.169.254."
                )

                self.findings.append(
                    AuditFinding(
                        id=f"SSRF-{hash_str}",
                        auditor_name="SSRFAuditor",
                        title=f"Unrestricted Network Retrieval / SSRF in '{func_disp}'",
                        severity=severity,
                        category="SSRF / Private Network Penetration",
                        file_path=self.file_path,
                        line_number=node.lineno,
                        code_snippet=snippet,
                        details=details,
                        remediation=remediation,
                        is_reachable=True,
                    )
                )

        self.generic_visit(node)


class SSRFAuditor(BaseAuditor):
    """Audits network fetching and retrieval tools for unvalidated internal URL access and SSRF."""

    name: str = "SSRFAuditor"
    code: str = "ssrf"
    description: str = "Audits network retrieval tools for unvalidated internal URL access and SSRF."
    category: str = "Server-Side Request Forgery / Private Network Penetration (OWASP ASI-04)"

    def audit(
        self,
        target_path: Optional[Path] = None,
        scan_env: bool = False,
        enable_reachability: bool = True,
        min_severity: Optional[str] = None,
        context: Optional[Dict[str, Any]] = None,
    ) -> List[AuditFinding]:
        """Scan Python files in target_path for SSRF vulnerabilities."""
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
                visitor = SSRFASTVisitor(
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

        # 2. Audit TypeScript and JavaScript files
        try:
            from ..ts_analyzer import TSCodeAnalyzer
            ts_findings = TSCodeAnalyzer.audit_ssrf(target_path)
            for finding in ts_findings:
                if severity_rank.get(finding.severity.upper(), 1) >= min_rank:
                    all_findings.append(finding)
        except Exception:
            pass

        return all_findings

