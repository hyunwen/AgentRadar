"""Agent Endpoint Authentication & Authorization Security Auditor (OWASP ASI-08 / CWE-862, CWE-863)."""

from __future__ import annotations

import ast
import hashlib
from pathlib import Path
import re
from typing import Any, Dict, List, Optional, Set

from .base import AuditFinding, BaseAuditor


class AgentAuthASTVisitor(ast.NodeVisitor):
    """AST Visitor detecting unauthenticated sensitive Agent API endpoints in FastAPI, Starlette, and Flask."""

    SENSITIVE_PATH_KEYWORDS = {
        "chatflow",
        "chatflows",
        "agent",
        "agents",
        "workflow",
        "workflows",
        "tool",
        "tools",
        "execute",
        "run",
        "prompt",
        "prompts",
        "node",
        "nodes",
        "webhook",
        "workspace",
        "workspaces",
        "custom",
        "key",
        "keys",
    }

    PUBLIC_PATH_KEYWORDS = {
        "login",
        "auth",
        "token",
        "health",
        "metrics",
        "ping",
        "docs",
        "openapi",
        "redoc",
        "public",
    }

    AUTH_DEPENDENCY_NAMES = {
        "depends",
        "security",
        "get_current_user",
        "get_user",
        "verify_token",
        "verify_api_key",
        "authenticate",
        "auth_required",
        "login_required",
        "jwt_required",
        "require_auth",
        "require_api_key",
        "apikeyheader",
        "httpbearer",
    }

    AUTH_DECORATOR_NAMES = {
        "login_required",
        "jwt_required",
        "auth_required",
        "token_required",
        "requires_auth",
        "require_api_key",
        "verify_token",
    }

    ROUTER_HTTP_METHODS = {"get", "post", "put", "delete", "patch", "route"}

    def __init__(self, file_path: str, source_lines: List[str], file_content: str):
        self.file_path = file_path
        self.source_lines = source_lines
        self.file_content = file_content.lower()
        self.findings: List[AuditFinding] = []

        # Check for file-level auth guards (e.g. router.use(...) or global middleware)
        self.file_has_global_auth = any(
            x in self.file_content
            for x in [
                "add_middleware(authenticationmiddleware",
                "add_middleware(authmiddleware",
                "dependencies=[depends(",
            ]
        )

    def _is_sensitive_path(self, path_str: str) -> bool:
        p_lower = path_str.lower().strip()
        if any(pub in p_lower for pub in self.PUBLIC_PATH_KEYWORDS):
            return False
        return any(sens in p_lower for sens in self.SENSITIVE_PATH_KEYWORDS)

    def _extract_route_info(self, decorator: ast.expr) -> Optional[Dict[str, Any]]:
        """Extract HTTP method, path, and decorator-level dependencies."""
        if not isinstance(decorator, ast.Call):
            return None

        # Check func: e.g. @app.post("/path"), @router.get("/path")
        func = decorator.func
        method_name = ""
        if isinstance(func, ast.Attribute):
            method_name = func.attr.lower()
        elif isinstance(func, ast.Name):
            method_name = func.id.lower()

        if method_name not in self.ROUTER_HTTP_METHODS:
            return None

        path_val = ""
        if decorator.args and isinstance(decorator.args[0], ast.Constant) and isinstance(decorator.args[0].value, str):
            path_val = decorator.args[0].value
        else:
            for kw in decorator.keywords:
                if kw.arg in ("path", "rule") and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                    path_val = kw.value.value
                    break

        if not path_val or not self._is_sensitive_path(path_val):
            return None

        # Check decorator keywords for dependencies=[Depends(...)] and methods=[...]
        has_decorator_dep = False
        methods_list: List[str] = []
        for kw in decorator.keywords:
            if kw.arg == "dependencies":
                has_decorator_dep = True
            elif kw.arg == "methods" and isinstance(kw.value, (ast.List, ast.Tuple, ast.Set)):
                for elt in kw.value.elts:
                    if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                        methods_list.append(elt.value.upper())

        display_method = method_name.upper()
        is_modifying = display_method in ("POST", "PUT", "DELETE", "PATCH")
        if methods_list:
            display_method = "/".join(methods_list)
            is_modifying = any(m in ("POST", "PUT", "DELETE", "PATCH") for m in methods_list)

        return {
            "method": display_method,
            "path": path_val,
            "has_decorator_dep": has_decorator_dep,
            "is_modifying": is_modifying,
        }

    def _has_auth_param(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
        """Check if FastAPI function parameters have Depends(...) or Security(...)."""
        for default in node.args.defaults + [d for d in node.args.kw_defaults if d]:
            if isinstance(default, ast.Call):
                call_name = ""
                if isinstance(default.func, ast.Name):
                    call_name = default.func.id.lower()
                elif isinstance(default.func, ast.Attribute):
                    call_name = default.func.attr.lower()

                if call_name in self.AUTH_DEPENDENCY_NAMES:
                    return True
        return False

    def _has_auth_decorator(self, decorator_list: List[ast.expr]) -> bool:
        for dec in decorator_list:
            dec_name = ""
            if isinstance(dec, ast.Name):
                dec_name = dec.id.lower()
            elif isinstance(dec, ast.Call):
                if isinstance(dec.func, ast.Name):
                    dec_name = dec.func.id.lower()
                elif isinstance(dec.func, ast.Attribute):
                    dec_name = dec.func.attr.lower()
            elif isinstance(dec, ast.Attribute):
                dec_name = dec.attr.lower()

            if any(auth_name in dec_name for auth_name in self.AUTH_DECORATOR_NAMES):
                return True
        return False

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._check_endpoint(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._check_endpoint(node)

    def _check_endpoint(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        if self.file_has_global_auth:
            self.generic_visit(node)
            return

        for dec in node.decorator_list:
            route_info = self._extract_route_info(dec)
            if not route_info:
                continue

            # Route is sensitive
            if route_info["has_decorator_dep"]:
                continue
            if self._has_auth_decorator(node.decorator_list):
                continue
            if self._has_auth_param(node):
                continue

            # Missing authentication!
            line_no = dec.lineno if hasattr(dec, "lineno") else node.lineno
            method = route_info["method"]
            path = route_info["path"]
            severity = "CRITICAL" if route_info["is_modifying"] else "HIGH"

            hash_str = hashlib.md5(f"{self.file_path}:{line_no}:{method}:{path}".encode("utf-8")).hexdigest()[:8]
            snippet = BaseAuditor.get_code_snippet(self.source_lines, line_no)

            self.findings.append(
                AuditFinding(
                    id=f"AUTH-PY-{hash_str}",
                    auditor_name="AgentAuthAuditor",
                    title=f"Unauthenticated Sensitive Agent Endpoint: {method} {path}",
                    severity=severity,
                    category="Missing Authentication & Authorization in Agent Endpoints (OWASP ASI-08 / CWE-862, CWE-863)",
                    file_path=self.file_path,
                    line_number=line_no,
                    code_snippet=snippet,
                    details=(
                        f"Sensitive Agent endpoint '{method} {path}' defined without authentication dependency "
                        "(e.g. Depends(get_current_user)) or auth decorator. Unauthenticated external actors can invoke "
                        f"agent executions, register malicious tools, or dump workflows without credentials "
                        "(similar to Flowise CVE-2024-8181 and Dify CVE-2025-63387)."
                    ),
                    remediation=(
                        f"Enforce authentication on '{path}'. Add `Depends(verify_api_key)` to function parameters "
                        f"or attach `dependencies=[Depends(get_current_user)]` to route decorator."
                    ),
                    is_reachable=True,
                )
            )

        self.generic_visit(node)


class AgentAuthAuditor(BaseAuditor):
    """Audits Agent Web endpoints and API routes for missing authentication and authorization middleware (OWASP ASI-08 / CWE-862, CWE-863)."""

    name: str = "AgentAuthAuditor"
    code: str = "auth"
    description: str = "Audits Agent Web endpoints and API routes for missing authentication and authorization middleware (OWASP ASI-08 / CWE-862, CWE-863)."
    category: str = "Missing Authentication & Authorization in Agent Endpoints (OWASP ASI-08 / CWE-862, CWE-863)"

    def audit(
        self,
        target_path: Optional[Path] = None,
        scan_env: bool = False,
        enable_reachability: bool = True,
        min_severity: Optional[str] = None,
        context: Optional[Dict[str, Any]] = None,
    ) -> List[AuditFinding]:
        """Scan codebase (Python backend & TypeScript/Express routes) for unauthenticated agent endpoints."""
        if not target_path or not target_path.exists():
            return []

        all_findings: List[AuditFinding] = []
        severity_rank = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
        min_rank = severity_rank.get(min_severity.upper(), 1) if min_severity else 1

        # 1. Scan Python files via AST (FastAPI / Starlette / Flask)
        py_files = self.find_python_files(target_path)
        for py_file in py_files:
            try:
                content = py_file.read_text(encoding="utf-8", errors="ignore")
                source_lines = content.splitlines()
                tree = ast.parse(content, filename=str(py_file))
                visitor = AgentAuthASTVisitor(
                    file_path=str(py_file),
                    source_lines=source_lines,
                    file_content=content,
                )
                visitor.visit(tree)

                for f in visitor.findings:
                    if severity_rank.get(f.severity.upper(), 1) >= min_rank:
                        all_findings.append(f)
            except Exception:
                continue

        # 2. Scan TypeScript / JavaScript files via TSCodeAnalyzer (Express / Fastify)
        try:
            from ..ts_analyzer import TSCodeAnalyzer

            ts_findings = TSCodeAnalyzer.audit_agent_auth(target_path)
            for f in ts_findings:
                if severity_rank.get(f.severity.upper(), 1) >= min_rank:
                    all_findings.append(f)
        except Exception:
            pass

        return all_findings
