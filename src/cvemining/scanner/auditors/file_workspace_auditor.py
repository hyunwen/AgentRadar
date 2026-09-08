"""File Workspace & Path Traversal Security Auditor (OWASP ASI-03 / CWE-22)."""

from __future__ import annotations

import ast
import hashlib
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from .base import AuditFinding, BaseAuditor


class FileWorkspaceASTVisitor(ast.NodeVisitor):
    """AST Visitor detecting unrestricted file read/write/delete operations in Agent tools without workspace sandboxing."""

    PATH_GUARD_PATTERNS = {
        "is_relative_to",
        "commonpath",
        "secure_filename",
        "validate_path",
        "is_safe_path",
        "safe_path",
        "is_valid_path",
        "check_path",
        "allowed_dirs",
        "allowed_paths",
        "workspace_dir",
        "workspacedir",
    }

    OS_WRITE_SINKS = {
        "os.remove",
        "os.unlink",
        "os.rmdir",
        "os.mkdir",
        "os.makedirs",
        "os.rename",
        "os.replace",
        "shutil.rmtree",
        "shutil.copy",
        "shutil.copy2",
        "shutil.copyfile",
        "shutil.move",
    }

    PATH_WRITE_METHODS = {"write_text", "write_bytes"}
    PATH_READ_METHODS = {"read_text", "read_bytes"}

    SEND_FILE_SINKS = {
        "send_file",
        "flask.send_file",
        "FileResponse",
        "fastapi.responses.FileResponse",
        "starlette.responses.FileResponse",
    }

    def __init__(self, file_path: str, source_lines: List[str], file_content: str):
        self.file_path = file_path
        self.source_lines = source_lines
        self.file_content = file_content.lower()
        self.findings: List[AuditFinding] = []

        # Check if file has overall path safeguards
        self.file_has_path_guards = any(guard in self.file_content for guard in self.PATH_GUARD_PATTERNS)

        self.in_tool_class: bool = False
        self.current_function_name: Optional[str] = None
        self.current_function_params: Set[str] = set()
        self.is_current_func_tool: bool = False
        self.func_has_path_guard: bool = False

    def _is_tool_decorator(self, decorator: ast.expr) -> bool:
        if isinstance(decorator, ast.Name):
            return decorator.id.lower() == "tool"
        elif isinstance(decorator, ast.Call):
            if isinstance(decorator.func, ast.Name):
                return decorator.func.id.lower() == "tool"
            elif isinstance(decorator.func, ast.Attribute):
                return decorator.func.attr.lower() == "tool"
        elif isinstance(decorator, ast.Attribute):
            return decorator.attr.lower() == "tool"
        return False

    def _is_base_tool_class(self, node: ast.ClassDef) -> bool:
        for base in node.bases:
            if isinstance(base, ast.Name) and "basetool" in base.id.lower():
                return True
            elif isinstance(base, ast.Attribute) and "basetool" in base.attr.lower():
                return True
        return False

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
        prev_has_guard = self.func_has_path_guard

        has_tool_dec = any(self._is_tool_decorator(dec) for dec in node.decorator_list)
        is_tool = has_tool_dec or self.in_tool_class

        params = {arg.arg for arg in node.args.args if arg.arg not in ("self", "cls")}
        has_path_param = any(
            any(k in p.lower() for k in ["path", "file", "dest", "dir", "target", "source", "doc"])
            for p in params
        )

        is_file_tool_context = is_tool or has_path_param or any(
            k in node.name.lower() for k in ["file", "path", "read", "write", "workspace", "save", "delete"]
        )

        self.current_function_name = node.name
        self.is_current_func_tool = is_file_tool_context
        self.current_function_params = params

        # Inspect function body for path guards (e.g. is_relative_to, commonpath, startswith)
        func_source = ""
        try:
            func_source = "\n".join(self.source_lines[node.lineno - 1 : node.end_lineno]).lower()
        except Exception:
            pass
        self.func_has_path_guard = any(guard in func_source for guard in self.PATH_GUARD_PATTERNS)

        self.generic_visit(node)

        self.current_function_name = prev_func_name
        self.current_function_params = prev_params
        self.is_current_func_tool = prev_is_tool
        self.func_has_path_guard = prev_has_guard

    def visit_Call(self, node: ast.Call) -> None:
        if not self.is_current_func_tool or self.func_has_path_guard or self.file_has_path_guards:
            self.generic_visit(node)
            return

        call_name = self._resolve_call_name(node)
        simple_name = call_name.split(".")[-1]
        category = "Arbitrary File Operations & Path Traversal (OWASP ASI-03 / CWE-22)"
        line_no = node.lineno

        # 1. Builtin open()
        if simple_name == "open" and (call_name == "open" or call_name.endswith(".open")):
            # Check mode
            mode_val = "r"
            if len(node.args) >= 2 and isinstance(node.args[1], ast.Constant) and isinstance(node.args[1].value, str):
                mode_val = node.args[1].value.lower()
            else:
                for kw in node.keywords:
                    if kw.arg == "mode" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                        mode_val = kw.value.value.lower()

            is_write = any(ch in mode_val for ch in ["w", "a", "x", "+"])
            severity = "CRITICAL" if is_write else "HIGH"
            op_desc = "write" if is_write else "read"
            title = f"Arbitrary File {op_desc.capitalize()} via open() in Agent Tool"

            hash_str = hashlib.md5(f"{self.file_path}:{line_no}:open_{mode_val}".encode("utf-8")).hexdigest()[:8]
            snippet = BaseAuditor.get_code_snippet(self.source_lines, line_no)

            details = (
                f"File {op_desc} sink 'open(..., mode='{mode_val}')' invoked inside Agent tool '{self.current_function_name}' "
                "without workspace path boundary validation. Untrusted prompt input or parameter manipulation can trigger "
                f"path traversal ('../../') allowing {'arbitrary file overwrite on the host (similar to CVE-2025-61913, CVE-2026-25592)' if is_write else 'sensitive file read (similar to LangChain CVE-2024-7774)'}."
            )
            remediation = (
                "Enforce workspace path confinement. Ensure target path is verified with "
                "`Path(filepath).resolve().is_relative_to(WORKSPACE_DIR)` or `os.path.commonpath([resolved, workspace]) == workspace`."
            )

            self.findings.append(
                AuditFinding(
                    id=f"FILE-PY-{hash_str}",
                    auditor_name="FileWorkspaceAuditor",
                    title=title,
                    severity=severity,
                    category=category,
                    file_path=self.file_path,
                    line_number=line_no,
                    code_snippet=snippet,
                    details=details,
                    remediation=remediation,
                    is_reachable=True,
                )
            )

        # 2. Path write methods (write_text, write_bytes)
        elif simple_name in self.PATH_WRITE_METHODS:
            hash_str = hashlib.md5(f"{self.file_path}:{line_no}:{simple_name}".encode("utf-8")).hexdigest()[:8]
            snippet = BaseAuditor.get_code_snippet(self.source_lines, line_no)

            self.findings.append(
                AuditFinding(
                    id=f"FILE-PY-{hash_str}",
                    auditor_name="FileWorkspaceAuditor",
                    title=f"Arbitrary File Write via Path.{simple_name}() in Agent Tool",
                    severity="CRITICAL",
                    category=category,
                    file_path=self.file_path,
                    line_number=line_no,
                    code_snippet=snippet,
                    details=(
                        f"Filesystem write sink 'Path.{simple_name}()' invoked inside Agent tool '{self.current_function_name}' "
                        "without directory sandboxing. Attackers can provide relative directory traversal sequences to overwrite "
                        "host configurations, scripts, or SSH keys (similar to Semantic Kernel CVE-2026-25592)."
                    ),
                    remediation=(
                        "Validate target path with `Path(filepath).resolve().is_relative_to(WORKSPACE_DIR)` "
                        "before calling file write methods."
                    ),
                    is_reachable=True,
                )
            )

        # 3. Path read methods (read_text, read_bytes)
        elif simple_name in self.PATH_READ_METHODS:
            hash_str = hashlib.md5(f"{self.file_path}:{line_no}:{simple_name}".encode("utf-8")).hexdigest()[:8]
            snippet = BaseAuditor.get_code_snippet(self.source_lines, line_no)

            self.findings.append(
                AuditFinding(
                    id=f"FILE-PY-{hash_str}",
                    auditor_name="FileWorkspaceAuditor",
                    title=f"Arbitrary File Read via Path.{simple_name}() in Agent Tool",
                    severity="HIGH",
                    category=category,
                    file_path=self.file_path,
                    line_number=line_no,
                    code_snippet=snippet,
                    details=(
                        f"Filesystem read sink 'Path.{simple_name}()' invoked inside Agent tool '{self.current_function_name}' "
                        "without workspace directory confinement. Adversarial prompt parameters can traverse directories ('../../') "
                        "to read arbitrary system or application files (similar to LangChain CVE-2024-7774)."
                    ),
                    remediation=(
                        "Enforce workspace path confinement. Ensure target path is verified with "
                        "`Path(filepath).resolve().is_relative_to(WORKSPACE_DIR)`."
                    ),
                    is_reachable=True,
                )
            )

        # 4. OS / Shutil file modification / deletion sinks
        elif call_name in self.OS_WRITE_SINKS or any(call_name.endswith(f".{s}") for s in self.OS_WRITE_SINKS):
            hash_str = hashlib.md5(f"{self.file_path}:{line_no}:{call_name}".encode("utf-8")).hexdigest()[:8]
            snippet = BaseAuditor.get_code_snippet(self.source_lines, line_no)

            self.findings.append(
                AuditFinding(
                    id=f"FILE-PY-{hash_str}",
                    auditor_name="FileWorkspaceAuditor",
                    title=f"Unsandboxed File Modification/Deletion: {call_name}",
                    severity="CRITICAL",
                    category=category,
                    file_path=self.file_path,
                    line_number=line_no,
                    code_snippet=snippet,
                    details=(
                        f"Destructive file operation '{call_name}' invoked inside Agent tool '{self.current_function_name}' "
                        "without workspace path isolation. Arbitrary path input can lead to critical host data loss or system file overwrite."
                    ),
                    remediation="Verify target path is strictly contained within designated workspace directory before removal or relocation.",
                    is_reachable=True,
                )
            )

        # 5. send_file / FileResponse
        elif simple_name in self.SEND_FILE_SINKS or call_name in self.SEND_FILE_SINKS:
            hash_str = hashlib.md5(f"{self.file_path}:{line_no}:{simple_name}".encode("utf-8")).hexdigest()[:8]
            snippet = BaseAuditor.get_code_snippet(self.source_lines, line_no)

            self.findings.append(
                AuditFinding(
                    id=f"FILE-PY-{hash_str}",
                    auditor_name="FileWorkspaceAuditor",
                    title=f"Unrestricted File Send / Path Traversal: {simple_name}",
                    severity="HIGH",
                    category=category,
                    file_path=self.file_path,
                    line_number=line_no,
                    code_snippet=snippet,
                    details=f"File download/send sink '{simple_name}' called in Agent route without strict path containment.",
                    remediation="Verify file path with Path(filepath).resolve().is_relative_to(ALLOWED_DIR) or use flask.send_from_directory().",
                    is_reachable=True,
                )
            )

        self.generic_visit(node)


class FileWorkspaceAuditor(BaseAuditor):
    """Audits Agent tools and file handlers for Path Traversal (OWASP ASI-03 / CWE-22) and missing workspace sandboxing."""

    name: str = "FileWorkspaceAuditor"
    code: str = "file"
    description: str = "Audits Agent tools and file handlers for Path Traversal (OWASP ASI-03 / CWE-22) and missing workspace sandboxing."
    category: str = "Arbitrary File Operations & Path Traversal (OWASP ASI-03 / CWE-22)"

    def audit(
        self,
        target_path: Optional[Path] = None,
        scan_env: bool = False,
        enable_reachability: bool = True,
        min_severity: Optional[str] = None,
        context: Optional[Dict[str, Any]] = None,
    ) -> List[AuditFinding]:
        """Scan Python backend and TypeScript frontend/backend files in target_path for file workspace vulnerabilities."""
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
                visitor = FileWorkspaceASTVisitor(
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

        # 2. Scan TypeScript / JavaScript files
        try:
            from ..ts_analyzer import TSCodeAnalyzer

            ts_findings = TSCodeAnalyzer.audit_file_workspace(target_path)
            for finding in ts_findings:
                if severity_rank.get(finding.severity.upper(), 1) >= min_rank:
                    all_findings.append(finding)
        except Exception:
            pass

        return all_findings
