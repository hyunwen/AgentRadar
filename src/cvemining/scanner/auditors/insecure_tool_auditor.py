"""Insecure Tool and Function Calling Security Auditor (OWASP ASI-02)."""

from __future__ import annotations

import ast
import hashlib
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from .base import AuditFinding, BaseAuditor


class ToolASTVisitor(ast.NodeVisitor):
    """AST Visitor detecting dangerous sinks inside Agent @tool or BaseTool definitions."""

    DANGEROUS_SINKS = {
        "os.system": "Executes shell command directly via os.system",
        "os.popen": "Opens a pipe to or from command via os.popen",
        "subprocess.run": "Spawns subprocess with shell execution",
        "subprocess.Popen": "Spawns asynchronous subprocess with shell execution",
        "subprocess.call": "Executes command via subprocess.call with shell execution",
        "subprocess.check_output": "Executes command and returns output with shell execution",
        "subprocess.check_call": "Executes command via subprocess.check_call with shell execution",
        "eval": "Evaluates arbitrary dynamic Python expressions via eval()",
        "exec": "Executes arbitrary dynamic Python code via exec()",
        "shutil.rmtree": "Recursively deletes directory tree via shutil.rmtree",
    }

    def __init__(self, file_path: str, source_lines: List[str]):
        self.file_path = file_path
        self.source_lines = source_lines
        self.findings: List[AuditFinding] = []

        # Context trackers
        self.in_tool_class: bool = False
        self.current_class_name: Optional[str] = None
        self.current_function_name: Optional[str] = None
        self.current_function_params: Set[str] = set()
        self.is_current_func_tool: bool = False

    def _is_tool_decorator(self, decorator: ast.expr) -> bool:
        """Check if decorator is @tool or @tool(...)."""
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
        """Check if class inherits from BaseTool."""
        for base in node.bases:
            if isinstance(base, ast.Name) and "basetool" in base.id.lower():
                return True
            elif isinstance(base, ast.Attribute) and "basetool" in base.attr.lower():
                return True
        return False

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        """Track entry and exit of BaseTool classes."""
        prev_in_class = self.in_tool_class
        prev_class_name = self.current_class_name

        if self._is_base_tool_class(node):
            self.in_tool_class = True
            self.current_class_name = node.name

        self.generic_visit(node)

        self.in_tool_class = prev_in_class
        self.current_class_name = prev_class_name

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
        """Extract full dotted name from Call node."""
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

    def _has_shell_true(self, node: ast.Call) -> bool:
        """Check if call has shell=True keyword argument."""
        for kw in node.keywords:
            if kw.arg == "shell":
                if isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    return True
                # In older python versions or complex expressions
                if getattr(kw.value, "value", None) is True:
                    return True
        return False

    def _contains_param_reference(self, node: ast.AST) -> Optional[str]:
        """Check if an expression tree references any parameter of current function."""
        for subnode in ast.walk(node):
            if isinstance(subnode, ast.Name) and subnode.id in self.current_function_params:
                return subnode.id
        return None

    def visit_Call(self, node: ast.Call) -> None:
        """Inspect calls for dangerous sinks inside tools."""
        call_name = self._get_call_fullname(node)

        # Normalize call name (e.g. os.system, subprocess.run)
        matching_sink = None
        for sink in self.DANGEROUS_SINKS:
            if call_name == sink or call_name.endswith(f".{sink}"):
                matching_sink = sink
                break

        if matching_sink:
            # For subprocess calls, check if shell=True is set
            is_subprocess = matching_sink.startswith("subprocess.")
            shell_true = self._has_shell_true(node)

            if is_subprocess and not shell_true:
                # subprocess without shell=True is generally safer unless executable is tainted
                pass
            else:
                # This is a dangerous invocation!
                # Check if inside an agent tool or tool file
                is_tool_context = (
                    self.is_current_func_tool
                    or "tool" in Path(self.file_path).stem.lower()
                    or "tools" in Path(self.file_path).parts
                )

                # Check parameter taint
                tainted_param = None
                for arg in node.args:
                    param = self._contains_param_reference(arg)
                    if param:
                        tainted_param = param
                        break
                if not tainted_param:
                    for kw in node.keywords:
                        param = self._contains_param_reference(kw.value)
                        if param:
                            tainted_param = param
                            break

                # Determine severity and risk explanation
                if is_tool_context and tainted_param:
                    severity = "CRITICAL"
                    reason = (
                        f"Agent tool '{self.current_function_name or 'unnamed'}' passes parameter '{tainted_param}' "
                        f"directly to dangerous sink '{matching_sink}'."
                    )
                elif is_tool_context:
                    severity = "HIGH"
                    reason = (
                        f"Agent tool '{self.current_function_name or 'unnamed'}' invokes dangerous sink "
                        f"'{matching_sink}' ({'shell=True' if shell_true else 'dynamic execution'})."
                    )
                elif tainted_param:
                    severity = "HIGH"
                    reason = f"Function '{self.current_function_name or 'unnamed'}' passes input parameter '{tainted_param}' to dangerous sink '{matching_sink}'."
                else:
                    severity = "MEDIUM"
                    reason = f"Call to dangerous sink '{matching_sink}' detected."

                # Only report tool-related findings or high-severity sinks
                if is_tool_context or severity in ("CRITICAL", "HIGH"):
                    hash_str = hashlib.md5(
                        f"{self.file_path}:{node.lineno}:{matching_sink}".encode("utf-8")
                    ).hexdigest()[:8]

                    snippet = BaseAuditor.get_code_snippet(self.source_lines, node.lineno)
                    title = f"Command Injection / Insecure Sink in Tool: {matching_sink}"

                    remediation = (
                        "Do not use shell=True or exec() inside Agent tools. "
                        "Use parameterized execution with subprocess.run(['cmd', arg], shell=False) "
                        "and sanitize input arguments using an allowlist or shlex.quote()."
                    )

                    self.findings.append(
                        AuditFinding(
                            id=f"TOOL-{hash_str}",
                            auditor_name="InsecureToolAuditor",
                            title=title,
                            severity=severity,
                            category="Insecure Tool & Function Calling",
                            file_path=self.file_path,
                            line_number=node.lineno,
                            code_snippet=snippet,
                            details=reason,
                            remediation=remediation,
                            is_reachable=True,
                        )
                    )

        self.generic_visit(node)


class InsecureToolAuditor(BaseAuditor):
    """Audits custom @tool and BaseTool implementations for command injection and unsafe sinks."""

    name: str = "InsecureToolAuditor"
    code: str = "tool"
    description: str = "Audits custom @tool and BaseTool implementations for command injection and dangerous sinks."
    category: str = "Insecure Tool & Function Calling (OWASP ASI-02)"

    def audit(
        self,
        target_path: Optional[Path] = None,
        scan_env: bool = False,
        enable_reachability: bool = True,
        min_severity: Optional[str] = None,
        context: Optional[Dict[str, Any]] = None,
    ) -> List[AuditFinding]:
        """Scan Python files in target_path for insecure tool implementations."""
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
                visitor = ToolASTVisitor(file_path=str(py_file), source_lines=source_lines)
                visitor.visit(tree)

                for finding in visitor.findings:
                    if severity_rank.get(finding.severity.upper(), 1) >= min_rank:
                        all_findings.append(finding)
            except Exception:
                continue

        # 2. Audit TypeScript and JavaScript files
        try:
            from ..ts_analyzer import TSCodeAnalyzer
            ts_findings = TSCodeAnalyzer.audit_insecure_tools(target_path)
            for finding in ts_findings:
                if severity_rank.get(finding.severity.upper(), 1) >= min_rank:
                    all_findings.append(finding)
        except Exception:
            pass

        return all_findings

