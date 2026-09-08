"""Runaway Agent & Uncontrolled Execution Loop Security Auditor (OWASP ASI-09 / CWE-400)."""

from __future__ import annotations

import ast
import hashlib
from pathlib import Path
import re
from typing import Any, Dict, List, Optional, Set

from .base import AuditFinding, BaseAuditor


class RunawayAgentASTVisitor(ast.NodeVisitor):
    """AST Visitor detecting unbounded Agent loops, missing max_iterations, and unconstrained executors."""

    EXECUTOR_CLASSES = {
        "AgentExecutor",
        "create_react_agent",
        "initialize_agent",
        "ReActAgent",
        "OpenAIAgent",
        "FunctionCallingAgent",
    }

    BOUND_KEYWORDS = {
        "max_iterations",
        "max_execution_time",
        "max_steps",
        "iteration_limit",
        "recursion_limit",
        "timeout",
    }

    COUNTER_NAMES = {
        "step",
        "steps",
        "iter",
        "iteration",
        "iterations",
        "count",
        "counter",
        "retry",
        "retries",
        "epoch",
        "limit",
        "max_steps",
        "max_iter",
        "max_iterations",
        "timeout",
    }

    def __init__(self, file_path: str, source_lines: List[str]):
        self.file_path = file_path
        self.source_lines = source_lines
        self.findings: List[AuditFinding] = []

        self.current_function_name: Optional[str] = None
        self.in_agent_context: bool = False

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

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._check_function(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._check_function(node)

    def _check_function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        prev_name = self.current_function_name
        prev_ctx = self.in_agent_context

        name_lower = node.name.lower()
        is_agent_func = any(
            k in name_lower
            for k in ["agent", "runner", "task", "execute", "orchestrat", "loop", "step", "workflow", "run"]
        )

        self.current_function_name = node.name
        self.in_agent_context = is_agent_func or prev_ctx

        self.generic_visit(node)

        self.current_function_name = prev_name
        self.in_agent_context = prev_ctx

    def visit_Call(self, node: ast.Call) -> None:
        call_name = self._resolve_call_name(node)
        simple_name = call_name.split(".")[-1]

        # 1. Check AgentExecutor or ReAct Agent initialization
        if simple_name in self.EXECUTOR_CLASSES or call_name.endswith(".from_agent_and_tools"):
            # Inspect keyword arguments
            has_explicit_bound = False
            for kw in node.keywords:
                if kw.arg in self.BOUND_KEYWORDS:
                    # If explicitly set to None, it is vulnerable
                    if isinstance(kw.value, ast.Constant) and kw.value.value is None:
                        has_explicit_bound = False
                        break
                    has_explicit_bound = True
                    break

            if not has_explicit_bound:
                line_no = node.lineno
                hash_str = hashlib.md5(f"{self.file_path}:{line_no}:{simple_name}_unbounded".encode("utf-8")).hexdigest()[:8]
                snippet = BaseAuditor.get_code_snippet(self.source_lines, line_no)

                self.findings.append(
                    AuditFinding(
                        id=f"LOOP-PY-{hash_str}",
                        auditor_name="RunawayAgentAuditor",
                        title=f"Missing max_iterations/max_execution_time in {simple_name}",
                        severity="HIGH",
                        category="Uncontrolled Execution & Runaway Loops (OWASP ASI-09 / CWE-400)",
                        file_path=self.file_path,
                        line_number=line_no,
                        code_snippet=snippet,
                        details=(
                            f"Agent execution coordinator '{simple_name}' instantiated without step limit (`max_iterations`) "
                            "or execution duration bound (`max_execution_time`). On ambiguous tasks, reasoning loops, "
                            "or adversarial prompt injections, the agent can cycle indefinitely, consuming massive token budgets "
                            "and exhausting host memory/threads."
                        ),
                        remediation=(
                            f"Specify explicit execution boundaries in {simple_name}, e.g. "
                            "`max_iterations=15, max_execution_time=60.0`."
                        ),
                        is_reachable=True,
                    )
                )

        self.generic_visit(node)

    def visit_While(self, node: ast.While) -> None:
        # Check if the while loop is an infinite condition (e.g. while True:)
        is_infinite_test = False
        if isinstance(node.test, ast.Constant) and node.test.value is True:
            is_infinite_test = True

        if is_infinite_test:
            # Check if there is an iteration limit or step count guard inside the loop
            has_break_guard = False
            for child in ast.walk(node):
                if isinstance(child, ast.If):
                    # Check if if-test compares a counter or limit
                    for sub in ast.walk(child.test):
                        if isinstance(sub, ast.Name) and sub.id.lower() in self.COUNTER_NAMES:
                            has_break_guard = True
                            break
                        if isinstance(sub, ast.Compare):
                            has_break_guard = True
                            break
                if has_break_guard:
                    break

            if not has_break_guard:
                # Check if we are in agent context or file has agent keywords
                path_lower = self.file_path.lower()
                is_file_agent = any(k in path_lower for k in ["agent", "runner", "workflow", "loop", "task", "engine"])
                if is_file_agent or self.in_agent_context:
                    line_no = node.lineno
                    hash_str = hashlib.md5(f"{self.file_path}:{line_no}:unbounded_while".encode("utf-8")).hexdigest()[:8]
                    snippet = BaseAuditor.get_code_snippet(self.source_lines, line_no)

                    self.findings.append(
                        AuditFinding(
                            id=f"LOOP-PY-{hash_str}",
                            auditor_name="RunawayAgentAuditor",
                            title="Unbounded Autonomous Agent Execution Loop (while True)",
                            severity="HIGH",
                            category="Uncontrolled Execution & Runaway Loops (OWASP ASI-09 / CWE-400)",
                            file_path=self.file_path,
                            line_number=line_no,
                            code_snippet=snippet,
                            details=(
                                "Autonomous Agent control loop implemented as `while True` without a bounded iteration "
                                "counter, step threshold, or timeout. If tool execution returns error outputs or ambiguous states, "
                                "the loop will run indefinitely leading to resource exhaustion (Denial of Service)."
                            ),
                            remediation=(
                                "Implement a strict iteration counter limit (e.g., `step_count += 1; if step_count > MAX_STEPS: break`) "
                                "or enforce timeout bounds."
                            ),
                            is_reachable=True,
                        )
                    )

        self.generic_visit(node)


class RunawayAgentAuditor(BaseAuditor):
    """Audits Agent loop controllers and executors for runaway execution, missing iteration bounds, and unbounded while loops (OWASP ASI-09 / CWE-400)."""

    name: str = "RunawayAgentAuditor"
    code: str = "loop"
    description: str = "Audits Agent loop controllers and executors for runaway execution, missing iteration bounds, and unbounded while loops (OWASP ASI-09 / CWE-400)."
    category: str = "Uncontrolled Execution & Runaway Loops (OWASP ASI-09 / CWE-400)"

    def audit(
        self,
        target_path: Optional[Path] = None,
        scan_env: bool = False,
        enable_reachability: bool = True,
        min_severity: Optional[str] = None,
        context: Optional[Dict[str, Any]] = None,
    ) -> List[AuditFinding]:
        """Scan codebase (Python backend & TypeScript frontend/engine) for runaway execution risks."""
        if not target_path or not target_path.exists():
            return []

        all_findings: List[AuditFinding] = []
        severity_rank = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
        min_rank = severity_rank.get(min_severity.upper(), 1) if min_severity else 1

        # 1. Scan Python files via AST
        py_files = self.find_python_files(target_path)
        for py_file in py_files:
            try:
                content = py_file.read_text(encoding="utf-8", errors="ignore")
                source_lines = content.splitlines()
                tree = ast.parse(content, filename=str(py_file))
                visitor = RunawayAgentASTVisitor(
                    file_path=str(py_file),
                    source_lines=source_lines,
                )
                visitor.visit(tree)

                for f in visitor.findings:
                    if severity_rank.get(f.severity.upper(), 1) >= min_rank:
                        all_findings.append(f)
            except Exception:
                continue

        # 2. Scan TypeScript / JavaScript files via TSCodeAnalyzer
        try:
            from ..ts_analyzer import TSCodeAnalyzer

            ts_findings = TSCodeAnalyzer.audit_runaway_agent(target_path)
            for f in ts_findings:
                if severity_rank.get(f.severity.upper(), 1) >= min_rank:
                    all_findings.append(f)
        except Exception:
            pass

        return all_findings
