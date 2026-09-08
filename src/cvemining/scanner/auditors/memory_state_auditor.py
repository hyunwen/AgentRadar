"""Insecure Memory, State Deserialization & Injection Auditor (OWASP ASI-06)."""

from __future__ import annotations

import ast
import hashlib
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from .base import AuditFinding, BaseAuditor


class MemoryStateASTVisitor(ast.NodeVisitor):
    """AST Visitor detecting unsafe deserialization (pickle, yaml) and raw SQL concatenation in memory/state."""

    UNSAFE_DESERIALIZERS = {
        "pickle.loads": "pickle.loads (Arbitrary Code Execution upon deserialization)",
        "pickle.load": "pickle.load (Arbitrary Code Execution upon deserialization)",
        "_pickle.loads": "_pickle.loads (Arbitrary Code Execution upon deserialization)",
        "_pickle.load": "_pickle.load (Arbitrary Code Execution upon deserialization)",
        "marshal.loads": "marshal.loads (Unsafe marshal deserialization)",
        "marshal.load": "marshal.load (Unsafe marshal deserialization)",
        "shelve.open": "shelve.open (Pickle-backed persistent storage)",
    }

    SQL_EXECUTE_METHODS = {"execute", "executemany"}
    SQL_KEYWORDS = {"select", "insert", "update", "delete", "from", "where", "drop", "table"}

    def __init__(self, file_path: str, source_lines: List[str]):
        self.file_path = file_path
        self.source_lines = source_lines
        self.findings: List[AuditFinding] = []
        self.assigned_sql_vars: Dict[str, str] = {}


    def visit_Assign(self, node: ast.Assign) -> None:
        """Track variables holding dynamic SQL query strings."""
        if node.value:
            concat_type = self._is_sql_concatenation(node.value)
            if concat_type:
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        self.assigned_sql_vars[target.id] = concat_type
        self.generic_visit(node)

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

    def _is_unsafe_yaml_load(self, node: ast.Call) -> bool:
        """Check if call is yaml.load without SafeLoader or yaml.unsafe_load."""
        call_name = self._get_call_fullname(node)
        if call_name in ("yaml.unsafe_load",):
            return True
        if call_name == "yaml.load":
            for kw in node.keywords:
                if kw.arg == "Loader":
                    if isinstance(kw.value, (ast.Name, ast.Attribute)):
                        loader_name = getattr(kw.value, "attr", getattr(kw.value, "id", ""))
                        if "safeloader" in loader_name.lower() or "csaferloader" in loader_name.lower():
                            return False
                        return True
            # yaml.load without Loader kwarg or with default Loader
            return True
        return False

    def _is_sql_concatenation(self, arg_node: ast.AST) -> Optional[str]:
        """Detect if arg_node is an f-string, %-format, or + string concatenation containing SQL keywords."""
        # 1. f-string (JoinedStr)
        if isinstance(arg_node, ast.JoinedStr):
            text_parts = []
            for part in arg_node.values:
                if isinstance(part, ast.Constant) and isinstance(part.value, str):
                    text_parts.append(part.value.lower())
            combined = " ".join(text_parts)
            if any(kw in combined for kw in self.SQL_KEYWORDS):
                return "f-string SQL interpolation"

        # 2. % formatting (BinOp Mod)
        if isinstance(arg_node, ast.BinOp) and isinstance(arg_node.op, ast.Mod):
            if isinstance(arg_node.left, ast.Constant) and isinstance(arg_node.left.value, str):
                val_lower = arg_node.left.value.lower()
                if any(kw in val_lower for kw in self.SQL_KEYWORDS):
                    return "%-operator SQL formatting"

        # 3. String concatenation (BinOp Add)
        if isinstance(arg_node, ast.BinOp) and isinstance(arg_node.op, ast.Add):
            for leaf in ast.walk(arg_node):
                if isinstance(leaf, ast.Constant) and isinstance(leaf.value, str):
                    val_lower = leaf.value.lower()
                    if any(kw in val_lower for kw in self.SQL_KEYWORDS):
                        return "+ operator SQL concatenation"

        # 4. str.format()
        if isinstance(arg_node, ast.Call) and isinstance(arg_node.func, ast.Attribute):
            if arg_node.func.attr == "format":
                if isinstance(arg_node.func.value, ast.Constant) and isinstance(arg_node.func.value.value, str):
                    val_lower = arg_node.func.value.value.lower()
                    if any(kw in val_lower for kw in self.SQL_KEYWORDS):
                        return "str.format() SQL injection"

        return None

    def visit_Call(self, node: ast.Call) -> None:
        call_name = self._get_call_fullname(node)

        # 1. Check unsafe deserializers
        matched_deserializer = None
        for deser_key, deser_desc in self.UNSAFE_DESERIALIZERS.items():
            if call_name == deser_key or call_name.endswith(f".{deser_key}"):
                matched_deserializer = (deser_key, deser_desc)
                break

        if matched_deserializer:
            key, desc = matched_deserializer
            hash_str = hashlib.md5(
                f"{self.file_path}:{node.lineno}:{key}".encode("utf-8")
            ).hexdigest()[:8]

            snippet = BaseAuditor.get_code_snippet(self.source_lines, node.lineno)

            details = (
                f"Unsafe deserialization sink '{key}' ({desc}) detected in Agent code/memory storage. "
                "Deserializing untrusted session state or conversation memories via pickle allows arbitrary "
                "remote code execution (RCE) via standard __reduce__ payloads."
            )

            remediation = (
                "Replace pickle/shelve serialization with safe, structured formats such as JSON, "
                "Protocol Buffers, or Pydantic models with schema validation."
            )

            self.findings.append(
                AuditFinding(
                    id=f"MEM-{hash_str}",
                    auditor_name="MemoryStateAuditor",
                    title=f"Insecure Deserialization in State/Memory: {key}",
                    severity="CRITICAL",
                    category="Memory & State Deserialization / Injection",
                    file_path=self.file_path,
                    line_number=node.lineno,
                    code_snippet=snippet,
                    details=details,
                    remediation=remediation,
                    is_reachable=True,
                )
            )

        # 2. Check unsafe yaml.load
        elif self._is_unsafe_yaml_load(node):
            hash_str = hashlib.md5(
                f"{self.file_path}:{node.lineno}:yaml.load".encode("utf-8")
            ).hexdigest()[:8]

            snippet = BaseAuditor.get_code_snippet(self.source_lines, node.lineno)

            details = (
                "Unsafe YAML deserialization via `yaml.load` detected without SafeLoader. "
                "Custom tags (e.g. !!python/object/apply) in agent prompts or state files can trigger code execution."
            )

            remediation = "Always use `yaml.safe_load()` instead of `yaml.load()` for parsing configuration or memories."

            self.findings.append(
                AuditFinding(
                    id=f"MEM-{hash_str}",
                    auditor_name="MemoryStateAuditor",
                    title="Insecure YAML Deserialization (yaml.load without SafeLoader)",
                    severity="HIGH",
                    category="Memory & State Deserialization / Injection",
                    file_path=self.file_path,
                    line_number=node.lineno,
                    code_snippet=snippet,
                    details=details,
                    remediation=remediation,
                    is_reachable=True,
                )
            )

        # 3. Check SQL String Concatenation in persistence
        elif isinstance(node.func, ast.Attribute) and node.func.attr in self.SQL_EXECUTE_METHODS:
            if node.args:
                concat_type = self._is_sql_concatenation(node.args[0])
                if not concat_type and isinstance(node.args[0], ast.Name):
                    var_name = node.args[0].id
                    concat_type = self.assigned_sql_vars.get(var_name)
                if concat_type:
                    hash_str = hashlib.md5(
                        f"{self.file_path}:{node.lineno}:sql".encode("utf-8")
                    ).hexdigest()[:8]

                    snippet = BaseAuditor.get_code_snippet(self.source_lines, node.lineno)

                    details = (
                        f"Database execution using {concat_type} detected. Direct string interpolation in SQL queries "
                        "for session memory or message history allows SQL Injection, potentially leaking memory or "
                        "tampering with agent behavior."
                    )

                    remediation = (
                        "Use parameterized queries (e.g., `cursor.execute('SELECT * FROM memory WHERE id = %s', (id,))`) "
                        "or an ORM rather than dynamic string formatting."
                    )

                    self.findings.append(
                        AuditFinding(
                            id=f"MEM-{hash_str}",
                            auditor_name="MemoryStateAuditor",
                            title=f"SQL Injection via {concat_type} in Persistence",
                            severity="HIGH",
                            category="Memory & State Deserialization / Injection",
                            file_path=self.file_path,
                            line_number=node.lineno,
                            code_snippet=snippet,
                            details=details,
                            remediation=remediation,
                            is_reachable=True,
                        )
                    )


        self.generic_visit(node)


class MemoryStateAuditor(BaseAuditor):
    """Audits Agent memory, session persistence, and state storage for unsafe deserialization or SQL injection."""

    name: str = "MemoryStateAuditor"
    code: str = "memory"
    description: str = "Audits Agent memory, session persistence, and state storage for unsafe deserialization or SQL injection."
    category: str = "Insecure Memory / State Deserialization & Injection (OWASP ASI-06)"

    def audit(
        self,
        target_path: Optional[Path] = None,
        scan_env: bool = False,
        enable_reachability: bool = True,
        min_severity: Optional[str] = None,
        context: Optional[Dict[str, Any]] = None,
    ) -> List[AuditFinding]:
        """Scan Python files in target_path for insecure memory/state persistence."""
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
                visitor = MemoryStateASTVisitor(file_path=str(py_file), source_lines=source_lines)
                visitor.visit(tree)

                for finding in visitor.findings:
                    if severity_rank.get(finding.severity.upper(), 1) >= min_rank:
                        all_findings.append(finding)
            except Exception:
                continue

        # 2. Audit TypeScript and JavaScript files
        try:
            from ..ts_analyzer import TSCodeAnalyzer
            ts_findings = TSCodeAnalyzer.audit_memory_state(target_path)
            for finding in ts_findings:
                if severity_rank.get(finding.severity.upper(), 1) >= min_rank:
                    all_findings.append(finding)
        except Exception:
            pass

        return all_findings

