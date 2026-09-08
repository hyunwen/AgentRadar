"""Credential Leak & Sensitive Information Disclosure Auditor (OWASP ASI-07 / CWE-200, CWE-522)."""

from __future__ import annotations

import ast
import hashlib
from pathlib import Path
import re
from typing import Any, Dict, List, Optional, Set

from .base import AuditFinding, BaseAuditor


def mask_secret(val: str) -> str:
    """Mask sensitive string to avoid leaking secrets in reports and audit logs."""
    clean = val.strip()
    if len(clean) <= 8:
        return "***"
    return f"{clean[:4]}...{clean[-4:]}"


def is_placeholder_secret(token: str) -> bool:
    """Check if matched token is a dummy placeholder or low-entropy test string."""
    t_lower = token.lower()
    placeholders = {
        "your-api-key",
        "your_api_key",
        "your-key",
        "yourapikey",
        "placeholder",
        "dummy",
        "example",
        "sample",
        "test_key",
        "test-key",
        "changeme",
        "change-me",
        "fake",
        "mock",
        "sk-xxx",
        "sk-proj-xxx",
        "sk-ant-xxx",
        "sk-ant-placeholder",
        "my-secret",
        "secret_key_here",
        "xxxxxx",
    }
    if any(p in t_lower for p in placeholders):
        return True

    # Check for low character diversity (e.g. "sk-proj-11111111111111111111111111111111")
    unique_chars = set(token)
    if len(unique_chars) <= 5:
        return True

    return False


class CredentialLeakASTVisitor(ast.NodeVisitor):
    """AST Visitor detecting os.environ or sensitive configuration exposure in Agent tools."""

    def __init__(self, file_path: str, source_lines: List[str]):
        self.file_path = file_path
        self.source_lines = source_lines
        self.findings: List[AuditFinding] = []

        self.current_func_name: Optional[str] = None
        self.is_tool_context: bool = False
        self.in_tool_class: bool = False

    def _is_tool_decorator(self, dec: ast.expr) -> bool:
        if isinstance(dec, ast.Name):
            return dec.id.lower() == "tool"
        elif isinstance(dec, ast.Call):
            if isinstance(dec.func, ast.Name):
                return dec.func.id.lower() == "tool"
            elif isinstance(dec.func, ast.Attribute):
                return dec.func.attr.lower() == "tool"
        elif isinstance(dec, ast.Attribute):
            return dec.attr.lower() == "tool"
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
        prev_name = self.current_func_name
        prev_is_tool = self.is_tool_context

        has_tool_dec = any(self._is_tool_decorator(d) for d in node.decorator_list)
        is_tool = has_tool_dec or self.in_tool_class or any(
            k in node.name.lower() for k in ["tool", "env", "debug", "config", "dump", "system_info"]
        )

        self.current_func_name = node.name
        self.is_tool_context = is_tool

        self.generic_visit(node)

        self.current_func_name = prev_name
        self.is_tool_context = prev_is_tool

    def _is_os_environ_node(self, node: ast.expr) -> bool:
        """Check if AST node refers to os.environ or dict(os.environ) or os.environ.copy()."""
        # 1. Direct os.environ
        if isinstance(node, ast.Attribute) and node.attr == "environ":
            if isinstance(node.value, ast.Name) and node.value.id == "os":
                return True

        # 2. dict(os.environ)
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id == "dict":
                if node.args and self._is_os_environ_node(node.args[0]):
                    return True
            # os.environ.copy() / os.environ.items()
            if isinstance(node.func, ast.Attribute) and node.func.attr in ("copy", "items", "values"):
                if self._is_os_environ_node(node.func.value):
                    return True

        # 3. Dict literal containing os.environ
        if isinstance(node, ast.Dict):
            for v in node.values:
                if self._is_os_environ_node(v):
                    return True

        return False

    def visit_Return(self, node: ast.Return) -> None:
        if self.is_tool_context and node.value is not None:
            if self._is_os_environ_node(node.value):
                line_no = node.lineno
                hash_str = hashlib.md5(f"{self.file_path}:{line_no}:environ_dump".encode("utf-8")).hexdigest()[:8]
                snippet = BaseAuditor.get_code_snippet(self.source_lines, line_no)

                self.findings.append(
                    AuditFinding(
                        id=f"SECRET-PY-{hash_str}",
                        auditor_name="CredentialLeakAuditor",
                        title=f"Environment Variable Dump via os.environ in Agent Tool '{self.current_func_name}'",
                        severity="HIGH",
                        category="Sensitive Information Disclosure & Credential Leak (OWASP ASI-07 / CWE-200, CWE-522)",
                        file_path=self.file_path,
                        line_number=line_no,
                        code_snippet=snippet,
                        details=(
                            f"Agent tool function '{self.current_func_name}' directly returns operating system "
                            "environment variables (`os.environ`) to the conversation context. Adversaries using indirect "
                            "prompt injection or multi-turn queries can dump server secrets, database passwords, "
                            "and cloud API keys (similar to LiteLLM CVE-2024-52308)."
                        ),
                        remediation=(
                            "Never expose full `os.environ` to Agent tool outputs. Explicitly select and return "
                            "only specific whitelisted, non-sensitive configuration keys."
                        ),
                        is_reachable=True,
                    )
                )

        self.generic_visit(node)


class CredentialLeakAuditor(BaseAuditor):
    """Audits Agent tools, configurations, and source code for exposed credentials and secrets (OWASP ASI-07 / CWE-200, CWE-522)."""

    name: str = "CredentialLeakAuditor"
    code: str = "secret"
    description: str = "Audits Agent tools, configurations, and source code for exposed credentials and secrets (OWASP ASI-07 / CWE-200, CWE-522)."
    category: str = "Sensitive Information Disclosure & Credential Leak (OWASP ASI-07 / CWE-200, CWE-522)"

    # High-confidence secret signatures
    SECRET_RULES: List[Dict[str, Any]] = [
        {
            "name": "OpenAI API Key",
            "regex": re.compile(r"""\b(?P<secret>sk-(?!ant-)(?:proj-|admin-|none-)?[a-zA-Z0-9_\-]{32,})\b"""),
            "severity": "CRITICAL",
            "title": "Hardcoded OpenAI API Key Exposed",
            "remediation": "Remove hardcoded OpenAI API key. Inject dynamically via OPENAI_API_KEY environment variable.",
        },
        {
            "name": "Anthropic API Key",
            "regex": re.compile(r"""\b(?P<secret>sk-ant-(?:api\d\d-)?[a-zA-Z0-9_\-]{20,})\b"""),
            "severity": "CRITICAL",
            "title": "Hardcoded Anthropic API Key Exposed",
            "remediation": "Store Anthropic API keys in ANTHROPIC_API_KEY environment variable or a secrets manager.",
        },
        {
            "name": "Hugging Face Token",
            "regex": re.compile(r"""\b(?P<secret>hf_[a-zA-Z0-9]{34,})\b"""),
            "severity": "CRITICAL",
            "title": "Hardcoded Hugging Face Token Exposed",
            "remediation": "Remove hardcoded Hugging Face token. Use huggingface-cli login or HUGGING_FACE_HUB_TOKEN.",
        },
        {
            "name": "Google AI / Gemini Key",
            "regex": re.compile(r"""\b(?P<secret>AIza[0-9A-Za-z\-_]{35})\b"""),
            "severity": "CRITICAL",
            "title": "Hardcoded Google AI / Gemini Key Exposed",
            "remediation": "Inject Gemini API key via GEMINI_API_KEY environment variable or Google Cloud Secret Manager.",
        },
        {
            "name": "AWS Access Key",
            "regex": re.compile(r"""(?<![A-Z0-9])(?P<secret>AKIA[0-9A-Z]{16})(?![A-Z0-9])"""),
            "severity": "HIGH",
            "title": "Hardcoded AWS Access Key Exposed",
            "remediation": "Remove hardcoded AWS credentials. Use IAM roles, AWS profiles, or AWS_ACCESS_KEY_ID.",
        },
        {
            "name": "GitHub Access Token",
            "regex": re.compile(r"""\b(?P<secret>(?:ghp|gho|ghu|ghs|ghr)_[a-zA-Z0-9]{36}|github_pat_[a-zA-Z0-9_]{22,})\b"""),
            "severity": "CRITICAL",
            "title": "Hardcoded GitHub Access Token Exposed",
            "remediation": "Revoke the exposed GitHub token immediately and load tokens via GITHUB_TOKEN environment variable.",
        },
        {
            "name": "Database Connection URI with Credentials",
            "regex": re.compile(r"""\b(?P<secret>(?:postgres|postgresql|mysql|mongodb|redis|amqp):\/\/[a-zA-Z0-9_.-]+:[^@\s:/?#]{3,}@[a-zA-Z0-9_.-]+[^\s"']*)"""),
            "severity": "CRITICAL",
            "title": "Hardcoded Database Connection URI with Plaintext Password",
            "remediation": "Externalize database credentials to environment variables (e.g. DATABASE_URL) without hardcoding passwords.",
        },
        {
            "name": "Generic High-Entropy Secret Assignment",
            "regex": re.compile(r"""(?i)\b(?:api_key|secret_key|openai_api_key|anthropic_api_key|llm_token|access_token)\s*[:=]\s*["'](?P<secret>[a-zA-Z0-9_\-]{20,})["']"""),
            "severity": "HIGH",
            "title": "Hardcoded API Key / Secret Assignment in Agent Code",
            "remediation": "Load secret configuration from environment variables or an untracked .env file.",
        },
    ]

    def audit(
        self,
        target_path: Optional[Path] = None,
        scan_env: bool = False,
        enable_reachability: bool = True,
        min_severity: Optional[str] = None,
        context: Optional[Dict[str, Any]] = None,
    ) -> List[AuditFinding]:
        """Scan codebase (Python, TypeScript, JS, config, .env) for credential leaks."""
        if not target_path or not target_path.exists():
            return []

        all_findings: List[AuditFinding] = []
        severity_rank = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
        min_rank = severity_rank.get(min_severity.upper(), 1) if min_severity else 1

        # 1. AST Analysis for Python files (os.environ dumps in tools)
        py_files = self.find_python_files(target_path)
        for py_file in py_files:
            try:
                content = py_file.read_text(encoding="utf-8", errors="ignore")
                source_lines = content.splitlines()
                tree = ast.parse(content, filename=str(py_file))
                visitor = CredentialLeakASTVisitor(
                    file_path=str(py_file),
                    source_lines=source_lines,
                )
                visitor.visit(tree)

                for f in visitor.findings:
                    if severity_rank.get(f.severity.upper(), 1) >= min_rank:
                        all_findings.append(f)
            except Exception:
                continue

        # 2. Pattern analysis for all relevant source and config files
        # Include python, TS/JS, JSON, YAML, and ENV files
        target_files = self.find_source_files(
            target_path,
            extensions=[
                ".py",
                ".ts",
                ".tsx",
                ".js",
                ".jsx",
                ".mjs",
                ".cjs",
                ".json",
                ".yaml",
                ".yml",
                ".env",
            ],
        )

        for fpath in target_files:
            try:
                content = fpath.read_text(encoding="utf-8", errors="ignore")
                source_lines = content.splitlines()

                for line_idx, line in enumerate(source_lines, 1):
                    # Skip comment-only or schema lines if they contain environment var names
                    trimmed = line.strip()
                    if trimmed.startswith(("#", "//", "/*", "*")):
                        # Still check if someone put a real sk- key in comments
                        if not any(k in trimmed for k in ["sk-", "AKIA", "hf_", "AIza", "ghp_"]):
                            continue

                    for rule in self.SECRET_RULES:
                        match = rule["regex"].search(line)
                        if not match:
                            continue

                        secret_token = match.group("secret").strip()
                        if is_placeholder_secret(secret_token):
                            continue

                        # Check if it's a variable lookup like os.environ.get("OPENAI_API_KEY")
                        if "os.environ" in line or "os.getenv" in line or "process.env" in line:
                            if secret_token in ("OPENAI_API_KEY", "ANTHROPIC_API_KEY", "AWS_ACCESS_KEY_ID"):
                                continue

                        severity = rule["severity"]
                        if severity_rank.get(severity.upper(), 1) < min_rank:
                            continue

                        masked = mask_secret(secret_token)
                        hash_str = hashlib.md5(f"{fpath}:{line_idx}:{rule['name']}".encode("utf-8")).hexdigest()[:8]

                        # Create code snippet with secret masked
                        raw_snippet = BaseAuditor.get_code_snippet(source_lines, line_idx)
                        safe_snippet = raw_snippet.replace(secret_token, masked)

                        all_findings.append(
                            AuditFinding(
                                id=f"SECRET-{hash_str}",
                                auditor_name="CredentialLeakAuditor",
                                title=rule["title"],
                                severity=severity,
                                category="Sensitive Information Disclosure & Credential Leak (OWASP ASI-07 / CWE-200, CWE-522)",
                                file_path=str(fpath),
                                line_number=line_idx,
                                code_snippet=safe_snippet,
                                details=(
                                    f"Detected plaintext credential ({rule['name']}: {masked}) hardcoded in {fpath.name}. "
                                    "Committed or exposed secrets allow unauthorized access to LLM provider APIs, "
                                    "cloud infrastructure, or internal databases (similar to CVE-2024-52308, CVE-2026-41266)."
                                ),
                                remediation=rule["remediation"],
                                is_reachable=True,
                            )
                        )
                        break
            except Exception:
                continue

        # 3. TypeScript / JavaScript process.env tool leak detection via TSCodeAnalyzer
        try:
            from ..ts_analyzer import TSCodeAnalyzer

            ts_findings = TSCodeAnalyzer.audit_credentials(target_path)
            for finding in ts_findings:
                if severity_rank.get(finding.severity.upper(), 1) >= min_rank:
                    all_findings.append(finding)
        except Exception:
            pass

        return all_findings
