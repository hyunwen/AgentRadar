"""Base classes and data structures for AgentRadar modular auditors."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional


@dataclass
class AuditFinding:
    """Unified representation of a security finding discovered by an auditor."""

    id: str
    auditor_name: str
    title: str
    severity: str  # 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'
    category: str
    file_path: str
    line_number: int
    code_snippet: str
    details: str
    remediation: str
    is_reachable: bool = True
    cve_id: Optional[str] = None
    package_name: Optional[str] = None
    installed_version: Optional[str] = None
    llm_verdict: Optional[str] = None  # 'VULNERABLE', 'FALSE_POSITIVE', 'HARDENED'
    llm_analysis: Optional[str] = None  # Deep exploitation hypothesis
    llm_remediation: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        """Convert finding to JSON-serializable dictionary."""
        return asdict(self)


class BaseAuditor(ABC):
    """Abstract base class for domain-specific security auditors."""

    name: str = "BaseAuditor"
    code: str = "base"
    description: str = "Base auditor definition"
    category: str = "General"

    @abstractmethod
    def audit(
        self,
        target_path: Optional[Path] = None,
        scan_env: bool = False,
        enable_reachability: bool = True,
        min_severity: Optional[str] = None,
        context: Optional[Dict[str, Any]] = None,
    ) -> List[AuditFinding]:
        """Run audit against the target path and return findings."""
        pass

    @staticmethod
    def find_python_files(target_path: Optional[Path]) -> List[Path]:
        """Discover Python files within target directory, filtering out venvs and cache dirs."""
        if not target_path or not target_path.exists():
            return []

        if target_path.is_file():
            return [target_path] if target_path.name.endswith(".py") else []

        py_files: List[Path] = []
        for p in target_path.rglob("*.py"):
            path_str = p.as_posix().lower()
            if any(
                x in path_str
                for x in [
                    "/.venv/",
                    "/venv/",
                    "/env/",
                    "/.git/",
                    "/__pycache__/",
                    "/node_modules/",
                    "/build/",
                    "/dist/",
                    "/.tox/",
                ]
            ):
                continue
            py_files.append(p)
        return py_files

    @staticmethod
    def get_code_snippet(source_lines: List[str], line_no: int, context_lines: int = 2) -> str:
        """Extract formatted code slice around target line with line numbers and pointer."""
        start = max(0, line_no - 1 - context_lines)
        end = min(len(source_lines), line_no + context_lines)
        snippet_lines = []
        for i in range(start, end):
            prefix = " > " if (i + 1) == line_no else "   "
            snippet_lines.append(f"{i + 1:4d}{prefix}{source_lines[i]}")
        return "\n".join(snippet_lines)

