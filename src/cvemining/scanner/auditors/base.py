"""Base classes and data structures for AgentRadar modular auditors."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import asdict, dataclass, field
import fnmatch
from pathlib import Path
from typing import Any, ClassVar, Dict, List, Optional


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
    rag_references: List[str] = field(default_factory=list)  # Historical CVE IDs retrieved via RAG

    def to_dict(self) -> Dict[str, Any]:
        """Convert finding to JSON-serializable dictionary."""
        return asdict(self)



class BaseAuditor(ABC):
    """Abstract base class for domain-specific security auditors."""

    name: str = "BaseAuditor"
    code: str = "base"
    description: str = "Base auditor definition"
    category: str = "General"
    _active_exclude_patterns: ClassVar[List[str]] = []
    _active_scan_root: ClassVar[Optional[Path]] = None

    @classmethod
    def load_ignore_patterns(cls, target_path: Optional[Path], extra_patterns: Optional[List[str]] = None) -> List[str]:
        """Load glob patterns from .agentradarignore (if present) plus CLI --exclude patterns."""
        patterns: List[str] = []
        if target_path and target_path.exists():
            root = target_path if target_path.is_dir() else target_path.parent
            ignore_file = root / ".agentradarignore"
            if ignore_file.is_file():
                try:
                    for raw_line in ignore_file.read_text(encoding="utf-8", errors="ignore").splitlines():
                        line = raw_line.strip()
                        if not line or line.startswith("#"):
                            continue
                        patterns.append(line.replace("\\", "/"))
                except Exception:
                    pass
        for pat in (extra_patterns or []):
            clean = pat.strip().replace("\\", "/")
            if clean:
                patterns.append(clean)
        return patterns

    @classmethod
    def set_exclude_context(cls, target_path: Optional[Path], patterns: Optional[List[str]]) -> None:
        """Activate exclude patterns for the duration of a scan."""
        cls._active_scan_root = (target_path if (target_path and target_path.is_dir()) else (target_path.parent if target_path else None))
        cls._active_exclude_patterns = list(patterns or [])

    @classmethod
    def clear_exclude_context(cls) -> None:
        """Reset active exclude patterns after a scan finishes."""
        cls._active_scan_root = None
        cls._active_exclude_patterns = []

    @classmethod
    def _is_excluded(cls, file_path: Path, root_dir: Optional[Path]) -> bool:
        """Check whether file_path matches any active .agentradarignore / --exclude glob."""
        if not cls._active_exclude_patterns:
            return False
        base = cls._active_scan_root or root_dir
        try:
            rel_posix = file_path.resolve().relative_to(base.resolve()).as_posix() if base else file_path.as_posix()
        except Exception:
            rel_posix = file_path.as_posix()
        rel_lower = rel_posix.lower()
        name_lower = file_path.name.lower()
        parts_lower = [pt.lower() for pt in Path(rel_posix).parts]

        for raw_pat in cls._active_exclude_patterns:
            pat = raw_pat.lower().strip("/")
            if not pat:
                continue
            # Directory prefix match (e.g. "examples", "examples/", "packages/docs")
            if raw_pat.endswith("/") or (pat in parts_lower[:-1] and "*" not in pat and "?" not in pat):
                if rel_lower == pat or rel_lower.startswith(pat + "/") or f"/{pat}/" in f"/{rel_lower}":
                    return True
            if fnmatch.fnmatch(rel_lower, pat) or fnmatch.fnmatch(rel_lower, f"*/{pat}") or fnmatch.fnmatch(name_lower, pat):
                return True
        return False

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
    def find_source_files(
        target_path: Optional[Path],
        extensions: Optional[List[str]] = None,
    ) -> List[Path]:
        """Discover source files with given extensions, filtering out venvs, node_modules, and cache dirs."""
        if not target_path or not target_path.exists():
            return []

        ext_set = {e.lower() for e in (extensions or [".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"])}

        if target_path.is_file():
            return [target_path] if target_path.suffix.lower() in ext_set else []

        ignored_patterns = [
            "/.venv/",
            "/venv/",
            "/env/",
            "/.git/",
            "/__pycache__/",
            "/node_modules/",
            "/build/",
            "/dist/",
            "/.tox/",
            "/.next/",
            "/coverage/",
        ]

        found_files: List[Path] = []
        for p in target_path.rglob("*"):
            if not p.is_file():
                continue
            if p.suffix.lower() not in ext_set:
                continue
            path_str = p.as_posix().lower()
            if any(x in path_str for x in ignored_patterns):
                continue
            if BaseAuditor._is_excluded(p, target_path):
                continue
            found_files.append(p)
        return found_files

    @classmethod
    def find_python_files(cls, target_path: Optional[Path]) -> List[Path]:
        """Discover Python files within target directory."""
        return cls.find_source_files(target_path, [".py"])

    @classmethod
    def find_ts_files(cls, target_path: Optional[Path]) -> List[Path]:
        """Discover TypeScript and JavaScript files within target directory."""
        return cls.find_source_files(target_path, [".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"])

    @classmethod
    def find_ui_files(cls, target_path: Optional[Path]) -> List[Path]:
        """Discover UI template and frontend files (TS/JS/Svelte/Vue/HTML)."""
        return cls.find_source_files(target_path, [".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".svelte", ".vue", ".html", ".htm"])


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

