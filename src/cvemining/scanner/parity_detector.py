"""ParityGapDetector: Detects monorepo defensive disparity, sanitizer omissions, and daemon CORS/auth watermarks."""

from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from .auditors.base import AuditFinding, BaseAuditor


class ParityGapDetector(BaseAuditor):
    """
    Auditor that analyzes cross-package consistency and security watermarks.
    
    Identifies:
    1. Dependency Parity Gaps: In a monorepo or multi-service project, Package A employs
       defensive libraries (e.g. dompurify, sanitize-html), while sister Package B handles
       untrusted input or renders UI/Markdown but completely omits the defensive baseline.
    2. Daemon CORS & Auth Parity Gaps: A local daemon or CLI background server exposes
       privileged endpoints (PTY, bash, tool execution) with wildcard/permissive CORS and
       without loopback token authentication, allowing browser-based XSS to pivot to host RCE.
    """

    name: str = "ParityGapDetector"
    code: str = "parity"
    description: str = "Detects monorepo defensive disparity, sanitizer omission, and daemon CORS/auth watermarks"
    category: str = "Security Parity Gap & Inconsistent Baseline (OWASP ASI-08 / Monorepo Discrepancy)"

    SANITIZER_DEPS = {
        "dompurify",
        "sanitize-html",
        "rehype-sanitize",
        "xss",
        "isomorphic-dompurify",
        "bleach",
    }

    MARKDOWN_DEPS = {
        "marked",
        "marked-shiki",
        "markdown-it",
        "snarkdown",
        "showdown",
        "micromark",
        "remark",
    }

    CORS_WILDCARD_REGEX = re.compile(
        r"""(?:Access-Control-Allow-Origin\s*:\s*["']?\*["']?)|"""
        r"""(?:cors\s*\(\s*\{\s*(?:[^{}]*\b)?origin\s*:\s*(?:["']\*["']|true))|"""
        r"""(?:cors\s*\(\s*\))|"""
        r"""(?:allow_origins\s*=\s*\[\s*["']\*["']\s*\])""",
        re.IGNORECASE,
    )

    PRIVILEGED_SINK_PATTERNS = {
        "pty",
        "spawn",
        "exec",
        "child_process",
        "subprocess",
        "terminal",
        "execute",
        "runtool",
        "shell",
    }

    AUTH_MIDDLEWARE_PATTERNS = {
        "auth",
        "token",
        "bearer",
        "jwt",
        "verify",
        "apikey",
        "api_key",
        "secret",
        "authenticate",
        "authorization",
        "isallowedrequestorigin",
    }

    IGNORED_DIRS = {
        ".git",
        "node_modules",
        "dist",
        "build",
        ".next",
        ".astro",
        "coverage",
        ".venv",
        "venv",
        "__pycache__",
    }

    def audit(
        self,
        target_path: Optional[Path] = None,
        scan_env: bool = False,
        enable_reachability: bool = True,
        min_severity: Optional[str] = None,
        context: Optional[Dict[str, Any]] = None,
    ) -> List[AuditFinding]:
        """Run parity and baseline discrepancy audit across the target path."""
        if not target_path or not target_path.exists():
            return []

        findings: List[AuditFinding] = []
        findings.extend(self.detect_dependency_parity(target_path))
        findings.extend(self.detect_cors_auth_parity(target_path))
        return findings

    def _fast_walk_files(self, target_path: Path, filename: str) -> List[Path]:
        """Fast file search pruning ignored directories during traversal."""
        matched: List[Path] = []
        if target_path.is_file():
            if target_path.name == filename:
                matched.append(target_path)
            return matched

        for root, dirs, files in os.walk(target_path):
            dirs[:] = [d for d in dirs if d not in self.IGNORED_DIRS]
            if filename in files:
                matched.append(Path(root) / filename)
        return matched

    def detect_dependency_parity(self, target_path: Path) -> List[AuditFinding]:
        """
        Scan all package.json manifests across monorepo packages.
        Detects if one package installs DOMPurify/sanitizer but another package
        that renders UI/Markdown omits the sanitizer dependency entirely.
        """
        pkg_files = self._fast_walk_files(target_path, "package.json")
        if len(pkg_files) < 2:
            return []

        parsed_packages: List[Dict[str, Any]] = []
        repo_sanitizers: Dict[str, str] = {}  # sanitizer_name -> package_name_that_has_it

        for pkg_path in pkg_files:
            try:
                data = json.loads(pkg_path.read_text(encoding="utf-8", errors="ignore"))
                name = data.get("name") or pkg_path.parent.name
                deps = set()
                for dep_key in ("dependencies", "devDependencies", "peerDependencies"):
                    section = data.get(dep_key)
                    if isinstance(section, dict):
                        deps.update(k.lower() for k in section.keys())

                pkg_sanitizers = deps.intersection(self.SANITIZER_DEPS)
                has_md_deps = bool(deps.intersection(self.MARKDOWN_DEPS))

                # Check if package contains UI source files
                has_ui_files = False
                pkg_dir = pkg_path.parent
                for r, d, fnames in os.walk(pkg_dir):
                    d[:] = [dirname for dirname in d if dirname not in self.IGNORED_DIRS]
                    if any(f.endswith((".tsx", ".jsx", ".svelte", ".vue")) for f in fnames):
                        has_ui_files = True
                        break

                for s in pkg_sanitizers:
                    repo_sanitizers[s] = name

                parsed_packages.append({
                    "path": pkg_path,
                    "name": name,
                    "deps": deps,
                    "sanitizers": pkg_sanitizers,
                    "has_md_deps": has_md_deps,
                    "has_ui_files": has_ui_files,
                })
            except Exception:
                continue

        if not repo_sanitizers:
            return []

        findings: List[AuditFinding] = []
        exemplar_sanitizer, exemplar_pkg = next(iter(repo_sanitizers.items()))

        for pkg in parsed_packages:
            # If package renders Markdown or has UI files, but has NO sanitizer at all
            if (pkg["has_md_deps"] or pkg["has_ui_files"]) and not pkg["sanitizers"]:
                pkg_path: Path = pkg["path"]
                pkg_name = pkg["name"]
                hash_str = hashlib.md5(f"{pkg_path}:{pkg_name}:parity_gap".encode("utf-8")).hexdigest()[:8]

                snippet = ""
                try:
                    lines = pkg_path.read_text(encoding="utf-8", errors="ignore").splitlines()
                    snippet = "\n".join(lines[:min(25, len(lines))])
                except Exception:
                    pass

                details = (
                    f"Security Baseline Parity Discrepancy detected in monorepo. "
                    f"Package '{pkg_name}' ({pkg_path.parent.name}) contains UI components and/or markdown dependencies, "
                    f"but lacks HTML sanitization libraries (e.g. '{exemplar_sanitizer}'). "
                    f"In contrast, sister package '{exemplar_pkg}' has explicitly adopted '{exemplar_sanitizer}'. "
                    f"This security watermark gap indicates an overlooked rendering pipeline (OpenCode CVE-2026-22813 archetype) "
                    f"where raw HTML or markdown is rendered without DOMPurify protection."
                )
                remediation = (
                    f"Harmonize security baselines across monorepo packages: add '{exemplar_sanitizer}' to {pkg_name} dependencies "
                    f"and mandate DOMPurify.sanitize() on all dynamic HTML and markdown rendering sinks."
                )

                findings.append(
                    AuditFinding(
                        id=f"PARITY-DEP-{hash_str}",
                        auditor_name=self.name,
                        title=f"Security Parity Gap: Sanitizer '{exemplar_sanitizer}' present in '{exemplar_pkg}' but missing in '{pkg_name}'",
                        severity="HIGH",
                        category=self.category,
                        file_path=str(pkg_path),
                        line_number=1,
                        code_snippet=snippet,
                        details=details,
                        remediation=remediation,
                        is_reachable=True,
                    )
                )

        return findings

    def detect_cors_auth_parity(self, target_path: Path) -> List[AuditFinding]:
        """
        Detects local CLI daemons or background listeners that expose privileged capabilities
        (PTY, shell, file ops) with wildcard/permissive CORS and lacking token authentication.
        """
        source_files = BaseAuditor.find_source_files(target_path, extensions=[".ts", ".js", ".mjs", ".py"])
        findings: List[AuditFinding] = []

        daemon_indicators = ["daemon", "server", "cli", "pty", "listener", "local_api", "agent_server"]

        for f in source_files:
            f_lower = str(f).lower()
            if not any(k in f_lower for k in daemon_indicators):
                continue

            try:
                content = f.read_text(encoding="utf-8", errors="ignore")
                lines = content.splitlines()

                for line_idx, line in enumerate(lines, 1):
                    line_clean = line.strip()
                    if line_clean.startswith("//") or line_clean.startswith("#"):
                        continue

                    if self.CORS_WILDCARD_REGEX.search(line):
                        window = "\n".join(lines[max(0, line_idx - 15): min(len(lines), line_idx + 15)]).lower()
                        content_lower = content.lower()

                        has_sink = any(s in window or s in content_lower for s in self.PRIVILEGED_SINK_PATTERNS)
                        has_auth = any(a in window for a in self.AUTH_MIDDLEWARE_PATTERNS)

                        if has_sink and not has_auth:
                            hash_str = hashlib.md5(f"{f}:{line_idx}:cors_auth_parity".encode("utf-8")).hexdigest()[:8]
                            snippet = BaseAuditor.get_code_snippet(lines, line_idx)

                            details = (
                                f"Permissive CORS detected in daemon/server component '{f.name}' without loopback token verification. "
                                f"This service appears to handle privileged capabilities (terminal/pty, process execution, or file ops). "
                                f"If a user is exposed to a web-based XSS (or visits a malicious webpage), the victim's browser "
                                f"can issue unauthenticated cross-origin requests directly to this local service on localhost, "
                                f"pivoting from browser XSS to local Remote Code Execution (RCE)."
                            )
                            remediation = (
                                "Bind loopback daemon listeners with a generated authorization token (e.g. Bearer token in request headers) "
                                "and strictly restrict CORS headers to trusted origins instead of wildcard or unrestricted origins."
                            )

                            findings.append(
                                AuditFinding(
                                    id=f"PARITY-CORS-{hash_str}",
                                    auditor_name=self.name,
                                    title="Auth & CORS Parity Gap: Daemon exposes execution primitives with permissive CORS / missing auth",
                                    severity="CRITICAL",
                                    category=self.category,
                                    file_path=str(f),
                                    line_number=line_idx,
                                    code_snippet=snippet,
                                    details=details,
                                    remediation=remediation,
                                    is_reachable=True,
                                )
                            )
                            break
            except Exception:
                continue

        return findings
