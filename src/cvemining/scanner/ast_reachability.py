"""AST Reachability and Code Slicing Analyzer for Python Agent Projects."""

from __future__ import annotations

import ast
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Set


@dataclass
class ReachabilityFinding:
    """Represents a specific code location where an affected package or dangerous sink is invoked."""

    file_path: str
    line_number: int
    symbol: str
    usage_type: str  # 'import', 'call', 'instantiation', 'dangerous_sink'
    code_snippet: str
    details: str
    is_dangerous_sink: bool = False


@dataclass
class ReachabilityReport:
    """Aggregated reachability results for a target package."""

    package_name: str
    is_reachable: bool = False
    confidence_score: float = 0.0
    findings: List[ReachabilityFinding] = field(default_factory=list)
    imported_modules: Set[str] = field(default_factory=set)
    referenced_symbols: Set[str] = field(default_factory=set)
    dangerous_sinks_found: List[ReachabilityFinding] = field(default_factory=list)


class AgentASTVisitor(ast.NodeVisitor):
    """Visits AST nodes to detect imports, class instantiations, function calls, and dangerous sinks."""

    DANGEROUS_SINKS = {
        "exec",
        "eval",
        "os.system",
        "os.popen",
        "subprocess.run",
        "subprocess.Popen",
        "subprocess.call",
        "subprocess.check_output",
        "pickle.loads",
        "yaml.load",
    }

    def __init__(self, target_packages: List[str], source_lines: List[str], file_path: str):
        self.target_packages = [p.lower().replace("-", "_") for p in target_packages]
        self.source_lines = source_lines
        self.file_path = file_path

        # Track imported aliases: alias -> full_module_path
        # e.g., 'chains' -> 'langchain.chains'
        self.aliases: Dict[str, str] = {}
        # Track imported symbols: symbol -> full_qualified_name
        # e.g., 'LLMMathChain' -> 'langchain.chains.llm_math.base.LLMMathChain'
        self.imported_symbols: Dict[str, str] = {}

        self.findings: List[ReachabilityFinding] = []

    def _get_code_snippet(self, line_no: int, context_lines: int = 2) -> str:
        """Extract code slice around the target line."""
        start = max(0, line_no - 1 - context_lines)
        end = min(len(self.source_lines), line_no + context_lines)
        snippet_lines = []
        for i in range(start, end):
            prefix = " > " if (i + 1) == line_no else "   "
            snippet_lines.append(f"{i + 1:4d}{prefix}{self.source_lines[i]}")
        return "\n".join(snippet_lines)

    def _matches_target(self, module_name: str) -> Optional[str]:
        """Check if module_name belongs to any of the target packages."""
        mod_norm = module_name.lower().replace("-", "_")
        for pkg in self.target_packages:
            if mod_norm == pkg or mod_norm.startswith(f"{pkg}."):
                return pkg
        return None

    def visit_Import(self, node: ast.Import) -> None:
        """Handle 'import foo' or 'import foo.bar as fb'."""
        for alias in node.names:
            mod_name = alias.name
            matched_pkg = self._matches_target(mod_name)
            if matched_pkg:
                as_name = alias.asname or mod_name
                self.aliases[as_name] = mod_name
                snippet = self._get_code_snippet(node.lineno)
                self.findings.append(
                    ReachabilityFinding(
                        file_path=self.file_path,
                        line_number=node.lineno,
                        symbol=mod_name,
                        usage_type="import",
                        code_snippet=snippet,
                        details=f"Imported affected package module '{mod_name}'",
                    )
                )
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        """Handle 'from foo.bar import baz as bz'."""
        if not node.module:
            return

        mod_name = node.module
        matched_pkg = self._matches_target(mod_name)
        if matched_pkg:
            for alias in node.names:
                as_name = alias.asname or alias.name
                full_sym = f"{mod_name}.{alias.name}"
                self.imported_symbols[as_name] = full_sym
                snippet = self._get_code_snippet(node.lineno)
                self.findings.append(
                    ReachabilityFinding(
                        file_path=self.file_path,
                        line_number=node.lineno,
                        symbol=alias.name,
                        usage_type="import",
                        code_snippet=snippet,
                        details=f"Imported symbol '{alias.name}' from affected module '{mod_name}'",
                    )
                )
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        """Handle function and class instantiation calls."""
        # 1. Resolve call name
        call_name = ""
        if isinstance(node.func, ast.Name):
            call_name = node.func.id
        elif isinstance(node.func, ast.Attribute):
            # E.g., obj.method() or chains.LLMMathChain.from_llm()
            parts = []
            curr = node.func
            while isinstance(curr, ast.Attribute):
                parts.append(curr.attr)
                curr = curr.value
            if isinstance(curr, ast.Name):
                parts.append(curr.id)
            call_name = ".".join(reversed(parts))

        # Check if call matches an imported symbol from target package
        first_part = call_name.split(".")[0]
        if first_part in self.imported_symbols:
            full_ref = self.imported_symbols[first_part]
            snippet = self._get_code_snippet(node.lineno)
            self.findings.append(
                ReachabilityFinding(
                    file_path=self.file_path,
                    line_number=node.lineno,
                    symbol=call_name,
                    usage_type="call",
                    code_snippet=snippet,
                    details=f"Direct call/instantiation of '{call_name}' (resolves to '{full_ref}')",
                )
            )
        elif first_part in self.aliases:
            full_mod = self.aliases[first_part]
            snippet = self._get_code_snippet(node.lineno)
            self.findings.append(
                ReachabilityFinding(
                    file_path=self.file_path,
                    line_number=node.lineno,
                    symbol=call_name,
                    usage_type="call",
                    code_snippet=snippet,
                    details=f"Invocation on affected package module '{full_mod}.{call_name}'",
                )
            )

        # 2. Check for dangerous sinks commonly abused in Agent CVEs
        for sink in self.DANGEROUS_SINKS:
            if call_name == sink or call_name.endswith(f".{sink}"):
                snippet = self._get_code_snippet(node.lineno)
                self.findings.append(
                    ReachabilityFinding(
                        file_path=self.file_path,
                        line_number=node.lineno,
                        symbol=call_name,
                        usage_type="dangerous_sink",
                        code_snippet=snippet,
                        details=f"Dangerous Sink call detected: '{call_name}'",
                        is_dangerous_sink=True,
                    )
                )

        self.generic_visit(node)


class ASTReachabilityAnalyzer:
    """Analyzes a project directory or files to determine if affected packages are reachable."""

    @classmethod
    def analyze(
        cls,
        target_dir: Path,
        package_name: str,
        specific_keywords: Optional[List[str]] = None,
    ) -> ReachabilityReport:
        """Scan python files in target_dir to find usages of package_name and related symbols."""
        report = ReachabilityReport(package_name=package_name)
        if not target_dir.exists():
            return report

        # Find all python files, ignoring venvs and caches
        py_files: List[Path] = []
        if target_dir.is_file() and target_dir.name.endswith(".py"):
            py_files = [target_dir]
        else:
            for p in target_dir.rglob("*.py"):
                path_str = p.as_posix().lower()
                if any(x in path_str for x in ["/.venv/", "/venv/", "/env/", "/.git/", "/__pycache__/", "/node_modules/", "/build/", "/dist/"]):
                    continue
                py_files.append(p)

        target_pkgs = [package_name]
        # Include package name variations
        if "_" in package_name:
            target_pkgs.append(package_name.replace("_", "-"))
        if "-" in package_name:
            target_pkgs.append(package_name.replace("-", "_"))

        for py_file in py_files:
            try:
                content = py_file.read_text(encoding="utf-8", errors="ignore")
                source_lines = content.splitlines()
                tree = ast.parse(content, filename=str(py_file))
                visitor = AgentASTVisitor(
                    target_packages=target_pkgs,
                    source_lines=source_lines,
                    file_path=str(py_file),
                )
                visitor.visit(tree)

                for f in visitor.findings:
                    if f.is_dangerous_sink:
                        report.dangerous_sinks_found.append(f)
                    else:
                        report.findings.append(f)
                        if f.usage_type == "import":
                            report.imported_modules.add(f.symbol)
                        elif f.usage_type in ("call", "instantiation"):
                            report.referenced_symbols.add(f.symbol)

            except Exception:
                continue

        # Check TypeScript / JavaScript files
        try:
            from .ts_analyzer import TSCodeAnalyzer
            ts_matches = TSCodeAnalyzer.check_package_reachability(target_dir, package_name)
            for tm in ts_matches:
                report.findings.append(
                    ReachabilityFinding(
                        file_path=tm.file_path,
                        line_number=tm.line_number,
                        symbol=tm.symbol,
                        usage_type="import",
                        code_snippet=tm.code_snippet,
                        details=tm.details,
                    )
                )
                report.imported_modules.add(tm.symbol)
        except Exception:
            pass

        # Evaluate reachability score
        # Call > Import alone. Presence of dangerous sink elevates risk score.
        has_calls = any(f.usage_type == "call" for f in report.findings)
        has_imports = any(f.usage_type == "import" for f in report.findings)
        has_sinks = len(report.dangerous_sinks_found) > 0

        if has_calls:
            report.is_reachable = True
            report.confidence_score = 0.95 if has_sinks else 0.85
        elif has_imports:
            report.is_reachable = True
            report.confidence_score = 0.70 if has_sinks else 0.50
        else:
            report.is_reachable = False
            report.confidence_score = 0.0

        return report

