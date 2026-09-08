"""AgentRadar Two-Tier Security Scanner & Vulnerability Mining Engine."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from ..config import settings
from ..pipeline.llm_judge import LLMJudge
from ..models.cve import AggregatedCVE
from ..storage.db import DatabaseManager
from .ast_reachability import ASTReachabilityAnalyzer, ReachabilityReport
from .audit_packer import AuditPromptPacker
from .manifest_parser import Dependency, ManifestParser
from .version_matcher import VersionMatcher


@dataclass
class VulnerabilityMatch:
    """Represents a matched vulnerability on a scanned dependency."""

    dependency: Dependency
    cve: AggregatedCVE
    version_match_reason: str
    reachability: Optional[ReachabilityReport] = None
    status: str = "INSTALLED_ONLY"  # 'REACHABLE' (🔴), 'INSTALLED_ONLY' (🟡), 'SAFE' (🟢)
    exploitation_hypothesis: Optional[str] = None
    llm_verdict: Optional[str] = None
    llm_remediation: Optional[str] = None


@dataclass
class ScanReport:
    """Complete summary of project scan results."""

    target_path: str
    scan_timestamp: str = field(default_factory=lambda: datetime.now().isoformat())
    total_dependencies: int = 0
    vulnerable_matches: List[VulnerabilityMatch] = field(default_factory=list)
    safe_dependencies: List[Dependency] = field(default_factory=list)

    @property
    def reachable_count(self) -> int:
        return sum(1 for m in self.vulnerable_matches if m.status == "REACHABLE")

    @property
    def dormant_count(self) -> int:
        return sum(1 for m in self.vulnerable_matches if m.status == "INSTALLED_ONLY")

    def to_dict(self) -> Dict[str, Any]:
        """Convert report to JSON-serializable dictionary."""
        return {
            "target": self.target_path,
            "timestamp": self.scan_timestamp,
            "total_dependencies": self.total_dependencies,
            "reachable_vulnerabilities": self.reachable_count,
            "dormant_vulnerabilities": self.dormant_count,
            "matches": [
                {
                    "package": m.dependency.name,
                    "installed_version": m.dependency.version or m.dependency.raw_spec,
                    "cve_id": m.cve.cve_id,
                    "title": m.cve.title,
                    "severity": m.cve.severity,
                    "cvss_score": m.cve.cvss_score,
                    "category": m.cve.classification.vulnerability_category if m.cve.classification else "Unknown",
                    "status": m.status,
                    "version_match_reason": m.version_match_reason,
                    "fixed_version": m.cve.fixed_versions,
                    "is_reachable": m.reachability.is_reachable if m.reachability else False,
                    "reachable_files": [f.file_path for f in m.reachability.findings] if m.reachability else [],
                    "hypothesis": m.exploitation_hypothesis,
                    "llm_verdict": m.llm_verdict,
                    "llm_remediation": m.llm_remediation,
                }
                for m in self.vulnerable_matches
            ],
            "safe_packages": [d.name for d in self.safe_dependencies],
        }

    def export_audit_packs(self, output_path: Path) -> None:
        """Export all reachable vulnerability findings into a comprehensive Audit Prompt Pack."""
        packs = []
        for m in self.vulnerable_matches:
            if m.reachability:
                md = AuditPromptPacker.generate_prompt_markdown(
                    target_name=self.target_path,
                    dependency=m.dependency,
                    cve=m.cve,
                    reachability=m.reachability,
                    hypothesis=m.exploitation_hypothesis,
                )
                packs.append(md)

        content = "\n\n" + ("=" * 80) + "\n\n".join(packs) if packs else "# No reachable vulnerabilities found to pack."
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(content, encoding="utf-8")


class AgentScanner:
    """Orchestrates Tier 1 manifest scanning and Tier 2 AST reachability analysis."""

    def __init__(self, db: Optional[DatabaseManager] = None):
        self.db = db or DatabaseManager()
        self.llm_judge = LLMJudge()

    def scan(
        self,
        target_path: Optional[Path] = None,
        scan_env: bool = False,
        enable_reachability: bool = True,
        skip_llm: Optional[bool] = None,
        min_severity: Optional[str] = None,
    ) -> ScanReport:
        """Execute full scan workflow."""
        if skip_llm is None:
            # By default, use LLM if OPENAI_API_KEY is configured in env
            skip_llm = not bool(settings.openai_api_key)

        target_str = str(target_path) if target_path else ("<environment>" if scan_env else ".")
        report = ScanReport(target_path=target_str)

        # 1. Discover and parse dependencies
        if scan_env:
            deps = ManifestParser.parse_environment()
        elif target_path:
            deps = ManifestParser.discover_and_parse(target_path)
        else:
            deps = ManifestParser.discover_and_parse(Path("."))

        report.total_dependencies = len(deps)
        if not deps:
            return report

        # 2. Tier 1: Query database for CVE matches
        cve_cache: Dict[str, List[AggregatedCVE]] = {}
        for dep in deps:
            pkg_key = dep.normalized_name
            if pkg_key not in cve_cache:
                cve_cache[pkg_key] = self.db.find_cves_by_package(dep.name)

            matched_cves = cve_cache[pkg_key]
            if not matched_cves:
                report.safe_dependencies.append(dep)
                continue

            dep_has_match = False
            for cve in matched_cves:
                # Severity threshold filter
                if min_severity and cve.severity.upper() != min_severity.upper():
                    continue

                is_affected, reason = VersionMatcher.is_affected(
                    installed_version=dep.version,
                    affected_versions=cve.affected_versions,
                    fixed_versions=cve.fixed_versions,
                )

                if is_affected:
                    dep_has_match = True
                    match = VulnerabilityMatch(
                        dependency=dep,
                        cve=cve,
                        version_match_reason=reason,
                        status="INSTALLED_ONLY",
                    )
                    report.vulnerable_matches.append(match)

            if not dep_has_match:
                report.safe_dependencies.append(dep)

        # 3. Tier 2: Source Code AST Reachability Analysis
        if enable_reachability and target_path and target_path.exists():
            # Analyze each unique vulnerable package across project source files
            analyzed_pkgs: Dict[str, ReachabilityReport] = {}
            for match in report.vulnerable_matches:
                pkg_name = match.dependency.name
                if pkg_name not in analyzed_pkgs:
                    analyzed_pkgs[pkg_name] = ASTReachabilityAnalyzer.analyze(target_path, pkg_name)

                reachability_res = analyzed_pkgs[pkg_name]
                match.reachability = reachability_res

                if reachability_res.is_reachable:
                    match.status = "REACHABLE"
                else:
                    match.status = "INSTALLED_ONLY"

        # 4. Optional Tier 3: LLM Context Enrichment for Reachable CVEs
        if not skip_llm:
            for match in report.vulnerable_matches:
                if match.status == "REACHABLE" and match.reachability:
                    finding = match.reachability.findings[0] if match.reachability.findings else None
                    snippet_sample = finding.code_snippet if finding else ""
                    location = f"{finding.file_path}:{finding.line_number}" if finding else "Unknown"
                    root_cause = (
                        match.cve.classification.root_cause_summary
                        if match.cve.classification
                        else match.cve.title
                    )
                    sinks = [s.symbol for s in match.reachability.dangerous_sinks_found]

                    audit_res = self.llm_judge.audit_reachability(
                        cve_id=match.cve.cve_id,
                        title=match.cve.title,
                        root_cause=root_cause,
                        package=match.dependency.name,
                        location=location,
                        snippet=snippet_sample,
                        sinks=sinks,
                    )

                    match.exploitation_hypothesis = audit_res.get("analysis")
                    match.llm_verdict = audit_res.get("verdict")
                    match.llm_remediation = audit_res.get("remediation")

        return report
