"""Dependency and known CVE security auditor for LLM Agent frameworks."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional

from ...models.cve import AggregatedCVE
from ...storage.db import DatabaseManager
from ..ast_reachability import ASTReachabilityAnalyzer, ReachabilityReport
from ..manifest_parser import Dependency, ManifestParser
from ..version_matcher import VersionMatcher
from .base import AuditFinding, BaseAuditor


class DependencyAuditor(BaseAuditor):
    """Audits dependencies against known AI Agent CVE database and verifies code reachability."""

    name: str = "DependencyAuditor"
    code: str = "dependency"
    description: str = "Scans project manifests and environment for known AI Agent CVEs and verifies AST reachability."
    category: str = "Vulnerable Dependencies (CVE)"

    def __init__(self, db: Optional[DatabaseManager] = None):
        self.db = db
        self.discovered_dependencies: List[Dependency] = []
        self.safe_dependencies: List[Dependency] = []
        self.vulnerable_matches: List[Any] = []

    def audit(
        self,
        target_path: Optional[Path] = None,
        scan_env: bool = False,
        enable_reachability: bool = True,
        min_severity: Optional[str] = None,
        context: Optional[Dict[str, Any]] = None,
    ) -> List[AuditFinding]:
        """Execute dependency vulnerability scan and AST reachability analysis."""
        db = self.db or (context.get("db") if context else None) or DatabaseManager()

        # 1. Discover and parse dependencies
        if scan_env:
            deps = ManifestParser.parse_environment()
        elif target_path:
            deps = ManifestParser.discover_and_parse(target_path)
        else:
            deps = ManifestParser.discover_and_parse(Path("."))

        self.discovered_dependencies = deps
        self.safe_dependencies = []
        self.vulnerable_matches = []

        if not deps:
            return []

        # 2. Query database for known CVE matches
        cve_cache: Dict[str, List[AggregatedCVE]] = {}
        candidate_matches: List[Dict[str, Any]] = []

        for dep in deps:
            pkg_key = dep.normalized_name
            if pkg_key not in cve_cache:
                cve_cache[pkg_key] = db.find_cves_by_package(dep.name)

            matched_cves = cve_cache[pkg_key]
            if not matched_cves:
                self.safe_dependencies.append(dep)
                continue

            dep_has_match = False
            for cve in matched_cves:
                if min_severity and cve.severity.upper() != min_severity.upper():
                    continue

                is_affected, reason = VersionMatcher.is_affected(
                    installed_version=dep.version,
                    affected_versions=cve.affected_versions,
                    fixed_versions=cve.fixed_versions,
                )

                if is_affected:
                    dep_has_match = True
                    candidate_matches.append(
                        {
                            "dependency": dep,
                            "cve": cve,
                            "reason": reason,
                        }
                    )

            if not dep_has_match:
                self.safe_dependencies.append(dep)

        if not candidate_matches:
            return []

        # 3. Source Code AST Reachability Analysis
        reachability_map: Dict[str, ReachabilityReport] = {}
        if enable_reachability and target_path and target_path.exists():
            for item in candidate_matches:
                pkg_name = item["dependency"].name
                if pkg_name not in reachability_map:
                    reachability_map[pkg_name] = ASTReachabilityAnalyzer.analyze(target_path, pkg_name)

        # 4. Generate AuditFindings and structured matches
        findings: List[AuditFinding] = []
        from ..scanner import VulnerabilityMatch  # deferred to avoid circular import

        for item in candidate_matches:
            dep = item["dependency"]
            cve: AggregatedCVE = item["cve"]
            reason = item["reason"]
            reachability = reachability_map.get(dep.name)

            is_reachable = reachability.is_reachable if reachability else False
            status = "REACHABLE" if is_reachable else "INSTALLED_ONLY"

            match = VulnerabilityMatch(
                dependency=dep,
                cve=cve,
                version_match_reason=reason,
                reachability=reachability,
                status=status,
            )
            self.vulnerable_matches.append(match)

            # Extract location details
            file_loc = dep.source_file or "manifest"
            line_no = 1
            snippet = f"{dep.name}=={dep.version or dep.raw_spec}"

            if reachability and reachability.findings:
                # Use the first code location where symbol is called or imported
                first_finding = reachability.findings[0]
                file_loc = first_finding.file_path
                line_no = first_finding.line_number
                snippet = first_finding.code_snippet

            cat = cve.classification.vulnerability_category if cve.classification else "Vulnerable Dependency"
            detail_msg = f"Dependency '{dep.name}' version '{dep.version or dep.raw_spec}' is affected by {cve.cve_id} ({reason})."
            if cve.classification and cve.classification.root_cause_summary:
                detail_msg += f" Root cause: {cve.classification.root_cause_summary}"

            fix_advice = (
                f"Upgrade '{dep.name}' to fixed version: {cve.fixed_versions}."
                if cve.fixed_versions
                else f"No official fix version reported. Review '{dep.name}' usage."
            )

            finding = AuditFinding(
                id=f"CVE-{cve.cve_id}-{dep.name}",
                auditor_name=self.name,
                title=f"{cve.cve_id} ({dep.name}): {cve.title}",
                severity=cve.severity.upper(),
                category=cat,
                file_path=file_loc,
                line_number=line_no,
                code_snippet=snippet,
                details=detail_msg,
                remediation=fix_advice,
                is_reachable=is_reachable,
                cve_id=cve.cve_id,
                package_name=dep.name,
                installed_version=dep.version or dep.raw_spec,
            )
            findings.append(finding)

        if context is not None:
            context["vulnerable_matches"] = self.vulnerable_matches
            context["safe_dependencies"] = self.safe_dependencies
            context["discovered_dependencies"] = self.discovered_dependencies

        return findings
