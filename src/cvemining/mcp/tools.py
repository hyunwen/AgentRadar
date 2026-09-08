"""MCP Tools implementation for AgentRadar."""

from __future__ import annotations

import ast
from pathlib import Path
from typing import Any, Dict, List, Optional

from ..scanner.ast_reachability import AgentASTVisitor
from ..scanner.scanner import AgentScanner
from ..scanner.version_matcher import VersionMatcher
from ..storage.db import DatabaseManager
from ..storage.vector_store import VectorStore


def search_cve_impl(
    query: str,
    framework: Optional[str] = None,
    limit: int = 5,
    vector_store: Optional[VectorStore] = None,
    db: Optional[DatabaseManager] = None,
) -> List[Dict[str, Any]]:
    """
    Search the LLM Agent CVE knowledge base by natural language query or keywords.
    Returns matched CVE summaries, severity, category, and relevance scores.
    """
    vs = vector_store or VectorStore()
    results = vs.search(query=query, limit=limit, framework=framework)

    if not results:
        # Fallback to metadata search in SQLite DB
        db_mgr = db or DatabaseManager()
        cves = db_mgr.list_cves(framework=framework, limit=limit)
        return [
            {
                "cve_id": c.cve_id,
                "title": c.title,
                "framework": c.framework,
                "package": c.package_name,
                "severity": c.severity,
                "cvss_score": c.cvss_score,
                "category": c.classification.vulnerability_category if c.classification else "Unclassified",
                "score": 0.5,
                "markdown_path": c.markdown_path,
            }
            for c in cves
        ]

    formatted = []
    for r in results:
        meta = r.get("metadata", {})
        formatted.append(
            {
                "cve_id": r.get("id"),
                "score": round(r.get("score", 0.0), 3),
                "title": meta.get("title", ""),
                "framework": meta.get("framework", ""),
                "package": meta.get("package", ""),
                "severity": meta.get("severity", ""),
                "cvss_score": meta.get("cvss_score"),
                "category": meta.get("category", ""),
                "markdown_path": meta.get("markdown_path", ""),
            }
        )
    return formatted


def get_cve_details_impl(cve_id: str, db: Optional[DatabaseManager] = None) -> Dict[str, Any]:
    """
    Fetch comprehensive details, root cause analysis, attack vector, and remediation
    for a specific CVE ID (e.g. 'CVE-2023-29374').
    """
    db_mgr = db or DatabaseManager()
    cve = db_mgr.get_cve(cve_id.strip().upper())
    if not cve:
        return {"error": f"CVE '{cve_id}' not found in AgentRadar knowledge base."}

    classification = cve.classification
    return {
        "cve_id": cve.cve_id,
        "ghsa_id": cve.ghsa_id,
        "title": cve.title,
        "framework": cve.framework,
        "package_name": cve.package_name,
        "severity": cve.severity,
        "cvss_score": cve.cvss_score,
        "cvss_vector": cve.cvss_vector,
        "affected_versions": cve.affected_versions,
        "fixed_versions": cve.fixed_versions,
        "category": classification.vulnerability_category if classification else "Unclassified",
        "root_cause_summary": classification.root_cause_summary if classification else "",
        "attack_vector": classification.attack_vector if classification else "",
        "remediation_advice": classification.remediation_advice if classification else "",
        "references": cve.references[:5],
        "aliases": cve.aliases,
        "markdown_path": cve.markdown_path,
    }


def scan_project_impl(
    project_path: Optional[str] = None,
    scan_env: bool = False,
    enable_reachability: bool = True,
    skip_llm: Optional[bool] = None,
    min_severity: Optional[str] = None,
    modules: Optional[List[str]] = None,
    db: Optional[DatabaseManager] = None,
) -> Dict[str, Any]:
    """
    Scan a project directory or active Python environment across modular security auditors.
    Audits dependencies, custom tools, SSRF, bare sandboxes, and memory persistence.
    """
    scanner = AgentScanner(db=db)
    target = Path(project_path).resolve() if project_path else None
    report = scanner.scan(
        target_path=target,
        scan_env=scan_env,
        enable_reachability=enable_reachability,
        skip_llm=skip_llm,
        min_severity=min_severity,
        modules=modules,
    )
    return report.to_dict()



def audit_code_snippet_impl(
    code: str,
    target_package: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Directly analyze a Python code snippet using AST to detect dangerous sinks
    (exec, eval, popen, subprocess) and unvalidated Agent tool invocations.
    """
    source_lines = code.splitlines()
    target_pkgs = [target_package] if target_package else [
        "langchain", "crewai", "autogen", "flowise", "litellm", "dify", "llamaindex"
    ]

    try:
        tree = ast.parse(code, filename="<snippet>")
    except Exception as e:
        return {"error": f"Failed to parse Python code syntax: {str(e)}"}

    visitor = AgentASTVisitor(
        target_packages=target_pkgs,
        source_lines=source_lines,
        file_path="<snippet>",
    )
    visitor.visit(tree)

    dangerous_sinks = [
        {
            "symbol": f.symbol,
            "line_number": f.line_number,
            "snippet": f.code_snippet,
            "details": f.details,
        }
        for f in visitor.findings
        if f.is_dangerous_sink
    ]

    agent_calls = [
        {
            "symbol": f.symbol,
            "line_number": f.line_number,
            "usage_type": f.usage_type,
            "snippet": f.code_snippet,
            "details": f.details,
        }
        for f in visitor.findings
        if not f.is_dangerous_sink
    ]

    is_high_risk = len(dangerous_sinks) > 0 and len(agent_calls) > 0
    risk_level = "HIGH" if is_high_risk else ("MEDIUM" if dangerous_sinks or agent_calls else "LOW")

    return {
        "risk_level": risk_level,
        "is_high_risk": is_high_risk,
        "target_packages_checked": target_pkgs,
        "agent_invocations_detected": agent_calls,
        "dangerous_sinks_detected": dangerous_sinks,
        "advice": (
            "Potential Agent exploit chain detected: Code invokes Agent components alongside dangerous sinks. "
            "Ensure untrusted inputs/prompts cannot reach dynamic execution without sandboxing."
            if is_high_risk
            else "No immediate exploit chain identified in this code snippet."
        ),
    }


def check_package_version_impl(
    package_name: str,
    installed_version: str,
    db: Optional[DatabaseManager] = None,
) -> Dict[str, Any]:
    """
    Check if a specific package and version has known Agent CVE vulnerabilities.
    """
    db_mgr = db or DatabaseManager()
    cves = db_mgr.find_cves_by_package(package_name)
    matches = []

    for c in cves:
        affected, reason = VersionMatcher.is_affected(
            installed_version=installed_version,
            affected_versions=c.affected_versions,
            fixed_versions=c.fixed_versions,
        )
        if affected:
            matches.append(
                {
                    "cve_id": c.cve_id,
                    "title": c.title,
                    "severity": c.severity,
                    "cvss_score": c.cvss_score,
                    "category": c.classification.vulnerability_category if c.classification else "Unknown",
                    "reason": reason,
                    "fixed_version": c.fixed_versions or "None / Unpatched",
                }
            )

    return {
        "package": package_name,
        "installed_version": installed_version,
        "is_vulnerable": len(matches) > 0,
        "matched_vulnerabilities_count": len(matches),
        "vulnerabilities": matches,
    }


def get_kb_stats_impl(
    db: Optional[DatabaseManager] = None,
    vector_store: Optional[VectorStore] = None,
) -> Dict[str, Any]:
    """
    Get summary statistics of the AgentRadar CVE knowledge base, including active vector backend.
    """
    db_mgr = db or DatabaseManager()
    vs = vector_store or VectorStore()
    stats = db_mgr.get_stats()
    stats["active_vector_backend"] = vs.active_backend_name
    return stats
