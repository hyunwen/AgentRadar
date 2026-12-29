"""AgentRadar Modular Multi-Auditor Security Scanner & Vulnerability Mining Engine."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from ..config import settings
from ..models.cve import AggregatedCVE
from ..pipeline.llm_judge import LLMJudge
from ..storage.db import DatabaseManager
from .ast_reachability import ASTReachabilityAnalyzer, ReachabilityReport
from .audit_packer import AuditPromptPacker
from .auditors import (
    AuditFinding,
    BaseAuditor,
    DependencyAuditor,
    InsecureToolAuditor,
    MemoryStateAuditor,
    SandboxAuditor,
    SSRFAuditor,
    get_auditors_by_selection,
)
from .git_diff import filter_findings_by_diff, get_changed_lines
from .manifest_parser import Dependency, ManifestParser
from .topology_builder import TopologyBuilder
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
    """Complete summary of project scan results across all active auditors."""

    target_path: str
    scan_timestamp: str = field(default_factory=lambda: datetime.now().isoformat())
    total_dependencies: int = 0
    vulnerable_matches: List[VulnerabilityMatch] = field(default_factory=list)
    safe_dependencies: List[Dependency] = field(default_factory=list)
    findings: List[AuditFinding] = field(default_factory=list)
    auditors_run: List[str] = field(default_factory=list)
    topology: Dict[str, Any] = field(default_factory=dict)
    diff_base: Optional[str] = None

    @property
    def reachable_count(self) -> int:
        return sum(1 for m in self.vulnerable_matches if m.status == "REACHABLE")

    @property
    def dormant_count(self) -> int:
        return sum(1 for m in self.vulnerable_matches if m.status == "INSTALLED_ONLY")

    @property
    def total_findings_count(self) -> int:
        return len(self.findings)

    @property
    def critical_count(self) -> int:
        return sum(1 for f in self.findings if f.severity.upper() == "CRITICAL")

    @property
    def high_count(self) -> int:
        return sum(1 for f in self.findings if f.severity.upper() == "HIGH")

    @property
    def medium_count(self) -> int:
        return sum(1 for f in self.findings if f.severity.upper() == "MEDIUM")

    @property
    def low_count(self) -> int:
        return sum(1 for f in self.findings if f.severity.upper() == "LOW")

    @property
    def findings_by_auditor(self) -> Dict[str, List[AuditFinding]]:
        res: Dict[str, List[AuditFinding]] = {}
        for f in self.findings:
            res.setdefault(f.auditor_name, []).append(f)
        return res

    def to_dict(self) -> Dict[str, Any]:
        """Convert report to JSON-serializable dictionary."""
        return {
            "target": self.target_path,
            "timestamp": self.scan_timestamp,
            "total_dependencies": self.total_dependencies,
            "auditors_run": self.auditors_run,
            "summary": {
                "total_findings": self.total_findings_count,
                "critical": self.critical_count,
                "high": self.high_count,
                "medium": self.medium_count,
                "low": self.low_count,
                "cve_reachable": self.reachable_count,
                "cve_dormant": self.dormant_count,
            },
            "findings": [f.to_dict() for f in self.findings],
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
            "topology": self.topology,
            **({"diff_base": self.diff_base} if self.diff_base else {}),
        }

    def to_sarif(self) -> Dict[str, Any]:
        """Convert scan report into SARIF v2.1.0 format for GitHub Code Scanning and DevSecOps CI."""
        level_map = {
            "CRITICAL": "error",
            "HIGH": "error",
            "MEDIUM": "warning",
            "LOW": "note",
        }
        score_map = {
            "CRITICAL": "9.0",
            "HIGH": "7.5",
            "MEDIUM": "5.0",
            "LOW": "2.5",
        }

        rules_by_id: Dict[str, Dict[str, Any]] = {}
        results: List[Dict[str, Any]] = []

        target_root: Optional[Path] = None
        if self.target_path and self.target_path != "<environment>":
            p = Path(self.target_path)
            if p.exists():
                target_root = p if p.is_dir() else p.parent

        for f in self.findings:
            rule_prefix = f.id.split("-")[0] if "-" in f.id else f.auditor_name
            rule_id = f"AgentRadar/{f.auditor_name}/{rule_prefix}"
            sev = f.severity.upper()
            level = level_map.get(sev, "warning")

            if rule_id not in rules_by_id:
                rules_by_id[rule_id] = {
                    "id": rule_id,
                    "name": f"{f.auditor_name}:{rule_prefix}",
                    "shortDescription": {"text": f.title},
                    "fullDescription": {"text": f.details or f.title},
                    "help": {"text": f.remediation or "Review and remediate finding."},
                    "defaultConfiguration": {"level": level},
                    "properties": {
                        "tags": ["security", "llm-agent", f.auditor_name.lower()],
                        "security-severity": score_map.get(sev, "5.0"),
                    },
                }

            # Normalize artifact URI relative to target root when possible
            uri = f.file_path.replace("\\", "/")
            if target_root and f.file_path != "manifest":
                try:
                    uri = Path(f.file_path).resolve().relative_to(target_root.resolve()).as_posix()
                except Exception:
                    pass

            result_entry: Dict[str, Any] = {
                "ruleId": rule_id,
                "level": level,
                "message": {"text": f"{f.title}: {f.details}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri},
                            "region": {"startLine": max(1, int(f.line_number or 1))},
                        }
                    }
                ],
                "properties": {
                    "findingId": f.id,
                    "auditor": f.auditor_name,
                    "severity": sev,
                    "category": f.category,
                    "remediation": f.remediation,
                },
            }
            if f.cve_id:
                result_entry["properties"]["cveId"] = f.cve_id
            if f.llm_verdict:
                result_entry["properties"]["aiVerdict"] = f.llm_verdict
            results.append(result_entry)

        return {
            "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "AgentRadar",
                            "informationUri": "https://github.com/hyunwen/AgentRadar",
                            "version": "0.2.0",
                            "rules": list(rules_by_id.values()),
                        }
                    },
                    "results": results,
                }
            ],
        }

    def export_audit_packs(self, output_path: Path, include_false_positives: bool = False) -> None:
        """
        Export reachable vulnerability findings and high-severity issues into an Audit Prompt Pack.
        By default (include_false_positives=False), filters out findings deemed FALSE_POSITIVE or HARDENED by AI.
        """
        packs: List[str] = []

        # 1. Dependency matches with reachability
        for m in self.vulnerable_matches:
            if m.reachability and m.reachability.is_reachable:
                if not include_false_positives and m.llm_verdict in ("FALSE_POSITIVE", "HARDENED"):
                    continue
                md = AuditPromptPacker.generate_prompt_markdown(
                    target_name=self.target_path,
                    dependency=m.dependency,
                    cve=m.cve,
                    reachability=m.reachability,
                    hypothesis=m.exploitation_hypothesis,
                    verdict=m.llm_verdict,
                )
                packs.append(md)

        # 2. High and critical code-level findings from other auditors
        for f in self.findings:
            if f.auditor_name != "DependencyAuditor" and f.severity.upper() in ("CRITICAL", "HIGH"):
                if not include_false_positives and f.llm_verdict in ("FALSE_POSITIVE", "HARDENED"):
                    continue
                md = AuditPromptPacker.generate_finding_prompt_markdown(
                    target_name=self.target_path,
                    finding=f,
                )
                packs.append(md)

        if not packs:
            content = "# No reachable or high-severity vulnerabilities found to pack."
        else:
            dossier = AuditPromptPacker.generate_attack_chain_dossier(
                target_name=self.target_path,
                findings=self.findings,
                vulnerable_matches=self.vulnerable_matches,
                topology=self.topology,
            )
            content = f"{dossier}\n\n---\n\n" + "\n\n---\n\n".join(packs)

        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(content, encoding="utf-8")


class AgentScanner:
    """Orchestrates modular security auditors across dependencies, tools, SSRF, sandboxes, and memory."""

    def __init__(
        self,
        db: Optional[DatabaseManager] = None,
        vector_store: Optional[Any] = None,
    ):
        self.db = db or DatabaseManager()
        self.llm_judge = LLMJudge()
        if vector_store is not None:
            self.vector_store = vector_store
        else:
            try:
                from ..storage.vector_store import VectorStore

                self.vector_store = VectorStore()
            except Exception:
                self.vector_store = None

    def _retrieve_rag_context(self, query: str, limit: int = 3, min_score: float = 0.5) -> List[Dict[str, Any]]:
        """Retrieve most relevant historical Agent CVE cases from vector store or exact keyword search."""
        if self.vector_store:
            try:
                results = self.vector_store.search(query=query, limit=limit, min_score=min_score)
                if results:
                    return results
            except Exception:
                pass

        # Stopwords to prevent generic auditor names and code tokens from triggering false CVE matches
        GENERIC_STOPWORDS = {
            "insecuretoolauditor", "ssrefauditor", "ssrf", "xssauditor", "dependencyauditor",
            "fileworkspaceauditor", "credentialleakauditor", "runawayagentauditor",
            "agentauthauditor", "paritygapdetector", "auditor", "insecure", "tool",
            "shell", "execution", "python", "typescript", "javascript", "code",
            "file", "path", "memory", "state", "server", "client", "test", "tests",
            "agent", "agents", "model", "prompt", "chat", "token", "response",
            "request", "requests", "http", "https", "url", "api", "data", "input",
            "output", "user", "call", "func", "function", "module", "package", "app", "core",
            "leak", "secret", "cross", "site", "scripting", "traversal", "auth", "rbac"
        }

        try:
            raw_tokens = [t.lower().strip() for t in re.findall(r"\b[a-zA-Z0-9_\-\.]{3,}\b", query)]
            tokens = [t for t in raw_tokens if t not in GENERIC_STOPWORDS]
            fallback_cves = []
            for token in tokens:
                matched = self.db.find_cves_by_package(token)
                if matched:
                    fallback_cves.extend(matched[:limit])
                    break

            # STRICT FIX: NEVER return random CVEs if no genuine matches exist!
            if not fallback_cves:
                return []

            return [
                {
                    "id": c.cve_id,
                    "metadata": {
                        "cve_id": c.cve_id,
                        "title": c.title,
                        "root_cause": c.classification.root_cause_summary if c.classification else "",
                        "attack_vector": c.classification.attack_vector if c.classification else "",
                    },
                }
                for c in fallback_cves[:limit]
            ]
        except Exception:
            return []

    @staticmethod
    def _sink_family(finding: AuditFinding) -> Optional[str]:
        """Map overlapping auditor findings on the same file:line to a canonical sink key."""
        t = (finding.title or "").lower()
        for tok, fam in (
            ("pickle.loads", "deser:pickle"),
            ("pickle.load", "deser:pickle"),
            ("dill.loads", "deser:dill"),
            ("dill.load", "deser:dill"),
            ("cloudpickle", "deser:cloudpickle"),
            ("joblib.load", "deser:joblib"),
            ("marshal.load", "deser:marshal"),
            ("yaml.load", "deser:yaml"),
            ("torch.load", "deser:torch"),
            ("recv_pyobj", "zmq:recv_pyobj"),
            ("node-serialize", "deser:node-serialize"),
            ("unserialize", "deser:unserialize"),
            ("eval(", "exec:eval"),
            ("exec(", "exec:exec"),
        ):
            if tok in t:
                return fam
        return None

    @classmethod
    def deduplicate_findings(cls, findings: List[AuditFinding]) -> List[AuditFinding]:
        """Deduplicate overlapping findings across auditors on the same file:line and sink family."""
        sev_rank = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
        auditor_pref = {"RCEAuditor": 3, "InsecureToolAuditor": 3, "FileWorkspaceAuditor": 2, "MemoryStateAuditor": 1}

        deduped: List[AuditFinding] = []
        slot_index: Dict[tuple, int] = {}

        for f in findings:
            fam = cls._sink_family(f)
            if not fam or f.line_number <= 0:
                deduped.append(f)
                continue
            try:
                norm_path = Path(f.file_path).resolve().as_posix().lower()
            except Exception:
                norm_path = f.file_path.replace("\\", "/").lower()
            key = (norm_path, f.line_number, fam)

            if key not in slot_index:
                slot_index[key] = len(deduped)
                deduped.append(f)
            else:
                prev_idx = slot_index[key]
                prev = deduped[prev_idx]
                prev_score = (sev_rank.get(prev.severity.upper(), 0), auditor_pref.get(prev.auditor_name, 0), len(prev.details or ""))
                curr_score = (sev_rank.get(f.severity.upper(), 0), auditor_pref.get(f.auditor_name, 0), len(f.details or ""))
                if curr_score > prev_score:
                    deduped[prev_idx] = f

        return deduped

    def scan(
        self,
        target_path: Optional[Path] = None,
        scan_env: bool = False,
        enable_reachability: bool = True,
        skip_llm: Optional[bool] = None,
        min_severity: Optional[str] = None,
        modules: Optional[List[str]] = None,
        ai_limit: Optional[int] = None,
        exclude: Optional[List[str]] = None,
        diff_base: Optional[str] = None,
        rules_file: Optional[Path] = None,
        progress_callback: Optional[Callable[[str, Optional[int], Optional[int]], None]] = None,
    ) -> ScanReport:
        if skip_llm is None:
            skip_llm = False

        target_str = str(target_path) if target_path else ("<environment>" if scan_env else ".")
        report = ScanReport(target_path=target_str, diff_base=diff_base)

        # Optional incremental PR diff scope
        changed_map: Optional[Dict[str, set]] = None
        if diff_base and target_path and target_path.exists():
            changed_map = get_changed_lines(target_path, diff_base)
            if not changed_map:
                report.auditors_run = [a.name for a in get_auditors_by_selection(modules)]
                if progress_callback:
                    progress_callback("No changed files in diff scope.", None, None)
                return report

        # Load .agentradarignore + CLI --exclude patterns cleanly for this scan
        ignore_patterns = BaseAuditor.load_ignore_patterns(target_path, extra_patterns=exclude)
        BaseAuditor.set_exclude_context(target_path, ignore_patterns)

        try:
            # 1. Resolve and instantiate active auditors
            auditors = get_auditors_by_selection(modules)
            if rules_file:
                from .auditors.custom_rule_auditor import CustomRuleAuditor

                auditors.append(CustomRuleAuditor(Path(rules_file)))
            context: Dict[str, Any] = {"db": self.db}
            total_auditors = len(auditors)

            auditor_labels = {
                "DependencyAuditor": "Dependencies & AST Reachability",
                "InsecureToolAuditor": "Agent Tools & Dynamic Command Sinks",
                "SSRFAuditor": "HTTP Retrieval & SSRF Protection",
                "SandboxAuditor": "Sandbox Isolation & Host REPL",
                "MemoryStateAuditor": "Memory Storage & Deserialization",
                "XSSAuditor": "Agent UI & Output XSS Vulnerabilities",
                "FileWorkspaceAuditor": "Workspace Path Traversal & File Operations",
                "CredentialLeakAuditor": "LLM API Key & Environment Secret Leak",
                "RunawayAgentAuditor": "Autonomous Loops & Runaway Execution Bounds",
                "AgentAuthAuditor": "API Route Authentication & Authorization",
                "RCEAuditor": "General RCE (torch.load / Deser / ZMQ / SSTI)",
                "ParityGapDetector": "Monorepo Security Parity & CORS Watermarks",
                "CustomRuleAuditor": "Custom YAML Security Rules",
            }

            # 2. Run each auditor module
            for idx, auditor in enumerate(auditors, 1):
                lbl = auditor_labels.get(auditor.name, auditor.name)
                if progress_callback:
                    progress_callback(f"Auditing {lbl} [{idx}/{total_auditors}]", idx, total_auditors)

                findings = auditor.audit(
                    target_path=target_path,
                    scan_env=scan_env,
                    enable_reachability=enable_reachability,
                    min_severity=min_severity,
                    context=context,
                )

                report.findings.extend(findings)
                report.auditors_run.append(auditor.name)

                # Sync legacy fields if DependencyAuditor ran
                if isinstance(auditor, DependencyAuditor):
                    report.total_dependencies = len(auditor.discovered_dependencies)
                    report.vulnerable_matches = auditor.vulnerable_matches
                    report.safe_dependencies = auditor.safe_dependencies

            # 2.5 Deduplicate overlapping findings across auditors (e.g. pickle.loads in RCE & Memory)
            report.findings = self.deduplicate_findings(report.findings)

            # 2.6 Narrow to changed files/lines when --diff is active
            if changed_map is not None:
                report.findings = filter_findings_by_diff(report.findings, changed_map)

            # 2.7 Build lightweight Attack Surface Topology
            report.topology = TopologyBuilder.build(target_path=target_path, findings=report.findings)
        finally:
            BaseAuditor.clear_exclude_context()

        # 3. Optional Tier 3: RAG-Enhanced LLM Context Enrichment for High-Severity Findings
        if not skip_llm:
            dep_matches = [
                m for m in report.vulnerable_matches
                if m.status == "REACHABLE" and m.reachability
            ]
            code_findings = [
                f for f in report.findings
                if f.auditor_name != "DependencyAuditor" and f.severity.upper() in ("CRITICAL", "HIGH", "MEDIUM")
            ]
            if ai_limit is not None:
                code_findings = code_findings[:ai_limit]

            total_ai = len(dep_matches) + len(code_findings)
            ai_step = 0
            grand_total = total_auditors + total_ai

            # Enrich reachable dependency matches with RAG threat intelligence
            for match in dep_matches:
                ai_step += 1
                if progress_callback:
                    progress_callback(
                        f"AI Deep Audit [RAG+LLM]: {match.dependency.name} ({match.cve.cve_id}) [{ai_step}/{total_ai}]",
                        total_auditors + ai_step,
                        grand_total,
                    )

                finding = match.reachability.findings[0] if match.reachability.findings else None
                snippet_sample = finding.code_snippet if finding else ""
                location = f"{finding.file_path}:{finding.line_number}" if finding else "Unknown"
                root_cause = (
                    match.cve.classification.root_cause_summary
                    if match.cve.classification
                    else match.cve.title
                )
                sinks = [s.symbol for s in match.reachability.dangerous_sinks_found]

                # Retrieve RAG cases
                rag_query = f"{match.dependency.name} {match.cve.title} {root_cause} {snippet_sample}"
                rag_cases = self._retrieve_rag_context(rag_query, limit=5)
                code_lang = "typescript" if location.endswith((".ts", ".tsx", ".js", ".mjs")) else "python"

                audit_res = self.llm_judge.audit_reachability(
                    cve_id=match.cve.cve_id,
                    title=match.cve.title,
                    root_cause=root_cause,
                    package=match.dependency.name,
                    location=location,
                    snippet=snippet_sample,
                    sinks=sinks,
                    rag_context=rag_cases,
                    code_lang=code_lang,
                )

                match.exploitation_hypothesis = audit_res.get("analysis")
                match.llm_verdict = audit_res.get("verdict")
                match.llm_remediation = audit_res.get("remediation")

                # Also update corresponding AuditFinding
                for f in report.findings:
                    if f.cve_id == match.cve.cve_id:
                        f.llm_verdict = match.llm_verdict
                        f.llm_analysis = match.exploitation_hypothesis
                        f.llm_remediation = match.llm_remediation
                        f.rag_references = audit_res.get("rag_references", [])

            # Enrich code-level findings across Tool, SSRF, Sandbox, Memory
            for f in code_findings:
                ai_step += 1
                if progress_callback:
                    progress_callback(
                        f"AI Deep Audit [RAG+LLM]: {f.auditor_name} ({f.id}) [{ai_step}/{total_ai}]",
                        total_auditors + ai_step,
                        grand_total,
                    )

                code_lang = "typescript" if f.file_path.endswith((".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs")) else "python"
                file_context = ""
                try:
                    fpath = Path(f.file_path)
                    if fpath.is_file():
                        content_head = fpath.read_text(encoding="utf-8", errors="ignore")[:600]
                        import_tokens = re.findall(r"(?:import|from)\s+([a-zA-Z0-9_-]+)", content_head)
                        if import_tokens:
                            file_context = " ".join(import_tokens)
                except Exception:
                    pass

                rag_query = f"{file_context} {f.auditor_name} {f.title} {f.category} {f.code_snippet}"
                rag_cases = self._retrieve_rag_context(rag_query, limit=5)

                audit_res = self.llm_judge.audit_reachability(
                    cve_id=f.id,
                    title=f.title,
                    root_cause=f.details,
                    package=f.auditor_name,
                    location=f"{f.file_path}:{f.line_number}",
                    snippet=f.code_snippet,
                    sinks=[f.title],
                    rag_context=rag_cases,
                    code_lang=code_lang,
                )
                f.llm_verdict = audit_res.get("verdict")
                f.llm_analysis = audit_res.get("analysis")
                f.llm_remediation = audit_res.get("remediation")
                f.rag_references = audit_res.get("rag_references", [])

        if progress_callback:
            progress_callback("Compiling security scan report...", None, None)

        return report

