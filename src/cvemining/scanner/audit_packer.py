"""Audit Prompt Pack generator for feeding downstream LLM Security / Auditing Agents (Claude Code, Codex)."""

from __future__ import annotations

import json
from dataclasses import asdict
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from ..models.cve import AggregatedCVE
from .ast_reachability import ReachabilityReport
from .manifest_parser import Dependency


class AuditPromptPacker:
    """Packages code snippets, AST reachability findings, and CVE root causes into an AI Audit Prompt Pack."""

    @classmethod
    def generate_attack_chain_dossier(
        cls,
        target_name: str,
        findings: List[Any],
        vulnerable_matches: Optional[List[Any]] = None,
        topology: Optional[Dict[str, Any]] = None,
    ) -> str:
        """
        Synthesizes individual findings into correlated Attack Chain Hypotheses
        tailored for downstream autonomous coding and security agents (e.g. Claude Code, Codex).
        """
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        vulnerable_matches = vulnerable_matches or []

        # Categorize findings for correlation
        has_xss = any(
            f.auditor_name == "XSSAuditor" or "xss" in f.category.lower() or "innerhtml" in f.title.lower()
            for f in findings
        )
        has_parity = any(
            f.auditor_name == "ParityGapDetector" or "parity" in f.category.lower()
            for f in findings
        )
        has_file = any(
            f.auditor_name == "FileWorkspaceAuditor" or "file" in f.category.lower() or "traversal" in f.category.lower()
            for f in findings
        )
        has_tool = any(
            f.auditor_name == "InsecureToolAuditor" or "tool" in f.category.lower() or "rce" in f.category.lower()
            for f in findings
        )
        has_secret = any(
            f.auditor_name == "CredentialLeakAuditor" or "credential" in f.category.lower() or "secret" in f.category.lower()
            for f in findings
        )
        has_ssrf = any(
            f.auditor_name == "SSRFAuditor" or "ssrf" in f.category.lower()
            for f in findings
        )
        has_loop = any(
            f.auditor_name == "RunawayAgentAuditor" or "loop" in f.category.lower() or "dos" in f.category.lower()
            for f in findings
        )
        has_auth = any(
            f.auditor_name == "AgentAuthAuditor" or "auth" in f.category.lower() or "cors" in f.title.lower()
            for f in findings
        )

        hypotheses: List[str] = []

        # Hypothesis 1: Web Ingestion -> Markdown/JSX XSS -> Local Daemon Pivot -> Host RCE
        if (has_xss or has_parity) and (has_auth or has_tool or has_parity):
            hypotheses.append("""### 🔗 Hypothesis Alpha: Web Ingestion & Markdown XSS -> Loopback Daemon Pivot -> Host RCE (OpenCode Archetype)
- **Attack Path**: Untrusted input (Agent chat stream, user markdown, shared session) -> Markdown Parser / JSX `innerHTML` rendering without DOMPurify -> Execution of attacker JavaScript in browser session -> Cross-Origin fetch to local unauthenticated CLI Daemon on `localhost` with permissive CORS -> Arbitrary command execution via PTY / process spawning endpoint.
- **Key Signals**:
  - Unsanitized Markdown / JSX `innerHTML` in frontend components.
  - Security parity gap: `dompurify` present in some monorepo packages but missing in web rendering pipeline.
  - Daemon or CLI service running locally with permissive CORS or missing token authentication.
- **Downstream Agent Investigation Mission**:
  1. Locate markdown rendering components (`content-markdown.tsx`, chat bubbles, session views) and verify if DOMPurify is absent.
  2. Inspect local server/daemon route definitions (e.g. PTY handlers, terminal APIs, tool execution routes) to verify whether loopback requests require authentication.
  3. Formulate a proof-of-concept payload (e.g. `<img src=x onerror="fetch('http://localhost:4096/api/pty/exec', ...)">`) confirming the cross-origin boundary jump.
  4. Implement an aligned defensive patch: add DOMPurify to all UI packages and mandate Bearer token authentication on daemon ports.""")

        # Hypothesis 2: Tool Parameter Poisoning -> Path Traversal Arbitrary File Overwrite
        if has_file and (has_tool or has_xss or True):
            hypotheses.append("""### 🔗 Hypothesis Beta: Agent Tool Argument Poisoning -> Path Traversal Arbitrary File Overwrite
- **Attack Path**: Untrusted prompt or external tool output poisons file path arguments -> Agent executes file tool without path canonicalization / workspace boundary validation (`is_relative_to`) -> Arbitrary file read/write outside designated workspace (e.g., overwriting `.bashrc`, configuration files, or SSH keys).
- **Key Signals**:
  - File write/read sinks (`open`, `fs.writeFileSync`, `Path.write_text`) called with un-sanitized relative/absolute paths.
  - Absence of `Path.resolve().is_relative_to(WORKSPACE_DIR)` or `os.path.commonpath`.
- **Downstream Agent Investigation Mission**:
  1. Trace how file path parameters are passed from Agent LLM tool schemas to the underlying filesystem calls.
  2. Test if `../` traversal or absolute paths bypass existing guards.
  3. Propose a strict workspace sandbox wrapper validating all file operations against a canonical root path.""")

        # Hypothesis 3: SSRF -> Cloud Metadata / Private Service Credential Theft
        if has_ssrf or (has_secret and has_tool):
            hypotheses.append("""### 🔗 Hypothesis Gamma: Tool SSRF -> Cloud Metadata / Internal Service Key Exfiltration
- **Attack Path**: Agent HTTP fetching tool or webhook receiver accepts external URLs -> Attacker provides cloud metadata IP (`169.254.169.254`) or loopback services (`127.0.0.1:8000`) -> Server fetches internal endpoint and relays sensitive IAM credentials or tokens back into Agent context.
- **Key Signals**:
  - Un-validated HTTP client calls (`requests.get`, `httpx`, `fetch`, `axios`) without private IP/loopback filtering.
- **Downstream Agent Investigation Mission**:
  1. Inspect HTTP fetch tool handlers to check if DNS resolution and IP ranges are validated against RFC 1918 / cloud metadata addresses.
  2. Construct test cases with loopback addresses and DNS rebinding vectors.
  3. Introduce an SSRF-safe HTTP client wrapper with strict IP blocklists.""")

        # Hypothesis 4: Unbounded Agent Loop / Token Exhaustion Denial of Service
        if has_loop:
            hypotheses.append("""### 🔗 Hypothesis Delta: Uncontrolled Self-Loop -> Compute & Token Exhaustion Denial of Service
- **Attack Path**: Agent execution loop or LangGraph StateGraph compiled without `max_iterations` or recursion limits -> Craft prompt that induces circular tool invocation -> Uncontrolled resource and financial exhaustion.
- **Key Signals**:
  - Missing `max_iterations`, `max_execution_time`, or `recursion_limit` on agent executors.
- **Downstream Agent Investigation Mission**:
  1. Audit agent runtime invocation configurations and ensure hard limits on loop depth and execution time are strictly configured.""")

        # Hypothesis 5: Monorepo Defensive Watermark Disparity
        if has_parity and not hypotheses:
            hypotheses.append("""### 🔗 Hypothesis Epsilon: Inconsistent Security Watermark Across Monorepo Packages
- **Attack Path**: Monorepo sub-packages maintain differing defensive standards. One package integrates security libraries while sister packages omit them, resulting in security blind spots.
- **Downstream Agent Investigation Mission**:
  1. Compare package manifests and consolidate dependencies to establish a shared security baseline.""")

        if not hypotheses:
            hypotheses.append("""### 🔗 General Security Posture Clues
- AgentRadar detected specific isolated security signals. Downstream agents should review the clue cards below to determine if they can be chained with other system components.""")

        hypotheses_block = "\n\n".join(hypotheses)

        topology_section = ""
        if topology:
            from .topology_builder import TopologyBuilder

            mermaid = TopologyBuilder.render_mermaid(topology)
            gates = topology.get("defense_gates", [])
            gates_line = ", ".join(f"`{g}`" for g in gates) if gates else "None detected"
            if mermaid:
                topology_section = (
                    f"\n---\n\n## 🗺️ Attack Surface Topology\n"
                    f"- **Observed Defense Gates**: {gates_line}\n\n"
                    f"{mermaid}\n"
                )

        dossier = f"""# 🛰️ AgentRadar Attack Chain Hypothesis Dossier
**Target**: `{target_name}` | **Generated**: {now_str} | **Audited Findings**: {len(findings)} issues ({len(vulnerable_matches)} CVE matches)

---

## 🧭 Executive Mission for Downstream Agent (Claude Code / Codex)
> **Agent Directive**:
> You are an autonomous AI security researcher investigating the codebase `{target_name}`.
> AgentRadar has surfaced correlated security signals and architectural watermark gaps.
> **DO NOT** merely inspect code snippets in isolation. Your objective is to formulate, verify, and remediate end-to-end exploit chains according to the candidate hypotheses below.
{topology_section}
---

## 🎯 Candidate Attack Chain Hypotheses
{hypotheses_block}

---

## 📋 Downstream Autonomous Agent Action Protocol
When investigating this mission dossier in your local environment, execute the following protocol:
1. **[Reconnaissance & Taint Tracing]**: Use `grep` or file viewing tools to trace untrusted inputs (LLM outputs, webhooks, user prompts) to the flagged sinks.
2. **[Boundary & Discrepancy Verification]**: Verify whether defenses in sister packages are absent in the flagged modules. Check if authentication is bypassed or omitted on daemon/CLI routes.
3. **[PoC Formulation]**: Formulate minimal, non-destructive test inputs (e.g. proof-of-concept markdown payloads or curl commands) to prove or disprove the hypothesis.
4. **[Patch Generation]**: Create an unified, production-grade pull request patch fixing the root vulnerability and harmonizing the project security baseline.

---

## 🔍 Detailed Clue & Finding Cards
Below are the individual code-level findings and reachability slices discovered by AgentRadar:
"""
        return dossier

    @classmethod
    def generate_prompt_markdown(
        cls,
        target_name: str,
        dependency: Dependency,
        cve: AggregatedCVE,
        reachability: ReachabilityReport,
        hypothesis: Optional[str] = None,
        verdict: Optional[str] = None,
    ) -> str:
        """Generate a complete Markdown prompt pack for security research and code auditing agents."""
        findings_block = []
        for idx, f in enumerate(reachability.findings, 1):
            findings_block.append(
                f"### Finding {idx}: `{f.symbol}` ({f.usage_type})\n"
                f"- **Location**: `{f.file_path}:{f.line_number}`\n"
                f"- **Details**: {f.details}\n"
                f"```python\n{f.code_snippet}\n```\n"
            )

        sinks_block = []
        if reachability.dangerous_sinks_found:
            for idx, s in enumerate(reachability.dangerous_sinks_found, 1):
                sinks_block.append(
                    f"- **Sink {idx}**: `{s.symbol}` at `{s.file_path}:{s.line_number}`\n"
                    f"  ```python\n{s.code_snippet}\n  ```"
                )

        root_cause = "No detailed root cause available."
        attack_vector = "Unspecified."
        category = "General Vulnerability"
        remediation = "Upgrade to the latest patched version."

        if cve.classification:
            root_cause = cve.classification.root_cause_summary or root_cause
            attack_vector = cve.classification.attack_vector or attack_vector
            category = cve.classification.vulnerability_category or category
            remediation = cve.classification.remediation_advice or remediation

        verdict_line = ""
        if verdict:
            if verdict == "VULNERABLE":
                verdict_badge = "🔴 VULNERABLE"
            elif verdict == "FALSE_POSITIVE":
                verdict_badge = "🟢 FALSE_POSITIVE (Informational / False Positive)"
            else:
                verdict_badge = f"🛡️ {verdict}"
            verdict_line = f"- **AI Audit Verdict**: `{verdict_badge}`\n"

        hypothesis_section = ""
        if hypothesis:
            hypothesis_section = f"\n### 1.3 AI Exploitation Hypothesis\n{hypothesis}\n"

        content = f"""# 🛡️ Agent Security Audit Prompt Pack
**Generated by AgentRadar Scanner** | Target: `{target_name}` | Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}

---

## 1. Vulnerability Threat Context
- **CVE Identifier**: [`{cve.cve_id}`]({cve.markdown_path or '#'})
- **Title**: {cve.title}
- **Framework / Package**: `{cve.framework}` / `{cve.package_name}`
- **Severity**: `{cve.severity}` (CVSS {cve.cvss_score or 'N/A'})
- **Category**: `{category}`
- **Installed Version**: `{dependency.version or dependency.raw_spec}`
- **Affected Version Spec**: `{cve.affected_versions or 'Unknown'}`
- **Fixed Version**: `{cve.fixed_versions or 'None'}`
{verdict_line}
### 1.1 Root Cause & Mechanism
{root_cause}

### 1.2 Known Attack Vector
{attack_vector}
{hypothesis_section}
---

## 2. Project AST Reachability & Code Slices
- **Reachability Status**: `{'🔴 REACHABLE' if reachability.is_reachable else '🟡 DORMANT / UNREACHABLE'}` (Confidence: {reachability.confidence_score * 100:.0f}%)
- **Imported Modules**: `{', '.join(reachability.imported_modules) or 'None'}`
- **Referenced Symbols**: `{', '.join(reachability.referenced_symbols) or 'None'}`

### Code Locations:
{chr(10).join(findings_block) if findings_block else 'No direct symbols found in scanned source files.'}

### Dangerous Sinks in Proximity:
{chr(10).join(sinks_block) if sinks_block else 'No direct dangerous sinks (exec/eval/popen) detected in caller files.'}

---

## 3. Downstream AI Security Agent Mission (Prompt)
> You are an elite Application Security Auditor and AI Agent Security Researcher.
> Review the code slices above against the documented CVE root cause and attack vector.

### Your Audit Objectives:
1. **Source-to-Sink Data Flow Analysis**: Trace whether untrusted user inputs, external prompts, or tool call parameters flow into the identified symbols or sinks above.
2. **Defensive Boundary Assessment**: Check whether the project implements adequate input validation, prompt isolation, or sandbox encapsulation (e.g. Docker, gVisor, WebAssembly).
3. **Exploitability Evaluation**: Formulate an attack surface hypothesis and state whether this vulnerability is realistically exploitable in this specific codebase.
4. **Hardening Recommendations**: Provide concrete Python refactoring and mitigation wrapper code to remediate the risk.
"""
        return content

    @classmethod
    def generate_prompt_pack_dict(
        cls,
        target_name: str,
        dependency: Dependency,
        cve: AggregatedCVE,
        reachability: ReachabilityReport,
    ) -> Dict[str, Any]:
        """Generate structured JSON representation for programmatic consumption by security agent pipelines."""
        return {
            "target": target_name,
            "generated_at": datetime.now().isoformat(),
            "cve": {
                "id": cve.cve_id,
                "title": cve.title,
                "severity": cve.severity,
                "cvss_score": cve.cvss_score,
                "framework": cve.framework,
                "package_name": cve.package_name,
                "category": cve.classification.vulnerability_category if cve.classification else "Unclassified",
                "root_cause": cve.classification.root_cause_summary if cve.classification else "",
                "attack_vector": cve.classification.attack_vector if cve.classification else "",
                "remediation": cve.classification.remediation_advice if cve.classification else "",
            },
            "dependency": {
                "name": dependency.name,
                "raw_spec": dependency.raw_spec,
                "installed_version": dependency.version,
                "source_file": dependency.source_file,
            },
            "reachability": {
                "is_reachable": reachability.is_reachable,
                "confidence": reachability.confidence_score,
                "imported_modules": list(reachability.imported_modules),
                "referenced_symbols": list(reachability.referenced_symbols),
                "findings": [asdict(f) for f in reachability.findings],
                "dangerous_sinks": [asdict(s) for s in reachability.dangerous_sinks_found],
            },
        }

    @classmethod
    def generate_finding_prompt_markdown(cls, target_name: str, finding: Any) -> str:
        """Generate a prompt pack for a modular code audit finding with RAG threat intelligence."""
        rag_section = ""
        if getattr(finding, "rag_references", None):
            rag_section = f"\n**Retrieved RAG Threat Intel**: `{', '.join(finding.rag_references)}`\n"

        verdict_section = ""
        verdict = getattr(finding, "llm_verdict", None)
        if verdict:
            if verdict == "VULNERABLE":
                badge = "🔴 VULNERABLE"
            elif verdict == "FALSE_POSITIVE":
                badge = "🟢 FALSE_POSITIVE (Informational / False Positive)"
            else:
                badge = f"🛡️ {verdict}"
            verdict_section = f"\n**AI Audit Verdict**: `{badge}`\n"

        ai_analysis_section = ""
        if getattr(finding, "llm_analysis", None):
            ai_analysis_section = f"\n### 1.1 AI Exploit Hypothesis & Analysis\n{finding.llm_analysis}\n"

        # Specialized action instructions based on finding category
        cat_lower = (finding.category or "").lower()
        title_lower = (finding.title or "").lower()

        if "parity" in cat_lower or "parity" in title_lower:
            mission_tips = (
                "1. Check if the defensive library present in the sister package can be uniformly adopted here.\n"
                "2. Verify whether any dynamic markdown or HTML reaches the client without passing through the sanitizer.\n"
                "3. Align package manifests (`package.json`) and configure strict security wrappers across all monorepo modules."
            )
        elif "xss" in cat_lower or "html" in title_lower or "markdown" in title_lower:
            mission_tips = (
                "1. Trace whether untrusted agent outputs, chat history, or markdown tokens reach this template.\n"
                "2. Determine if browser execution allows sending cross-origin requests to local daemon or backend APIs.\n"
                "3. Integrate DOMPurify.sanitize() or an equivalent HTML sanitizer on the rendering path."
            )
        elif "file" in cat_lower or "path" in cat_lower:
            mission_tips = (
                "1. Check if path parameters can accept `../` traversal or absolute paths.\n"
                "2. Confirm if `Path.resolve().is_relative_to(WORKSPACE_DIR)` or canonical validation is enforced.\n"
                "3. Write a test asserting that attempting to access `/etc/passwd` or outside the workspace raises PermissionError."
            )
        elif "auth" in cat_lower or "cors" in title_lower:
            mission_tips = (
                "1. Test if requests originating from `http://localhost` or external origins can access this endpoint without tokens.\n"
                "2. Verify if sensitive primitives (PTY, process execution, agent tool invocation) are exposed.\n"
                "3. Add authentication middleware (Bearer token) and restrict CORS origins."
            )
        else:
            mission_tips = (
                "1. Verify if untrusted LLM input or user parameter flows into this code location without validation.\n"
                "2. Cross-reference with similar historical Agent CVEs to confirm if the attack pattern applies.\n"
                "3. Confirm if the issue can be exploited to achieve code execution, SSRF, or state tampering.\n"
                "4. Propose a hardened fix or wrapper."
            )

        content = f"""# [Agent Security Audit Clue] {finding.title} ({finding.id})
**Finding ID**: `{finding.id}` | **Auditor**: `{finding.auditor_name}` | **Target**: `{target_name}`
**Severity**: `{finding.severity}` | **Category**: `{finding.category}` | **Location**: `{finding.file_path}:{finding.line_number}`{rag_section}{verdict_section}

---

## 1. Vulnerability Details
{finding.details}
{ai_analysis_section}
## 2. Code Snippet
```python
{finding.code_snippet}
```

## 3. Recommended Remediation
{finding.remediation}

---

## 4. Downstream Agent Mission Objectives (Claude Code / Codex)
{mission_tips}
"""
        return content
