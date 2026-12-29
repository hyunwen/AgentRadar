"""Layer 3: LLM Judge & Classifier for semantic verification and enrichment."""

from __future__ import annotations

import json
import logging
import re
from typing import Optional

try:
    from openai import OpenAI
    HAS_OPENAI = True
except Exception:
    OpenAI = None
    HAS_OPENAI = False

from ..config import settings
from ..models.cve import RawAdvisory
from ..models.classification import LLMClassificationResult, VulnerabilityCategory

logger = logging.getLogger(__name__)

SYSTEM_PROMPT = """You are an expert AI & LLM Agent Security Researcher.
Your mission is to evaluate security vulnerability (CVE) advisories and determine if they are genuinely related to Large Language Model (LLM) Agents, Autonomous Agents, Multi-Agent systems, LLM Orchestration frameworks (e.g. LangChain, AutoGen, CrewAI, Dify, Flowise, LlamaIndex), or Agent sandboxes/tools.

Key guidelines:
1. Distinguish real LLM/Agent vulnerabilities from non-AI software (e.g., Reject SNMP Agent, Windows Update Agent, Citrix Agent, User-Agent header parser bugs).
2. For true LLM Agent vulnerabilities, categorize into one of:
   - "Prompt Injection / Jailbreak"
   - "Insecure Tool Call / Tool Abuse"
   - "Remote Code Execution (RCE) / Sandbox Escape"
   - "Memory / Context Poisoning"
   - "SSRF / Unrestricted Network Access"
   - "Sensitive Data / Key Leakage"
   - "Denial of Service (Resource Exhaustion)"
   - "Improper Authorization / Access Control"
   - "SQL / Vector DB Injection"
   - "Other Agent Vulnerability"
3. Provide root_cause_summary and remediation_advice in clear, professional English.
4. Output MUST be valid JSON conforming strictly to the requested schema.
"""

USER_PROMPT_TEMPLATE = """Please evaluate the following vulnerability:

[CVE ID]: {cve_id}
[Source ID]: {source_id}
[Title]: {title}
[Affected Packages]: {packages}
[Description]:
{description}

Respond ONLY with a valid JSON object matching this schema:
{{
  "is_llm_agent_related": true/false,
  "confidence": 0.0 - 1.0,
  "agent_framework": "Name of framework (e.g. LangChain, AutoGen, Flowise, Dify, Ollama, etc.)",
  "vulnerability_category": "One of the canonical categories",
  "attack_vector": "Concise summary of how the attack is triggered",
  "root_cause_summary": "1-3 sentences in English analyzing root cause",
  "remediation_advice": "Specific, actionable remediation and mitigation advice in English",
  "reasoning": "Brief explanation of your classification in English"
}}
"""

REACHABILITY_SYSTEM_PROMPT = """You are an elite Application Security Auditor and AI Agent Security Researcher.
Your mission is to audit whether a specific project code snippet actively exposes a documented vulnerability or anti-pattern in an LLM Agent component.
Compare the code against any [Retrieved Threat Intelligence / Similar Historical Agent CVEs] provided via RAG to evaluate if this code reproduces similar bypasses or attack vectors.

Analyze:
1. Source-to-Sink Data Flow: Does untrusted user input or prompt flow into the affected component or dangerous sink?
2. Defensive Controls: Does the code implement validation, sandboxing, or sanitization?
3. Real-world Exploitability: Is this a genuine reachable risk (VULNERABLE), or safe/dormant (FALSE_POSITIVE)?

Output strictly valid JSON matching this schema:
{
  "is_exploitable": true/false,
  "confidence": 0.0 - 1.0,
  "verdict": "VULNERABLE" | "FALSE_POSITIVE" | "HARDENED",
  "analysis": "1-3 concise sentences analyzing the data flow and exploitability",
  "remediation": "Specific code modification or mitigation advice"
}
"""

REACHABILITY_USER_TEMPLATE = """Please audit this code finding:

[Target Component]: {package} (Finding ID: {cve_id})
[Vulnerability Title]: {title}
[Known Root Cause / Details]: {root_cause}
[File Location]: {location}
[Dangerous Sinks Detected]: {sinks}

{rag_section}
[Code Snippet]:
```{code_lang}
{snippet}
```
"""



class LLMJudge:
    """Evaluates vulnerabilities via an OpenAI-compatible endpoint or heuristic fallback."""

    def __init__(self, api_key: Optional[str] = None, base_url: Optional[str] = None):
        self.api_key = api_key or settings.openai_api_key
        self.base_url = base_url or settings.openai_base_url
        self.client: Optional[OpenAI] = None
        if self.api_key and HAS_OPENAI and OpenAI is not None:
            try:
                self.client = OpenAI(api_key=self.api_key, base_url=self.base_url)
            except Exception as e:
                logger.warning(f"Could not initialize OpenAI client: {e}")

    def _heuristic_fallback(self, advisory: RawAdvisory, framework_hint: Optional[str] = None) -> LLMClassificationResult:
        """Deterministic heuristic classifier with strict priority ordering when LLM API is unavailable."""
        text = f"{advisory.title} {advisory.summary} {advisory.description}".lower()
        title_lower = f"{advisory.title} {advisory.summary}".lower()

        # Check framework hint or infer from text
        framework = framework_hint or "Unknown"
        if framework.lower() in ("open-webui", "open_webui", "open webui"):
            framework = "Open WebUI"
        if framework == "Unknown":
            for fw in ["LangChain", "AutoGen", "CrewAI", "MetaGPT", "Dify", "Flowise", "LlamaIndex", "LiteLLM", "vLLM", "SGLang", "Ollama", "Chroma", "Open WebUI"]:
                if fw.lower() in text or fw.lower() in [p.lower() for p in advisory.affected_packages]:
                    framework = fw
                    break

        # Category heuristics (title-weighted, strict specificity order to avoid over-classifying as RCE)
        category = VulnerabilityCategory.OTHER.value
        root_cause = "Potential security flaw caused by insufficient input or execution context validation."
        advice = "Upgrade to the latest patched release, enforce strict input validation, and restrict component permissions."
        vector = "Attacker crafts malicious input"

        def has_any(hay: str, terms: list[str]) -> bool:
            return any(t in hay for t in terms)

        def has_re(hay: str, pat: str) -> bool:
            return bool(re.search(pat, hay))

        if has_any(title_lower, ["prompt injection", "jailbreak", "indirect prompt"]) or has_any(text, ["indirect prompt injection", "prompt injection"]):
            category = VulnerabilityCategory.PROMPT_INJECTION.value
            vector = "Attacker injects prompt instructions to bypass model guardrails"
            root_cause = "Model directly concatenates and executes untrusted external prompt inputs without separation."
            advice = "Enforce strict input pre-filtering, isolate user input from system instructions, and implement security guardrails."
        elif has_any(title_lower, ["sql injection", "sqli", "cypher injection"]) or has_re(text, r"\bsql injection\b|\bsqli\b|\bcypher injection\b"):
            category = VulnerabilityCategory.SQL_INJECTION.value
            vector = "Crafted query parameters manipulate database or vector store queries"
            root_cause = "User or agent-generated inputs are concatenated directly into database queries without parameterization."
            advice = "Use parameterized queries/prepared statements and strict input schema validation."
        elif has_any(title_lower, ["ssrf", "server-side request forgery"]) or has_re(text, r"\bssrf\b|server-side request forgery|169\.254\.169\.254"):
            category = VulnerabilityCategory.SSRF.value
            vector = "Inducing agent web fetching or retrieval tools to access internal network addresses"
            root_cause = "Agent network request tools do not restrict private intranet IP ranges or cloud metadata services."
            advice = "Deploy outbound network firewalls and block private IP ranges (127.0.0.1, 10.0.0.0/8, 169.254.0.0/16)."
        elif has_any(title_lower, ["cross-site scripting", "stored xss", "reflected xss", "dom xss", "html injection"]) or has_re(title_lower, r"\bxss\b"):
            category = VulnerabilityCategory.OTHER.value
            vector = "Malicious HTML/Markdown/script payload rendered unescaped in the UI"
            root_cause = "Untrusted user or LLM-generated output is rendered into the DOM without HTML sanitization (e.g. DOMPurify)."
            advice = "Sanitize all rendered HTML/Markdown using DOMPurify and enforce a strict Content Security Policy (CSP)."
        elif has_any(title_lower, ["denial of service", "resource exhaustion", "unbounded memory", "decompression", "reachable assertion", "infinite loop", "redos"]) or has_re(title_lower, r"\bdos\b"):
            category = VulnerabilityCategory.DOS.value
            vector = "Crafted requests trigger excessive CPU, memory, or crash conditions"
            root_cause = "Missing resource budgets, input size caps, or iteration limits allow unauthenticated service disruption."
            advice = "Enforce strict request size limits, timeouts, memory budgets, and input validation."
        elif has_any(title_lower, ["credential leak", "api key", "secret leak", "information disclosure", "sensitive data", "exfiltration", "weight exfiltration", "leakage"]) or (
            has_any(text, ["api_key", "credential leak", "credential leakage", "secret disclosure"])
            and not has_any(title_lower, ["rce", "remote code execution", "arbitrary code execution"])
        ):
            category = VulnerabilityCategory.SENSITIVE_DATA_LEAKAGE.value
            vector = "Extracting credentials, API keys, model weights, or sensitive context data"
            root_cause = "Secrets, environment variables, or sensitive internal state are exposed without redaction or access control."
            advice = "Manage secrets via secure vaults, redact sensitive fields from responses/logs, and enforce endpoint auth."
        elif has_any(title_lower, ["authorization bypass", "authentication bypass", "missing authorization", "improper authorization", "improper authentication", "insecure permissions", "access control", "privilege escalation", "approval mismatch", "approval bypass", "omit owner authorization"]) or (
            has_any(text, ["authorization bypass", "authentication bypass", "missing authentication", "improper access control"])
            and not has_any(title_lower, ["rce", "remote code execution", "arbitrary code execution", "command injection", "code injection"])
        ):
            category = VulnerabilityCategory.AUTHORIZATION_BYPASS.value
            vector = "Bypassing authentication, approval checks, or access control boundaries"
            root_cause = "Protected routes, tools, or admin operations lack strict authentication/authorization enforcement."
            advice = "Require authenticated session/token verification and enforce least-privilege RBAC on every sensitive endpoint."
        elif has_any(title_lower, ["memory poisoning", "context poisoning", "cache poisoning"]):
            category = VulnerabilityCategory.MEMORY_POISONING.value
            vector = "Corrupting persistent agent memory, RAG store, or cache with attacker-controlled data"
            root_cause = "Agent memory or cache keys lack integrity validation and tenant isolation."
            advice = "Isolate memory/cache namespaces per tenant and validate provenance before persisting state."
        elif has_any(title_lower, ["tool call", "tool abuse", "tool execution", "insecure tool", "command injection", "shell injection", "argument injection", "cron tool"]):
            category = VulnerabilityCategory.INSECURE_TOOL_CALL.value
            vector = "Tricking agent into invoking sensitive tools or injecting shell/command arguments"
            root_cause = "Agent tool execution passes LLM- or user-controlled arguments without strict schema/allowlist validation."
            advice = "Avoid shell=True, enforce strict argument allowlists, and require human-in-the-loop approval for risky tools."
        elif has_any(title_lower, ["remote code execution", "arbitrary code execution", "code injection", "sandbox escape", "sandbox bypass", "deserialization", "pickle", "torch.load", "weights_only", "ssti", "template injection", "path traversal", "directory traversal", "arbitrary file write", "arbitrary file read", "arbitrary file upload", "arbitrary file overwrite"]) or has_re(title_lower, r"\brce\b") or has_re(text, r"\bremote code execution\b|\barbitrary code execution\b|\bweights_only=false\b|\bpickle\.loads?\b"):
            category = VulnerabilityCategory.RCE_SANDBOX_ESCAPE.value
            vector = "Crafted payloads trigger arbitrary code execution, unsafe deserialization, or filesystem escape"
            root_cause = "Execution environment, deserializer, template engine, or file handler lacks sandboxing and input validation."
            advice = "Upgrade to the patched version, replace pickle/eval/unsafe loaders with safe alternatives, and isolate execution inside containers."
        elif has_any(text, ["denial of service", "resource exhaustion", "unbounded memory", "redos"]) or has_re(text, r"\bdos\b"):
            category = VulnerabilityCategory.DOS.value
            vector = "Crafted requests trigger excessive CPU, memory, or crash conditions"
            root_cause = "Missing resource budgets, input size caps, or iteration limits allow service disruption."
            advice = "Enforce strict request size limits, timeouts, and input validation."
        elif has_any(text, ["leak", "token leak", "credential", "api key"]):
            category = VulnerabilityCategory.SENSITIVE_DATA_LEAKAGE.value
            vector = "Extracting or exposing credentials, API keys, or conversation history"
            root_cause = "Environment variables, credentials, or sensitive memory data are exposed without proper access control."
            advice = "Manage sensitive keys via secure vaults and automatically redact credentials before LLM interaction."

        return LLMClassificationResult(
            is_llm_agent_related=True,
            confidence=0.85,
            agent_framework=framework,
            vulnerability_category=category,
            attack_vector=vector,
            root_cause_summary=root_cause,
            remediation_advice=advice,
            reasoning=f"Classified via deterministic heuristic engine (Framework: {framework}, Category: {category})."
        )

    def judge(self, advisory: RawAdvisory, framework_hint: Optional[str] = None) -> LLMClassificationResult:
        """Analyze advisory using LLM (if configured) or fallback heuristic."""
        if not self.client:
            return self._heuristic_fallback(advisory, framework_hint)

        user_content = USER_PROMPT_TEMPLATE.format(
            cve_id=advisory.cve_id or advisory.source_id,
            source_id=advisory.source_id,
            title=advisory.title,
            packages=", ".join(advisory.affected_packages) if advisory.affected_packages else "None specified",
            description=advisory.description
        )

        try:
            response = self.client.chat.completions.create(
                model=settings.llm_model,
                temperature=settings.llm_temperature,
                response_format={"type": "json_object"},
                messages=[
                    {"role": "system", "content": SYSTEM_PROMPT},
                    {"role": "user", "content": user_content}
                ]
            )
            raw_text = response.choices[0].message.content
            if raw_text:
                parsed_json = json.loads(raw_text)
                return LLMClassificationResult.model_validate(parsed_json)
        except Exception as e:
            logger.warning(f"LLM Judge call failed: {e}. Falling back to heuristic classifier.")

        return self._heuristic_fallback(advisory, framework_hint)

    def audit_reachability(
        self,
        cve_id: str,
        title: str,
        root_cause: str,
        package: str,
        location: str,
        snippet: str,
        sinks: Optional[List[str]] = None,
        rag_context: Optional[List[Dict[str, Any]]] = None,
        code_lang: str = "python",
    ) -> Dict[str, Any]:
        """Evaluate whether a detected code snippet actively exposes a vulnerability, enhanced by RAG threat intelligence."""
        sinks_list = sinks or []

        # Format RAG threat intelligence section
        rag_section = ""
        rag_cves: List[str] = []
        if rag_context:
            rag_lines = ["[Retrieved Threat Intelligence / Similar Historical Agent CVEs (via RAG)]:"]
            for idx, item in enumerate(rag_context, 1):
                cid = item.get("id") or item.get("metadata", {}).get("cve_id", "CVE-UNKNOWN")
                meta = item.get("metadata", {})
                t = meta.get("title", "")
                rc = meta.get("root_cause", "") or meta.get("summary", "")
                vec = meta.get("attack_vector", "")
                rag_cves.append(cid)
                rag_lines.append(f"- Case {idx} ({cid}): {t}")
                if rc:
                    rag_lines.append(f"  * Root Cause: {rc}")
                if vec:
                    rag_lines.append(f"  * Attack Vector / Exploitation: {vec}")
            rag_section = "\n".join(rag_lines) + "\n"

        if not self.client:
            has_sinks = len(sinks_list) > 0
            rag_ref_str = ""
            if rag_cves:
                rag_ref_str = f" Historical precedents ({', '.join(rag_cves[:5])}) indicate high exploitability in similar Agent workflows."

            is_auditor = package.endswith("Auditor")
            display_name = package.replace("Auditor", " Agent Tool") if is_auditor else f"affected '{package}' components"
            remedy = (
                "Sanitize untrusted inputs, avoid dynamic command/code evaluation, and enforce execution sandboxing."
                if is_auditor
                else f"Upgrade {package} to the latest patched version and sandbox dynamic execution."
            )

            return {
                "is_exploitable": has_sinks or bool(rag_context),
                "confidence": 0.88 if (has_sinks and rag_context) else (0.80 if has_sinks else 0.60),
                "verdict": "VULNERABLE" if has_sinks else "POTENTIAL_RISK",
                "analysis": (
                    f"Code directly invokes dangerous sinks ({', '.join(sinks_list)}) in {display_name}. "
                    f"Untrusted inputs reaching this execution path may trigger {cve_id}.{rag_ref_str}"
                    if has_sinks
                    else f"Code references {display_name}.{rag_ref_str} Verify whether untrusted inputs flow into this call."
                ),
                "remediation": remedy,
                "rag_references": rag_cves,
            }

        user_content = REACHABILITY_USER_TEMPLATE.format(
            package=package,
            cve_id=cve_id,
            title=title,
            root_cause=root_cause,
            location=location,
            sinks=", ".join(sinks_list) if sinks_list else "None detected",
            rag_section=rag_section,
            code_lang=code_lang,
            snippet=snippet,
        )

        try:
            response = self.client.chat.completions.create(
                model=settings.llm_model,
                temperature=0.0,
                response_format={"type": "json_object"},
                messages=[
                    {"role": "system", "content": REACHABILITY_SYSTEM_PROMPT},
                    {"role": "user", "content": user_content},
                ],
            )
            raw_text = response.choices[0].message.content
            if raw_text:
                res_json = json.loads(raw_text)
                res_json["rag_references"] = rag_cves
                return res_json
        except Exception as e:
            logger.warning(f"LLM reachability audit failed: {e}. Falling back to heuristic.")

        return {
            "is_exploitable": True,
            "confidence": 0.7,
            "verdict": "VULNERABLE",
            "analysis": f"Potential risk: Code references affected {package} component under {cve_id}.",
            "remediation": "Upgrade package and apply strict input isolation.",
            "rag_references": rag_cves,
        }

