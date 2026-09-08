"""Layer 3: LLM Judge & Classifier for semantic verification and enrichment."""

from __future__ import annotations

import json
import logging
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
        """Deterministic heuristic classifier when LLM API is unavailable."""
        text = f"{advisory.title} {advisory.summary} {advisory.description}".lower()

        # Check framework hint or infer from text
        framework = framework_hint or "Unknown"
        for fw in ["LangChain", "AutoGen", "CrewAI", "MetaGPT", "Dify", "Flowise", "LlamaIndex", "LiteLLM", "vLLM", "Ollama", "Chroma"]:
            if fw.lower() in text or fw.lower() in [p.lower() for p in advisory.affected_packages]:
                framework = fw
                break

        # Category heuristics
        category = VulnerabilityCategory.OTHER.value
        root_cause = "Potential security flaw caused by insufficient input or execution context validation."
        advice = "Upgrade to the latest patched release, enforce strict input validation, and restrict component permissions."
        vector = "Attacker crafts malicious input"

        if "prompt injection" in text or "jailbreak" in text:
            category = VulnerabilityCategory.PROMPT_INJECTION.value
            vector = "Attacker injects prompt instructions to bypass model guardrails"
            root_cause = "Model directly concatenates and executes untrusted external prompt inputs without separation."
            advice = "Enforce strict input pre-filtering, isolate user input from system instructions, and implement security guardrails."
        elif "rce" in text or "code execution" in text or "sandbox" in text or "eval(" in text or "exec(" in text:
            category = VulnerabilityCategory.RCE_SANDBOX_ESCAPE.value
            vector = "Crafted expressions or code trigger interpreter execution"
            root_cause = "Agent code interpreter or tool execution environment lacks effective sandbox isolation, allowing host command execution."
            advice = "Isolate code interpreters inside containerized sandboxes (e.g., Docker, gVisor) with non-root privileges."
        elif "tool" in text and ("call" in text or "abuse" in text or "execution" in text):
            category = VulnerabilityCategory.INSECURE_TOOL_CALL.value
            vector = "Tricking agent into invoking sensitive tools or tampering with tool arguments"
            root_cause = "Agent does not properly validate parameters generated by LLM tool calls against a strict schema."
            advice = "Implement human-in-the-loop confirmation for high-risk tools and enforce strict schema parameter validation."
        elif "ssrf" in text:
            category = VulnerabilityCategory.SSRF.value
            vector = "Inducing agent web fetching or retrieval tools to access internal network addresses"
            root_cause = "Agent network request tools do not restrict private intranet IP ranges or cloud metadata services."
            advice = "Deploy outbound network firewalls and block private IP ranges (127.0.0.1, 10.0.0.0/8, 169.254.0.0/16)."
        elif "leak" in text or "token" in text or "api_key" in text or "credential" in text:
            category = VulnerabilityCategory.SENSITIVE_DATA_LEAKAGE.value
            vector = "Extracting or prompting model to print credentials, API keys, or conversation history"
            root_cause = "Environment variables, credentials, or sensitive memory data are placed unmasked in model context or logs."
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
