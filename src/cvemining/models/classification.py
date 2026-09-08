"""Classification models and schemas for LLM Agent vulnerability evaluation."""

from enum import Enum
from pydantic import BaseModel, Field


class VulnerabilityCategory(str, Enum):
    PROMPT_INJECTION = "Prompt Injection / Jailbreak"
    INSECURE_TOOL_CALL = "Insecure Tool Call / Tool Abuse"
    RCE_SANDBOX_ESCAPE = "Remote Code Execution (RCE) / Sandbox Escape"
    MEMORY_POISONING = "Memory / Context Poisoning"
    SSRF = "SSRF / Unrestricted Network Access"
    SENSITIVE_DATA_LEAKAGE = "Sensitive Data / Key Leakage"
    DOS = "Denial of Service (Resource Exhaustion)"
    AUTHORIZATION_BYPASS = "Improper Authorization / Access Control"
    SQL_INJECTION = "SQL / Vector DB Injection"
    OTHER = "Other Agent Vulnerability"


class LLMClassificationResult(BaseModel):
    """Schema for LLM Judge output."""

    is_llm_agent_related: bool = Field(
        description="Whether this vulnerability is directly related to LLM Agent frameworks, LLM orchestration, AI plugins/tools, or Agent sandboxes."
    )
    confidence: float = Field(
        default=0.9,
        ge=0.0,
        le=1.0,
        description="Confidence score of this decision between 0.0 and 1.0."
    )
    agent_framework: str = Field(
        default="Unknown",
        description="The primary Agent framework or component name (e.g. LangChain, AutoGen, CrewAI, Dify, Flowise, LiteLLM, Ollama, Chroma)."
    )
    vulnerability_category: str = Field(
        default=VulnerabilityCategory.OTHER.value,
        description="Category of the vulnerability."
    )
    attack_vector: str = Field(
        default="",
        description="Brief summary of the attack vector (e.g. Malicious crafted prompt, Unvalidated tool arguments, Deserialization of agent state)."
    )
    root_cause_summary: str = Field(
        default="",
        description="In-depth explanation of the vulnerability root cause in Chinese (1-3 sentences)."
    )
    remediation_advice: str = Field(
        default="",
        description="Actionable fix or mitigation recommendations in Chinese."
    )
    reasoning: str = Field(
        default="",
        description="Brief justification for why this vulnerability is or is not an LLM Agent vulnerability."
    )
