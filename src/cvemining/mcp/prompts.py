"""MCP Prompts implementation for AgentRadar."""

from __future__ import annotations


def get_audit_agent_tool_prompt(tool_code: str, framework_name: str = "LangChain") -> str:
    """
    Generate an expert security audit prompt for evaluating a custom Agent tool definition.
    """
    return f"""You are an elite Application Security Auditor specializing in LLM Agent frameworks and AI Tool security.

Review the following Agent Tool implementation written for {framework_name}:

```python
{tool_code}
```

Audit Objectives:
1. **Dynamic Execution & Sandbox Escape**: Check if the tool executes system commands (`exec`, `eval`, `subprocess`, `os.system`) without isolated containerization (Docker, gVisor).
2. **SSRF & Network Boundary Abuse**: Check if the tool requests arbitrary URLs or IP addresses without internal network access restrictions (RFC 1918).
3. **Indirect Prompt Injection**: Check if the tool parses external untrusted content (web pages, PDFs, emails) and injects raw content into downstream prompt contexts without sanitization.
4. **Credential & Sensitive Data Leakage**: Check if environment variables, API keys, or database credentials can be leaked via error logs or return payloads.

Provide:
- A clear Risk Verdict (LOW / MEDIUM / HIGH / CRITICAL)
- Specific vulnerable lines and data flows
- A hardened, secure rewrite of the tool code.
"""


def get_variant_analysis_prompt(target_code: str, cve_id: str, cve_root_cause: str) -> str:
    """
    Generate a variant analysis prompt comparing target codebase against a known CVE pattern.
    """
    return f"""You are a Vulnerability Researcher performing cross-framework Variant Analysis.

A landmark vulnerability was previously documented under **{cve_id}**:
> **Root Cause**: {cve_root_cause}

Carefully audit the target code below to determine if it suffers from a similar structural anti-pattern or conceptual flaw:

```python
{target_code}
```

Analysis Tasks:
1. Compare the source-to-sink dataflow of this target code against {cve_id}'s mechanism.
2. Formulate an attack surface hypothesis: Could an attacker trigger similar unintended execution?
3. State your confidence level (High / Medium / Low) and provide actionable remediation advice.
"""
