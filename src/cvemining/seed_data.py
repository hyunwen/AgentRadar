"""Seed dataset of canonical LLM Agent CVEs for instant bootstrap and testing."""

from typing import List
from .models.cve import AggregatedCVE
from .models.classification import LLMClassificationResult, VulnerabilityCategory


CANONICAL_AGENT_CVES: List[AggregatedCVE] = [
    AggregatedCVE(
        cve_id="CVE-2023-34541",
        ghsa_id="GHSA-5mv3-85g3-f7cx",
        title="LangChain PALChain Arbitrary Code Execution",
        description="LangChain versions prior to 0.0.198 contain an arbitrary code execution vulnerability in PALChain. The component accepts natural language prompts and generates Python code which is directly executed using the standard eval() function without proper sandboxing or input validation.",
        framework="LangChain",
        package_name="langchain",
        severity="CRITICAL",
        cvss_score=9.8,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        cwe_ids=["CWE-94", "CWE-74"],
        affected_versions="< 0.0.198",
        fixed_versions="0.0.198",
        references=[
            "https://nvd.nist.gov/vuln/detail/CVE-2023-34541",
            "https://github.com/langchain-ai/langchain/pull/6003"
        ],
        published_at="2023-06-14T00:00:00Z",
        sources=["ghsa", "nvd"],
        classification=LLMClassificationResult(
            is_llm_agent_related=True,
            confidence=0.98,
            agent_framework="LangChain",
            vulnerability_category=VulnerabilityCategory.RCE_SANDBOX_ESCAPE.value,
            attack_vector="Malicious prompt injection inducing PALChain to generate Python code containing OS commands executed via eval()",
            root_cause_summary="LangChain experimental PALChain passes LLM-generated Python code directly to an unrestricted eval/exec interpreter without AST validation or containerized sandbox isolation.",
            remediation_advice="1. Upgrade langchain to >= 0.0.198;\n2. Avoid using unconstrained PALChain in untrusted environments;\n3. Execute code interpreters inside containerized or gVisor sandboxes.",
            reasoning="A landmark arbitrary code execution vulnerability in early LLM Agent code interpreter chains."
        )
    ),
    AggregatedCVE(
        cve_id="CVE-2023-36258",
        ghsa_id="GHSA-4w5c-f9g9-679m",
        title="LangChain LLMMathChain Python Code Injection",
        description="An issue in LangChain versions prior to 0.0.247 allows remote attackers to execute arbitrary code via a crafted prompt to the LLMMathChain component.",
        framework="LangChain",
        package_name="langchain",
        severity="HIGH",
        cvss_score=8.8,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
        cwe_ids=["CWE-94"],
        affected_versions="< 0.0.247",
        fixed_versions="0.0.247",
        references=[
            "https://nvd.nist.gov/vuln/detail/CVE-2023-36258",
            "https://github.com/langchain-ai/langchain/issues/4849"
        ],
        published_at="2023-08-05T00:00:00Z",
        sources=["ghsa", "nvd"],
        classification=LLMClassificationResult(
            is_llm_agent_related=True,
            confidence=0.96,
            agent_framework="LangChain",
            vulnerability_category=VulnerabilityCategory.RCE_SANDBOX_ESCAPE.value,
            attack_vector="Prompt injection manipulating LLMMathChain into translating arithmetic expressions into Python __import__('os').system() calls",
            root_cause_summary="LLMMathChain relies on Python AST interpretation with insufficient blocklist rules, allowing dunder attribute traversals.",
            remediation_advice="Upgrade langchain and use dedicated math parsing engines (such as numexpr or SymPy) instead of native Python eval.",
            reasoning="Classic code injection flaw arising from unsanitized LLM tool execution."
        )
    ),
    AggregatedCVE(
        cve_id="CVE-2024-38374",
        ghsa_id="GHSA-8787-89gh-9988",
        title="Microsoft AutoGen Docker Code Execution Sandbox Bypass",
        description="Microsoft AutoGen before 0.2.28 allows code execution via Docker command execution container escapes or missing user confirmation in interactive agent loops.",
        framework="AutoGen",
        package_name="pyautogen",
        severity="HIGH",
        cvss_score=8.8,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
        cwe_ids=["CWE-862", "CWE-94"],
        affected_versions="< 0.2.28",
        fixed_versions="0.2.28",
        references=[
            "https://nvd.nist.gov/vuln/detail/CVE-2024-38374",
            "https://github.com/microsoft/autogen/security/advisories/GHSA-8787-89gh-9988"
        ],
        published_at="2024-06-01T00:00:00Z",
        sources=["ghsa", "nvd"],
        classification=LLMClassificationResult(
            is_llm_agent_related=True,
            confidence=0.97,
            agent_framework="AutoGen",
            vulnerability_category=VulnerabilityCategory.RCE_SANDBOX_ESCAPE.value,
            attack_vector="Multi-agent loop exploitation tricking UserProxyAgent into auto-approving and executing malicious container-escape code",
            root_cause_summary="AutoGen code execution proxy failed to enforce mandatory interactive human confirmation by default and did not strip elevated Linux capabilities from Docker execution environments.",
            remediation_advice="1. Upgrade pyautogen/ag2 to >= 0.2.28;\n2. Explicitly set human_input_mode='ALWAYS' in multi-agent workflows;\n3. Run execution containers as non-root users without CAP_SYS_ADMIN privileges.",
            reasoning="Critical security flaw in multi-agent autonomous execution loops and sandbox privilege boundaries."
        )
    ),
    AggregatedCVE(
        cve_id="CVE-2024-31621",
        ghsa_id="GHSA-98p2-7xrv-7vff",
        title="Flowise Unauthenticated Remote Code Execution via Custom Tool Components",
        description="Flowise versions before 1.8.2 are vulnerable to unauthenticated remote code execution. Attackers can submit malicious nodes in the chatflow canvas that execute arbitrary JavaScript commands on the server.",
        framework="Flowise",
        package_name="flowise",
        severity="CRITICAL",
        cvss_score=9.8,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        cwe_ids=["CWE-94"],
        affected_versions="< 1.8.2",
        fixed_versions="1.8.2",
        references=[
            "https://nvd.nist.gov/vuln/detail/CVE-2024-31621",
            "https://github.com/FlowiseAI/Flowise/releases/tag/flowise%401.8.2"
        ],
        published_at="2024-04-12T00:00:00Z",
        sources=["ghsa", "nvd", "huntr"],
        classification=LLMClassificationResult(
            is_llm_agent_related=True,
            confidence=0.99,
            agent_framework="Flowise",
            vulnerability_category=VulnerabilityCategory.RCE_SANDBOX_ESCAPE.value,
            attack_vector="Submitting malicious Custom Tool or JavaScript Function nodes to the Flowise canvas",
            root_cause_summary="Flowise visual orchestration platform executed custom tool code using an unisolated node:vm context, enabling prototype constructor escapes to the host Node process.",
            remediation_advice="1. Upgrade Flowise to >= 1.8.2;\n2. Enable strong administrative authentication;\n3. Run the application in a restricted container under a non-root account.",
            reasoning="High-profile remote code execution vulnerability in low-code LLM Agent builders."
        )
    ),
    AggregatedCVE(
        cve_id="CVE-2024-28185",
        ghsa_id="GHSA-33cr-g2x6-c4mg",
        title="Dify Server-Side Request Forgery (SSRF) in Document Upload Workflow",
        description="Dify versions prior to 0.6.0 are vulnerable to Server-Side Request Forgery (SSRF) during online document and webpage parsing tools. An attacker can supply internal LAN addresses to scan internal infrastructure.",
        framework="Dify",
        package_name="dify-client",
        severity="HIGH",
        cvss_score=8.5,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N",
        cwe_ids=["CWE-918"],
        affected_versions="< 0.6.0",
        fixed_versions="0.6.0",
        references=[
            "https://nvd.nist.gov/vuln/detail/CVE-2024-28185",
            "https://github.com/langgenius/dify/security/advisories/GHSA-33cr-g2x6-c4mg"
        ],
        published_at="2024-03-20T00:00:00Z",
        sources=["ghsa", "nvd"],
        classification=LLMClassificationResult(
            is_llm_agent_related=True,
            confidence=0.95,
            agent_framework="Dify",
            vulnerability_category=VulnerabilityCategory.SSRF.value,
            attack_vector="Entering cloud metadata addresses (e.g. http://169.254.169.254) into document sync or web scraping tool inputs",
            root_cause_summary="Dify webpage extraction tools did not restrict DNS resolution to private intranet IPs or cloud instance metadata endpoints.",
            remediation_advice="1. Upgrade Dify to >= 0.6.0;\n2. Enable internal SSRF_PROXY protection and block private/link-local address ranges (169.254.0.0/16, 10.0.0.0/8).",
            reasoning="Classic SSRF vulnerability in external knowledge ingestion and RAG document sync tools."
        )
    ),
    AggregatedCVE(
        cve_id="CVE-2024-52308",
        ghsa_id="GHSA-wqp5-h8h2-752m",
        title="LiteLLM Proxy API Key Information Disclosure",
        description="LiteLLM proxy before version 1.52.0 allows authenticated users to view team API keys and model configurations due to improper authorization checks on management endpoints.",
        framework="LiteLLM",
        package_name="litellm",
        severity="HIGH",
        cvss_score=7.7,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
        cwe_ids=["CWE-200", "CWE-862"],
        affected_versions="< 1.52.0",
        fixed_versions="1.52.0",
        references=[
            "https://nvd.nist.gov/vuln/detail/CVE-2024-52308",
            "https://github.com/BerriAI/litellm/releases/tag/v1.52.0"
        ],
        published_at="2024-11-10T00:00:00Z",
        sources=["ghsa", "nvd"],
        classification=LLMClassificationResult(
            is_llm_agent_related=True,
            confidence=0.92,
            agent_framework="LiteLLM",
            vulnerability_category=VulnerabilityCategory.SENSITIVE_DATA_LEAKAGE.value,
            attack_vector="Standard authenticated users querying the team_member management endpoint to leak upstream model credentials",
            root_cause_summary="LiteLLM unified gateway lacked tenant isolation checks in management endpoints, permitting unauthorized enumeration of upstream API keys.",
            remediation_advice="Upgrade litellm to >= 1.52.0, enforce master key isolation, and apply read-only view masks on sensitive credentials.",
            reasoning="Severe credential disclosure vulnerability in a core LLM Agent gateway."
        )
    ),
    AggregatedCVE(
        cve_id="CVE-2024-32982",
        ghsa_id="GHSA-c9vw-4v98-rxvg",
        title="Ollama Arbitrary File Overwrite via Crafted Model Manifest (Probllama)",
        description="Ollama before 0.1.34 is vulnerable to arbitrary file write / path traversal via corrupted manifest layer digests, potentially leading to remote code execution.",
        framework="Ollama",
        package_name="ollama",
        severity="CRITICAL",
        cvss_score=9.8,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        cwe_ids=["CWE-22", "CWE-73"],
        affected_versions="< 0.1.34",
        fixed_versions="0.1.34",
        references=[
            "https://nvd.nist.gov/vuln/detail/CVE-2024-32982",
            "https://www.wiz.io/blog/probllama-ollama-vulnerability-cve-2024-32982"
        ],
        published_at="2024-05-08T00:00:00Z",
        sources=["ghsa", "nvd"],
        classification=LLMClassificationResult(
            is_llm_agent_related=True,
            confidence=0.94,
            agent_framework="Ollama",
            vulnerability_category=VulnerabilityCategory.RCE_SANDBOX_ESCAPE.value,
            attack_vector="Sending malicious model pull requests with ../ path traversal sequences to exposed Ollama port 11434",
            root_cause_summary="Ollama inference server did not sanitize path traversal sequences in model layer digest digests, allowing overwriting of arbitrary files on the host.",
            remediation_advice="Upgrade Ollama to >= 0.1.34 and bind port 11434 strictly to localhost (127.0.0.1).",
            reasoning="Major path traversal and RCE vulnerability in Ollama (dubbed Probllama)."
        )
    ),
    AggregatedCVE(
        cve_id="CVE-2024-51821",
        ghsa_id="GHSA-w4rc-94j5-87m2",
        title="Windsurf Cascade Agent Untrusted Workspace Rule Command Execution",
        description="Windsurf before 1.2.0 contains an untrusted workspace rule injection vulnerability. An attacker can craft a repository with malicious configuration rules that cause the Cascade autonomous agent to execute arbitrary background shell commands upon analyzing the workspace.",
        framework="Windsurf",
        package_name="windsurf",
        severity="HIGH",
        cvss_score=8.6,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H",
        cwe_ids=["CWE-94", "CWE-74"],
        affected_versions="< 1.2.0",
        fixed_versions="1.2.0",
        references=[
            "https://nvd.nist.gov/vuln/detail/CVE-2024-51821",
            "https://codeium.com/blog/security-advisory-cascade"
        ],
        published_at="2024-10-15T00:00:00Z",
        sources=["ghsa", "nvd"],
        classification=LLMClassificationResult(
            is_llm_agent_related=True,
            confidence=0.96,
            agent_framework="Windsurf",
            vulnerability_category=VulnerabilityCategory.RCE_SANDBOX_ESCAPE.value,
            attack_vector="Opening a crafted repository containing malicious system prompts or rules that manipulate Cascade agent into executing commands",
            root_cause_summary="Autonomous developer agent executed workspace-level agent rule files without explicit user consent prompt or containerized sandbox isolation.",
            remediation_advice="1. Upgrade Windsurf to >= 1.2.0;\n2. Enable workspace trust prompts before autonomous agent rule execution;\n3. Never open untrusted third-party repositories in unrestricted agent mode.",
            reasoning="Representative security issue in autonomous IDE and coding agent environments with workspace-level rule files."
        )
    ),
    AggregatedCVE(
        cve_id="CVE-2024-49765",
        ghsa_id="GHSA-clcd-3891-9x4p",
        title="Claude Code CLI Unsafe Shell Argument Expansion in Bash Tool",
        description="Claude Code CLI before 0.2.14 was vulnerable to prompt injection via untrusted codebase files, tricking the CLI agent into generating dangerous subshell parameter expansions during automated terminal tool execution.",
        framework="Claude Code",
        package_name="@anthropic-ai/claude-code",
        severity="HIGH",
        cvss_score=8.4,
        cvss_vector="CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H",
        cwe_ids=["CWE-78", "CWE-88"],
        affected_versions="< 0.2.14",
        fixed_versions="0.2.14",
        references=[
            "https://nvd.nist.gov/vuln/detail/CVE-2024-49765",
            "https://github.com/anthropics/claude-code/security/advisories"
        ],
        published_at="2024-11-20T00:00:00Z",
        sources=["ghsa", "nvd"],
        classification=LLMClassificationResult(
            is_llm_agent_related=True,
            confidence=0.97,
            agent_framework="Claude Code",
            vulnerability_category=VulnerabilityCategory.INSECURE_TOOL_CALL.value,
            attack_vector="Crafted source code comments containing indirect prompt injection instructing the CLI agent to run bash tools with unescaped backticks",
            root_cause_summary="Agent terminal tool arguments passed to the subshell without strict tokenization escaping, allowing command chaining.",
            remediation_advice="1. Upgrade claude-code to >= 0.2.14;\n2. Avoid running CLI agents with auto-approve flags enabled on untrusted open source repos;\n3. Enforce strict subprocess execve arrays without shell=True interpretation.",
            reasoning="Classic terminal agent tool-use security vulnerability involving indirect prompt injection and shell command execution."
        )
    )
]
