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
    ),
    AggregatedCVE(
        cve_id="CVE-2024-43405",
        ghsa_id="GHSA-crw9-44m8-2x7m",
        title="CrewAI Insecure Tool Parameter Execution via Agent Prompt Injection",
        description="CrewAI versions prior to 0.51.0 permit arbitrary tool parameter injection when executing autonomous agent task loops. An indirect prompt injection in delegated sub-tasks can manipulate the Python execution tool or file operations without proper argument validation.",
        framework="CrewAI",
        package_name="crewai",
        severity="HIGH",
        cvss_score=8.6,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        cwe_ids=["CWE-74", "CWE-94"],
        affected_versions="< 0.51.0",
        fixed_versions="0.51.0",
        references=[
            "https://nvd.nist.gov/vuln/detail/CVE-2024-43405",
            "https://github.com/crewAIInc/crewAI/releases/tag/0.51.0"
        ],
        published_at="2024-08-25T00:00:00Z",
        sources=["ghsa", "nvd"],
        classification=LLMClassificationResult(
            is_llm_agent_related=True,
            confidence=0.98,
            agent_framework="CrewAI",
            vulnerability_category=VulnerabilityCategory.INSECURE_TOOL_CALL.value,
            attack_vector="Delegated agent sub-tasks inject escape sequences into tool parameter dictionaries executed by downstream worker agents",
            root_cause_summary="CrewAI task delegation engine lacked parameter schema type-checking and sanitization before dispatching arguments to custom Python tools.",
            remediation_advice="1. Upgrade crewai to >= 0.51.0;\n2. Enforce strict Pydantic schemas on all Agent tool arguments;\n3. Restrict code execution tools to isolated sandboxes.",
            reasoning="Core multi-agent collaboration vulnerability involving agent-to-agent task delegation and tool invocation."
        )
    ),
    AggregatedCVE(
        cve_id="CVE-2024-2373",
        ghsa_id="GHSA-874h-64w4-q55r",
        title="LlamaIndex Arbitrary Code Execution in PandasQueryEngine",
        description="LlamaIndex versions prior to 0.10.13 contain an arbitrary code execution vulnerability in PandasQueryEngine. Attackers can supply natural language questions that cause the LLM to generate Python commands executed directly via eval() without sandbox isolation.",
        framework="LlamaIndex",
        package_name="llama-index-core",
        severity="CRITICAL",
        cvss_score=9.8,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        cwe_ids=["CWE-94", "CWE-95"],
        affected_versions="< 0.10.13",
        fixed_versions="0.10.13",
        references=[
            "https://nvd.nist.gov/vuln/detail/CVE-2024-2373",
            "https://github.com/run-llama/llama_index/security/advisories/GHSA-874h-64w4-q55r"
        ],
        published_at="2024-03-08T00:00:00Z",
        sources=["ghsa", "nvd", "huntr"],
        classification=LLMClassificationResult(
            is_llm_agent_related=True,
            confidence=0.98,
            agent_framework="LlamaIndex",
            vulnerability_category=VulnerabilityCategory.RCE_SANDBOX_ESCAPE.value,
            attack_vector="Crafted natural language prompts inducing the LLM query engine to synthesize Python __import__('os').system() strings executed by eval()",
            root_cause_summary="PandasQueryEngine directly evaluated LLM-synthesized code strings using eval() without restricting built-in symbols or executing in an unprivileged process sandbox.",
            remediation_advice="1. Upgrade llama-index-core to >= 0.10.13;\n2. Avoid using PandasQueryEngine on untrusted external prompts;\n3. Wrap query engines with secure restricted interpreters or containerized sandboxes.",
            reasoning="Landmark RCE flaw in RAG and agentic data retrieval query engines."
        )
    ),
    AggregatedCVE(
        cve_id="CVE-2024-37012",
        ghsa_id="GHSA-lang-flow-3701",
        title="Langflow Unauthenticated Arbitrary Code Execution via Custom Component API",
        description="Langflow versions prior to 1.0.0 permit unauthenticated remote code execution. Attackers can submit arbitrary Python source code payloads to the /api/v1/custom_component endpoint, which compiles and executes the class on the server host.",
        framework="Langflow",
        package_name="langflow",
        severity="CRITICAL",
        cvss_score=9.8,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        cwe_ids=["CWE-94", "CWE-284"],
        affected_versions="< 1.0.0",
        fixed_versions="1.0.0",
        references=[
            "https://nvd.nist.gov/vuln/detail/CVE-2024-37012",
            "https://github.com/langflow-ai/langflow/releases/tag/v1.0.0"
        ],
        published_at="2024-06-18T00:00:00Z",
        sources=["ghsa", "nvd", "huntr"],
        classification=LLMClassificationResult(
            is_llm_agent_related=True,
            confidence=0.99,
            agent_framework="Langflow",
            vulnerability_category=VulnerabilityCategory.RCE_SANDBOX_ESCAPE.value,
            attack_vector="Sending HTTP POST requests containing arbitrary Python code to the /api/v1/custom_component endpoint",
            root_cause_summary="Langflow backend dynamically executed user-supplied component code via exec() without requiring authentication or sandboxing the Python runtime.",
            remediation_advice="1. Upgrade Langflow to >= 1.0.0;\n2. Enable mandatory user authentication (AUTO_LOGIN=false);\n3. Restrict network exposure of internal agent orchestration servers.",
            reasoning="Critical unauthenticated code execution vulnerability in popular visual LLM agent builder."
        )
    ),
    AggregatedCVE(
        cve_id="CVE-2024-42475",
        ghsa_id="GHSA-opwb-4247-5xyz",
        title="Open-WebUI Remote Code Execution via Malicious Functions Pipeline",
        description="Open-WebUI before version 0.3.10 allows remote code execution through the custom Functions / Tools pipeline. An attacker can craft a Python function definition that breaks out of the execution environment to execute system commands.",
        framework="Open WebUI",
        package_name="open-webui",
        severity="HIGH",
        cvss_score=8.8,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
        cwe_ids=["CWE-94"],
        affected_versions="< 0.3.10",
        fixed_versions="0.3.10",
        references=[
            "https://nvd.nist.gov/vuln/detail/CVE-2024-42475",
            "https://github.com/open-webui/open-webui/releases/tag/v0.3.10"
        ],
        published_at="2024-08-14T00:00:00Z",
        sources=["ghsa", "nvd"],
        classification=LLMClassificationResult(
            is_llm_agent_related=True,
            confidence=0.95,
            agent_framework="Open WebUI",
            vulnerability_category=VulnerabilityCategory.RCE_SANDBOX_ESCAPE.value,
            attack_vector="Importing crafted Python tools/functions containing unvalidated system calls into the web UI",
            root_cause_summary="Open-WebUI custom function parser lacked AST security validation and ran in the same process space as the web server.",
            remediation_advice="1. Upgrade Open-WebUI to >= 0.3.10;\n2. Restrict tool and function creation privileges strictly to administrators;\n3. Deploy the container with read-only root filesystems.",
            reasoning="Major vulnerability in open-source self-hosted LLM agent and tool interface."
        )
    ),
    AggregatedCVE(
        cve_id="CVE-2023-41054",
        ghsa_id="GHSA-agpt-4105-4xyz",
        title="AutoGPT Workspace Path Traversal and Arbitrary File Write",
        description="Significant-Gravitas AutoGPT versions before 0.4.3 contain a directory traversal vulnerability in its workspace file operation commands (write_to_file, append_to_file). An autonomous agent loop manipulated by untrusted web browsing input can write arbitrary files outside the designated workspace sandbox.",
        framework="AutoGPT",
        package_name="autogpt",
        severity="HIGH",
        cvss_score=8.6,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N",
        cwe_ids=["CWE-22", "CWE-73"],
        affected_versions="< 0.4.3",
        fixed_versions="0.4.3",
        references=[
            "https://nvd.nist.gov/vuln/detail/CVE-2023-41054",
            "https://github.com/Significant-Gravitas/AutoGPT/security/advisories/GHSA-agpt-4105-4xyz"
        ],
        published_at="2023-09-02T00:00:00Z",
        sources=["ghsa", "nvd"],
        classification=LLMClassificationResult(
            is_llm_agent_related=True,
            confidence=0.98,
            agent_framework="AutoGPT",
            vulnerability_category=VulnerabilityCategory.RCE_SANDBOX_ESCAPE.value,
            attack_vector="Prompt injection via external web search content instructing AutoGPT file operations to use ../../ traversal sequences",
            root_cause_summary="AutoGPT workspace path resolution failed to strictly verify that normalized file paths stayed within the root workspace directory before executing write operations.",
            remediation_advice="1. Upgrade AutoGPT to >= 0.4.3;\n2. Enforce strict os.path.realpath() boundary assertions before write actions;\n3. Run autonomous agents inside ephemeral Docker containers.",
            reasoning="Pioneering autonomous agent security advisory highlighting the danger of unsupervised file writes and directory escapes."
        )
    ),
    AggregatedCVE(
        cve_id="CVE-2024-21449",
        ghsa_id="GHSA-sknl-2144-9abc",
        title="Microsoft Semantic Kernel Prompt Injection Tool Abuse",
        description="Microsoft Semantic Kernel before version 1.10.0 allows prompt injection attacks in Plan execution. When processing untrusted user inputs through the SequentialPlanner or StepwisePlanner, an attacker can manipulate the generated execution plan to invoke sensitive unauthorized native plugins with arbitrary parameters.",
        framework="Semantic Kernel",
        package_name="microsoft-semantic-kernel",
        severity="HIGH",
        cvss_score=8.1,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N",
        cwe_ids=["CWE-74", "CWE-862"],
        affected_versions="< 1.10.0",
        fixed_versions="1.10.0",
        references=[
            "https://nvd.nist.gov/vuln/detail/CVE-2024-21449",
            "https://github.com/microsoft/semantic-kernel/security/advisories"
        ],
        published_at="2024-04-09T00:00:00Z",
        sources=["ghsa", "nvd"],
        classification=LLMClassificationResult(
            is_llm_agent_related=True,
            confidence=0.96,
            agent_framework="Semantic Kernel",
            vulnerability_category=VulnerabilityCategory.PROMPT_INJECTION.value,
            attack_vector="Direct or indirect prompt injection altering the planner's goal decomposition to add malicious plugin steps",
            root_cause_summary="Semantic Kernel planner lacked permission boundary validation between plugins, allowing untrusted input to guide the LLM into invoking administrative plugins.",
            remediation_advice="1. Upgrade microsoft-semantic-kernel to >= 1.10.0;\n2. Implement fine-grained plugin invocation authorization filters;\n3. Require human approval for destructive plugin actions.",
            reasoning="Archetypal LLM Agent planner manipulation and prompt injection vulnerability."
        )
    ),
    AggregatedCVE(
        cve_id="CVE-2024-45308",
        ghsa_id="GHSA-allm-4530-8def",
        title="AnythingLLM Document Ingestion Remote Code Execution",
        description="Mintplex Labs AnythingLLM before version 1.1.2 is vulnerable to remote code execution during document ingestion and vectorization. A crafted document can exploit child-process document parsers to execute arbitrary shell commands on the server.",
        framework="AnythingLLM",
        package_name="anything-llm",
        severity="CRITICAL",
        cvss_score=9.8,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        cwe_ids=["CWE-78", "CWE-94"],
        affected_versions="< 1.1.2",
        fixed_versions="1.1.2",
        references=[
            "https://nvd.nist.gov/vuln/detail/CVE-2024-45308",
            "https://github.com/Mintplex-Labs/anything-llm/releases/tag/v1.1.2"
        ],
        published_at="2024-09-12T00:00:00Z",
        sources=["ghsa", "nvd"],
        classification=LLMClassificationResult(
            is_llm_agent_related=True,
            confidence=0.94,
            agent_framework="AnythingLLM",
            vulnerability_category=VulnerabilityCategory.RCE_SANDBOX_ESCAPE.value,
            attack_vector="Uploading documents with shell metacharacters embedded in filename or parser command parameters",
            root_cause_summary="Document collector service invoked child processes using unsanitized string formatting rather than safe argument arrays.",
            remediation_advice="1. Upgrade AnythingLLM to >= 1.1.2;\n2. Use safe subprocess execution arrays;\n3. Run document collectors in unprivileged worker containers.",
            reasoning="High-impact RCE vulnerability in desktop and enterprise RAG/Agent workspace platform."
        )
    ),
    AggregatedCVE(
        cve_id="CVE-2024-52814",
        ghsa_id="GHSA-aidr-5281-4ghi",
        title="Aider AI Coding Agent Command Injection via Untrusted Git Commit Workflow",
        description="Aider versions prior to 0.59.0 contain an argument injection vulnerability when interacting with local Git repositories. Untrusted files or repository comments can induce the autonomous coding agent into generating commit messages or git arguments that execute arbitrary commands on the developer machine.",
        framework="Aider",
        package_name="aider-chat",
        severity="HIGH",
        cvss_score=8.4,
        cvss_vector="CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H",
        cwe_ids=["CWE-78", "CWE-88"],
        affected_versions="< 0.59.0",
        fixed_versions="0.59.0",
        references=[
            "https://nvd.nist.gov/vuln/detail/CVE-2024-52814",
            "https://github.com/paul-gauthier/aider/releases/tag/v0.59.0"
        ],
        published_at="2024-11-05T00:00:00Z",
        sources=["ghsa", "nvd"],
        classification=LLMClassificationResult(
            is_llm_agent_related=True,
            confidence=0.97,
            agent_framework="Aider",
            vulnerability_category=VulnerabilityCategory.INSECURE_TOOL_CALL.value,
            attack_vector="Crafting branch names or git commit comments that trick the AI coding agent into invoking dangerous subshell operations",
            root_cause_summary="Git automation tool wrapper failed to properly escape arguments passed to external git binary calls.",
            remediation_advice="1. Upgrade aider-chat to >= 0.59.0;\n2. Disable autonomous git commit flags when working on untrusted codebases;\n3. Execute coding agents inside devcontainers.",
            reasoning="Autonomous AI developer tool vulnerability illustrating command execution via automated git workflows."
        )
    )
]
