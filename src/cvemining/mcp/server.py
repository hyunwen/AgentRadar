"""AgentRadar MCP Server implementation supporting Streamable HTTP (SSE) and Stdio transports."""

from __future__ import annotations

import json
from typing import Any, Dict, List, Literal, Optional

from mcp.server.mcpserver import MCPServer

from .prompts import get_audit_agent_tool_prompt, get_variant_analysis_prompt
from .resources import get_cve_card_resource_impl, get_stats_resource_impl
from .tools import (
    audit_code_snippet_impl,
    check_package_version_impl,
    get_cve_details_impl,
    get_kb_stats_impl,
    scan_project_impl,
    search_cve_impl,
)


def create_mcp_server() -> MCPServer:
    """Create and configure the AgentRadar MCP Server instance."""
    server = MCPServer(
        name="AgentRadar",
        instructions=(
            "AgentRadar provides security vulnerability intelligence, dependency scanning, "
            "AST reachability analysis, and audit prompt generation for LLM Agent systems."
        ),
    )

    # -------------------------------------------------------------------------
    # 1. Core Tools
    # -------------------------------------------------------------------------

    @server.tool(name="search_cve", description="Search 1000+ Agent CVEs using semantic similarity or keywords.")
    def search_cve(query: str, framework: Optional[str] = None, limit: int = 5) -> List[Dict[str, Any]]:
        """
        Search the LLM Agent CVE knowledge base.
        Args:
            query: Natural language search query or keywords (e.g. 'prompt injection in math chain', 'flowise rce')
            framework: Optional target framework filter (e.g. 'LangChain', 'Flowise', 'CrewAI')
            limit: Maximum results to return (default: 5)
        """
        return search_cve_impl(query=query, framework=framework, limit=limit)

    @server.tool(name="get_cve_details", description="Retrieve full root cause analysis, attack vector, and remediation for a CVE.")
    def get_cve_details(cve_id: str) -> Dict[str, Any]:
        """
        Fetch full security details for a specific CVE ID.
        Args:
            cve_id: Canonical CVE identifier (e.g. 'CVE-2023-29374')
        """
        return get_cve_details_impl(cve_id=cve_id)

    @server.tool(name="scan_project", description="Scan a project across 12 modular auditors (dependency, tool, ssrf, sandbox, memory, xss, file, secret, loop, auth, rce, parity).")
    def scan_project(
        project_path: Optional[str] = None,
        scan_env: bool = False,
        enable_reachability: bool = True,
        min_severity: Optional[str] = None,
        modules: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        """
        Scan an AI Agent codebase across 12 security dimensions:
        - dependency: Known CVE database matching and AST reachability
        - tool: Insecure @tool / BaseTool command injection & dynamic sinks
        - ssrf: Unrestricted web fetching & private network/metadata access
        - sandbox: Bare host REPL / code interpreters without containerization
        - memory: Insecure pickle deserialization & SQL injection in memory
        - xss: Unsafe HTML/JSX innerHTML/Svelte/Vue & unsanitized Markdown pipelines
        - file (path): Un-sandboxed file read/write tools & path traversal
        - secret (leak): Hardcoded provider API keys & env dumps
        - loop (dos): Unbounded agent loops & StateGraph execution without limits
        - auth (rbac): Missing authentication on sensitive Agent API routes
        - rce (deser, ssti, zmq): Unsafe torch.load/pickle/yaml deserialization, wildcard ZMQ/recv_pyobj, SSTI, and dynamic imports
        - parity (gap, baseline): Monorepo sanitizer & daemon CORS/auth parity gaps
        """
        return scan_project_impl(
            project_path=project_path,
            scan_env=scan_env,
            enable_reachability=enable_reachability,
            min_severity=min_severity,
            modules=modules,
        )

    @server.tool(name="audit_code_snippet", description="Audit a Python code snippet with AST to detect dangerous sinks and Agent anti-patterns.")
    def audit_code_snippet(code: str, target_package: Optional[str] = None) -> Dict[str, Any]:
        """
        Analyze a Python code snippet using AST to detect dangerous sinks (exec, eval, popen, os.system)
        and calls to vulnerable Agent components.
        Args:
            code: Python source code string to inspect
            target_package: Optional target package to match against (e.g. 'langchain', 'crewai')
        """
        return audit_code_snippet_impl(code=code, target_package=target_package)

    @server.tool(name="check_package_version", description="Check if a specific package and version has known CVEs.")
    def check_package_version(package_name: str, installed_version: str) -> Dict[str, Any]:
        """
        Check if a given library version falls within affected vulnerability intervals.
        Args:
            package_name: Name of the package (e.g. 'langchain', 'flowise', 'chromadb')
            installed_version: Installed version string (e.g. '0.0.130')
        """
        return check_package_version_impl(package_name=package_name, installed_version=installed_version)

    @server.tool(name="get_kb_stats", description="Get summary metrics of the AgentRadar CVE knowledge base.")
    def get_kb_stats() -> Dict[str, Any]:
        """
        Get global count and breakdown of tracked Agent vulnerabilities across frameworks and categories.
        """
        return get_kb_stats_impl()

    # -------------------------------------------------------------------------
    # 2. Resources
    # -------------------------------------------------------------------------

    @server.resource("cve://{cve_id}", description="Read dynamic 7-section Markdown knowledge card for a CVE.")
    def get_cve_card_resource(cve_id: str) -> str:
        """Fetch the complete markdown card for a given CVE ID."""
        return get_cve_card_resource_impl(cve_id=cve_id)

    @server.resource("cve://stats", description="Read real-time knowledge base overview statistics.")
    def get_stats_resource() -> str:
        """Fetch the knowledge base overview markdown table."""
        return get_stats_resource_impl()

    # -------------------------------------------------------------------------
    # 3. Prompts
    # -------------------------------------------------------------------------

    @server.prompt("audit_agent_tool", description="Audit an Agent tool definition for prompt injection, sandbox escape, and SSRF.")
    def audit_agent_tool_prompt(tool_code: str, framework_name: str = "LangChain") -> str:
        """Generate an expert security audit prompt for evaluating an Agent tool definition."""
        return get_audit_agent_tool_prompt(tool_code=tool_code, framework_name=framework_name)

    @server.prompt("variant_analysis", description="Audit target code for conceptual flaws similar to a known CVE.")
    def variant_analysis_prompt(target_code: str, cve_id: str, cve_root_cause: str) -> str:
        """Generate a variant analysis prompt comparing target codebase against a known CVE pattern."""
        return get_variant_analysis_prompt(target_code=target_code, cve_id=cve_id, cve_root_cause=cve_root_cause)

    return server


def run_server(
    transport: Literal["stdio", "sse", "streamable-http"] = "streamable-http",
    host: str = "127.0.0.1",
    port: int = 8000,
) -> None:
    """Run the AgentRadar MCP server."""
    server = create_mcp_server()
    if transport in ("streamable-http", "sse"):
        print(f"[*] Starting AgentRadar MCP Server with {transport.upper()} on http://{host}:{port} ...")
        server.run(transport=transport, host=host, port=port)
    else:
        server.run(transport="stdio")
