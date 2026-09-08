"""TypeScript and JavaScript Code Analyzer for AgentRadar security scanning."""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
from pathlib import Path
import re
from typing import Any, Dict, List, Optional, Set

from .auditors.base import AuditFinding, BaseAuditor


@dataclass
class TSSymbolMatch:
    """Represents a matched symbol, sink, or import in TypeScript/JavaScript code."""

    file_path: str
    line_number: int
    symbol: str
    category: str
    code_snippet: str
    details: str
    severity: str = "HIGH"
    is_tool_context: bool = False
    in_function_name: Optional[str] = None


class TSCodeAnalyzer:
    """
    High-performance lexical and pattern analyzer for TypeScript and JavaScript files.
    Identifies package imports, Agent tool boundaries, SSRF sinks, bare VM sandboxes, and SQL injection.
    """

    # Package import patterns:
    # 1. import ... from 'pkg' or import ... from "@scope/pkg"
    # 2. const ... = require('pkg')
    # 3. import('pkg')
    IMPORT_REGEX = re.compile(
        r"""(?:import\s+(?:(?:[\w*\s{},$]+)\s+from\s+)?['"](?P<pkg1>[@\w\.\-\/]+)['"])|"""
        r"""(?:(?:const|let|var)\s+[\w\s{},$]+\s*=\s*require\(['"](?P<pkg2>[@\w\.\-\/]+)['"]\))|"""
        r"""(?:import\(['"](?P<pkg3>[@\w\.\-\/]+)['"]\))""",
        re.MULTILINE,
    )

    # Tool definitions in TS/JS:
    # 1. tool((...) => { ... }, ...) or tool(async (...) => { ... })
    # 2. new DynamicTool({ ... }) or new DynamicStructuredTool({ ... })
    # 3. class ... extends StructuredTool / Tool
    # 4. @tool / @Tool
    TOOL_DEF_REGEX = re.compile(
        r"""(?P<tool_call>\btool\s*\(\s*(?:async\s*)?\((?P<tool_params>[^)]*)\))|"""
        r"""(?P<dyn_tool>new\s+(?:DynamicTool|DynamicStructuredTool)\s*\()|"""
        r"""(?P<class_tool>class\s+(?P<class_name>\w+)\s+extends\s+(?:StructuredTool|Tool)\b)|"""
        r"""(?P<decorator>@tool\b|@Tool\b)""",
        re.MULTILINE,
    )

    # Dangerous command execution sinks in Node.js / TS:
    CMD_SINKS_REGEX = re.compile(
        r"""(?P<sink>"""
        r"""(?:\bchild_process\s*\.\s*(?:exec|execSync|spawn|spawnSync))|"""
        r"""(?:\b(?:exec|execSync)\s*\()|"""
        r"""(?:\beval\s*\()|"""
        r"""(?:\bnew\s+Function\s*\()"""
        r""")""",
        re.MULTILINE,
    )


    # Network HTTP fetching sinks in TS:
    HTTP_SINKS_REGEX = re.compile(
        r"""\b(?P<sink>"""
        r"""(?:fetch\s*\()|"""
        r"""(?:axios(?:\s*\.\s*(?:get|post|put|delete|request))?\s*\()|"""
        r"""(?:got(?:\s*\.\s*(?:get|post))?\s*\()|"""
        r"""(?:https?\s*\.\s*(?:get|request)\s*\()"""
        r""")""",
        re.MULTILINE,
    )

    # Node.js VM / Sandbox escape sinks:
    VM_SINKS_REGEX = re.compile(
        r"""\b(?P<sink>"""
        r"""(?:vm\s*\.\s*(?:runInNewContext|runInThisContext|runInContext|createContext))|"""
        r"""(?:new\s+(?:NodeVM|VM)\b)"""
        r""")""",
        re.MULTILINE,
    )

    # Insecure Deserialization in Node.js / TS:
    DESER_SINKS_REGEX = re.compile(
        r"""\b(?P<sink>"""
        r"""(?:(?:node_serialize|serialize)\s*\.\s*unserialize)|"""
        r"""(?:unserialize\s*\()|"""
        r"""(?:funcster\s*\.\s*deserialize)"""
        r""")""",
        re.MULTILINE,
    )

    # SQL Execution with template literal string interpolation:
    # e.g. .query(`SELECT ... ${var}`) or .execute(`...${var}`)
    SQL_TEMPLATE_REGEX = re.compile(
        r"""\.(?:query|execute|raw|\$queryRawUnsafe)\s*\(\s*`(?P<sql_query>[^`]*\$\{[^}]+\}[^`]*)`""",
        re.MULTILINE | re.DOTALL,
    )

    SQL_KEYWORDS = {"select", "insert", "update", "delete", "from", "where", "drop", "table"}

    IP_GUARD_PATTERNS = {
        "169.254.169.254",
        "127.0.0.1",
        "localhost",
        "isprivate",
        "isloopback",
        "ipaddr",
        "validator.isip",
        "validateurl",
        "checkurl",
        "safeurl",
    }

    ISOLATION_KEYWORDS = {
        "docker",
        "container",
        "sandbox",
        "gvisor",
        "nsjail",
        "e2b",
        "modal",
        "firecracker",
        "isolate",
    }

    @classmethod
    def check_package_reachability(
        cls,
        target_path: Path,
        package_name: str,
    ) -> List[TSSymbolMatch]:
        """Scan TS/JS files to find imports and references to package_name."""
        ts_files = BaseAuditor.find_ts_files(target_path)
        pkg_norm = package_name.lower().replace("_", "-")
        findings: List[TSSymbolMatch] = []

        for f in ts_files:
            try:
                content = f.read_text(encoding="utf-8", errors="ignore")
                lines = content.splitlines()

                for line_idx, line in enumerate(lines, 1):
                    # Check imports
                    for m in cls.IMPORT_REGEX.finditer(line):
                        pkg = m.group("pkg1") or m.group("pkg2") or m.group("pkg3")
                        if pkg:
                            pkg_clean = pkg.lower()
                            if (
                                pkg_clean == pkg_norm
                                or pkg_clean.startswith(f"{pkg_norm}/")
                                or pkg_clean.endswith(f"/{pkg_norm}")
                            ):
                                snippet = BaseAuditor.get_code_snippet(lines, line_idx)
                                findings.append(
                                    TSSymbolMatch(
                                        file_path=str(f),
                                        line_number=line_idx,
                                        symbol=pkg,
                                        category="Import",
                                        code_snippet=snippet,
                                        details=f"TypeScript/JavaScript imports affected package '{pkg}'",
                                        severity="MEDIUM",
                                    )
                                )
            except Exception:
                continue

        return findings

    @classmethod
    def audit_insecure_tools(cls, target_path: Path) -> List[AuditFinding]:
        """Audit TypeScript/JavaScript files for command injection in Agent tools."""
        ts_files = BaseAuditor.find_ts_files(target_path)
        findings: List[AuditFinding] = []

        for f in ts_files:
            try:
                content = f.read_text(encoding="utf-8", errors="ignore")
                lines = content.splitlines()
                is_tool_file = "tool" in f.name.lower() or "tools" in f.parts

                # Find tool scopes or declarations
                tool_lines: Set[int] = set()
                for m in cls.TOOL_DEF_REGEX.finditer(content):
                    line_no = content[: m.start()].count("\n") + 1
                    # Treat lines within 30 lines of a tool definition as tool context
                    for offset in range(35):
                        tool_lines.add(line_no + offset)

                for line_idx, line in enumerate(lines, 1):
                    m = cls.CMD_SINKS_REGEX.search(line)
                    if m:
                        sink_name = m.group("sink").strip()
                        is_tool_ctx = is_tool_file or (line_idx in tool_lines)
                        has_dynamic_arg = "${" in line or "+" in line or "(" in line

                        # Check if spawn with shell: true
                        if "spawn" in sink_name and "shell" not in line.lower():
                            continue

                        severity = "CRITICAL" if (is_tool_ctx and has_dynamic_arg) else ("HIGH" if is_tool_ctx else "MEDIUM")

                        hash_str = hashlib.md5(f"{f}:{line_idx}:{sink_name}".encode("utf-8")).hexdigest()[:8]
                        snippet = BaseAuditor.get_code_snippet(lines, line_idx)

                        details = (
                            f"Command execution sink '{sink_name}' detected in TypeScript Agent tool context. "
                            "Untrusted LLM tool parameters can trigger arbitrary command injection on the host."
                        )
                        remediation = (
                            "Do not execute shell commands or eval() in Agent tools. "
                            "Use execFile() with parameterized array arguments (shell: false) and strict input validation."
                        )

                        findings.append(
                            AuditFinding(
                                id=f"TOOL-TS-{hash_str}",
                                auditor_name="InsecureToolAuditor",
                                title=f"Command Injection in TypeScript Tool: {sink_name}",
                                severity=severity,
                                category="Insecure Tool & Function Calling",
                                file_path=str(f),
                                line_number=line_idx,
                                code_snippet=snippet,
                                details=details,
                                remediation=remediation,
                                is_reachable=True,
                            )
                        )
            except Exception:
                continue

        return findings

    @classmethod
    def audit_ssrf(cls, target_path: Path) -> List[AuditFinding]:
        """Audit TypeScript/JavaScript files for unrestricted network retrieval and SSRF."""
        ts_files = BaseAuditor.find_ts_files(target_path)
        findings: List[AuditFinding] = []

        for f in ts_files:
            try:
                content = f.read_text(encoding="utf-8", errors="ignore")
                content_lower = content.lower()
                lines = content.splitlines()

                # If file contains private IP validation safeguards, skip
                if any(guard in content_lower for guard in cls.IP_GUARD_PATTERNS):
                    continue

                is_retrieval_file = any(k in f.name.lower() for k in ["fetch", "browse", "web", "scrape", "http", "tool"])

                for line_idx, line in enumerate(lines, 1):
                    m = cls.HTTP_SINKS_REGEX.search(line)
                    if m:
                        sink_name = m.group("sink").strip()
                        line_lower = line.lower()
                        has_dynamic_url = "${" in line or any(p in line_lower for p in ["url", "target", "link", "endpoint", "uri", "input"])

                        if is_retrieval_file or has_dynamic_url:
                            severity = "CRITICAL" if ("tool" in f.name.lower() and has_dynamic_url) else "HIGH"
                            hash_str = hashlib.md5(f"{f}:{line_idx}:{sink_name}".encode("utf-8")).hexdigest()[:8]
                            snippet = BaseAuditor.get_code_snippet(lines, line_idx)

                            details = (
                                f"Network retrieval sink '{sink_name}' invoked in TypeScript without target IP validation. "
                                "An attacker can provide URLs targeting internal RFC 1918 subnets or cloud metadata (169.254.169.254)."
                            )
                            remediation = (
                                "Resolve target domain to IP and verify that it is not private using libraries like `ipaddr.js`. "
                                "Explicitly block 169.254.169.254 and localhost."
                            )

                            findings.append(
                                AuditFinding(
                                id=f"SSRF-TS-{hash_str}",
                                auditor_name="SSRFAuditor",
                                title=f"Unrestricted Network Retrieval / SSRF in TypeScript: {sink_name}",
                                severity=severity,
                                category="SSRF / Private Network Penetration",
                                file_path=str(f),
                                line_number=line_idx,
                                code_snippet=snippet,
                                details=details,
                                remediation=remediation,
                                is_reachable=True,
                            )
                        )
            except Exception:
                continue

        return findings

    @classmethod
    def audit_sandbox(cls, target_path: Path) -> List[AuditFinding]:
        """Audit TypeScript/JavaScript files for bare Node.js VM execution and sandbox escape."""
        ts_files = BaseAuditor.find_ts_files(target_path)
        findings: List[AuditFinding] = []

        for f in ts_files:
            try:
                content = f.read_text(encoding="utf-8", errors="ignore")
                content_lower = content.lower()
                lines = content.splitlines()

                # Check if Docker/container isolation is explicitly configured
                clean_lines = [re.sub(r"//.*$", "", l).strip().lower() for l in lines]
                has_isolation = any(
                    any(iso in cl for iso in ["docker", "container", "gvisor", "e2b", "modal"])
                    for cl in clean_lines
                )
                if has_isolation:
                    continue

                for line_idx, line in enumerate(lines, 1):
                    # Skip commented lines
                    if line.strip().startswith("//") or line.strip().startswith("/*"):
                        continue

                    m = cls.VM_SINKS_REGEX.search(line)
                    if m:
                        sink_name = m.group("sink").strip()

                        hash_str = hashlib.md5(f"{f}:{line_idx}:{sink_name}".encode("utf-8")).hexdigest()[:8]
                        snippet = BaseAuditor.get_code_snippet(lines, line_idx)

                        details = (
                            f"Node.js code execution sink '{sink_name}' running on bare host without containerization. "
                            "Note: Node.js built-in 'vm' module is NOT a security sandbox; untrusted code can escape "
                            "via constructor inheritance and achieve full host RCE."
                        )
                        remediation = (
                            "Never run untrusted Agent code in native Node.js 'vm'. "
                            "Use isolated microVMs or containerized environments (Docker, gVisor, or cloud sandboxes like E2B)."
                        )

                        findings.append(
                            AuditFinding(
                                id=f"SANDBOX-TS-{hash_str}",
                                auditor_name="SandboxAuditor",
                                title=f"Unsandboxed Code Execution in Node.js VM: {sink_name}",
                                severity="CRITICAL",
                                category="Bare Host REPL / Sandbox Escape",
                                file_path=str(f),
                                line_number=line_idx,
                                code_snippet=snippet,
                                details=details,
                                remediation=remediation,
                                is_reachable=True,
                            )
                        )
            except Exception:
                continue

        return findings

    @classmethod
    def audit_memory_state(cls, target_path: Path) -> List[AuditFinding]:
        """Audit TypeScript/JavaScript files for unsafe deserialization and template SQL injection."""
        ts_files = BaseAuditor.find_ts_files(target_path)
        findings: List[AuditFinding] = []

        for f in ts_files:
            try:
                content = f.read_text(encoding="utf-8", errors="ignore")
                lines = content.splitlines()

                # 1. Unsafe Deserialization
                for line_idx, line in enumerate(lines, 1):
                    m = cls.DESER_SINKS_REGEX.search(line)
                    if m:
                        sink_name = m.group("sink").strip()
                        hash_str = hashlib.md5(f"{f}:{line_idx}:{sink_name}".encode("utf-8")).hexdigest()[:8]
                        snippet = BaseAuditor.get_code_snippet(lines, line_idx)

                        details = (
                            f"Unsafe deserialization sink '{sink_name}' detected in TypeScript/Node.js state storage. "
                            "Deserializing untrusted payload allows instant Remote Code Execution via IIFE exploitation."
                        )
                        remediation = "Use standard JSON.parse() with schema validation (Zod, TypeBox, or Yup) instead of node-serialize."

                        findings.append(
                            AuditFinding(
                                id=f"MEM-TS-{hash_str}",
                                auditor_name="MemoryStateAuditor",
                                title=f"Insecure Deserialization in Node.js: {sink_name}",
                                severity="CRITICAL",
                                category="Memory & State Deserialization / Injection",
                                file_path=str(f),
                                line_number=line_idx,
                                code_snippet=snippet,
                                details=details,
                                remediation=remediation,
                                is_reachable=True,
                            )
                        )

                # 2. SQL Template String Injection
                for m in cls.SQL_TEMPLATE_REGEX.finditer(content):
                    query_text = m.group("sql_query").lower()
                    if any(kw in query_text for kw in cls.SQL_KEYWORDS):
                        line_idx = content[: m.start()].count("\n") + 1
                        hash_str = hashlib.md5(f"{f}:{line_idx}:sqltemplate".encode("utf-8")).hexdigest()[:8]
                        snippet = BaseAuditor.get_code_snippet(lines, line_idx)

                        details = (
                            "Template literal string interpolation (${...}) inside SQL execution method detected in TypeScript. "
                            "Dynamic parameter interpolation enables SQL injection in Agent state/memory persistence."
                        )
                        remediation = "Use parameterized queries ($1, $2 or ?) or ORM query builders (Prisma, TypeORM, Kysely) rather than string interpolation."

                        findings.append(
                            AuditFinding(
                                id=f"MEM-TS-{hash_str}",
                                auditor_name="MemoryStateAuditor",
                                title="SQL Injection via Template Literal in TypeScript Persistence",
                                severity="HIGH",
                                category="Memory & State Deserialization / Injection",
                                file_path=str(f),
                                line_number=line_idx,
                                code_snippet=snippet,
                                details=details,
                                remediation=remediation,
                                is_reachable=True,
                            )
                        )
            except Exception:
                continue

        return findings
