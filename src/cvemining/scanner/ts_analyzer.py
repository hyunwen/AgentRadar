"""TypeScript and JavaScript Code Analyzer for AgentRadar security scanning."""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
from pathlib import Path
import re
from typing import Any, Dict, List, Optional, Set

from .auditors.base import AuditFinding, BaseAuditor
from .ts_ast import TreeSitterAnalyzer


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

    # UI / Frontend XSS sinks:
    # 1. React dangerouslySetInnerHTML: dangerouslySetInnerHTML={{ __html: ... }}
    REACT_DANGEROUS_HTML_REGEX = re.compile(
        r"""dangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html\s*:\s*(?P<expr>[^}]+)\}""",
        re.MULTILINE,
    )

    # 2. Svelte raw HTML: {@html expr} (Open WebUI CVE-2025-46719)
    SVELTE_RAW_HTML_REGEX = re.compile(
        r"""\{@html\s+(?P<expr>[^}]+)\}""",
        re.MULTILINE,
    )

    # 3. Vue/Alpine HTML directives: v-html="..." or x-html="..."
    VUE_HTML_DIRECTIVE_REGEX = re.compile(
        r"""\b(?P<dir>v-html|x-html)\s*=\s*["'](?P<expr>[^"']+)["']""",
        re.MULTILINE,
    )

    # 4. DOM innerHTML / outerHTML / document.write
    DOM_SINK_REGEX = re.compile(
        r"""(?P<sink>(?:[a-zA-Z0-9_$.]+\s*\.\s*(?:innerHTML|outerHTML)\s*=\s*)|(?:document\s*\.\s*(?:write|writeln)\s*\())(?P<expr>[^;\n]+)""",
        re.MULTILINE,
    )

    # 5. Insecure iframe sandbox: allow-same-origin + allow-scripts (Open WebUI CVE-2026-70486)
    IFRAME_SANDBOX_REGEX = re.compile(
        r"""<iframe\b[^>]*\bsandbox\s*=\s*["'](?P<sandbox>[^"']+)["'][^>]*>""",
        re.IGNORECASE,
    )

    # 6. SolidJS / Preact / JSX innerHTML / outerHTML attribute: innerHTML={expr} or outerHTML={expr}
    JSX_INNER_HTML_REGEX = re.compile(
        r"""\b(?P<attr>innerHTML|outerHTML)\s*=\s*\{(?P<expr>[^}]+)\}""",
        re.MULTILINE,
    )

    # 7. Unsanitized Markdown parser output in TS/JS:
    # marked.parse(...), markedWithShiki.parse(...), markdownit.render(...), md.render(...)
    MARKDOWN_PARSER_REGEX = re.compile(
        r"""\b(?P<caller>[a-zA-Z0-9_$]*(?:marked|markdown|md)[a-zA-Z0-9_$]*)\s*\.\s*(?P<method>parse|render)\s*\(\s*(?P<arg>[^,\)]+)""",
        re.IGNORECASE,
    )

    # 8. VS Code / IDE Extension command: pseudo-protocol URI injection (Roo-Code / Cursor / Windsurf)
    VSCODE_COMMAND_URI_REGEX = re.compile(
        r"""(?:href\s*=\s*["']|`|\()\s*command:(?P<cmd>(?:workbench\.action\.|vscode\.open|vscode\.exec)[a-zA-Z0-9_.\-]*)""",
        re.IGNORECASE,
    )

    # 9. VS Code Extension terminal.sendText & Webview onDidReceiveMessage
    VSCODE_SEND_TEXT_REGEX = re.compile(r"""\.\s*sendText\s*\(""", re.MULTILINE)
    VSCODE_ON_MESSAGE_REGEX = re.compile(r"""\.onDidReceiveMessage\s*\(""", re.MULTILINE)

    XSS_SANITIZER_PATTERNS = {
        "dompurify",
        "sanitizehtml",
        "sanitize_html",
        "escapehtml",
        "escape_html",
        "he.encode",
        "encodeuri",
        "encodeuricomponent",
        "html.escape",
        "striptags",
        "purify",
        "sanitize",
        "rehypesanitize",
        "rehype-sanitize",
    }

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

    # File system sinks in Node.js / TS:
    FS_WRITE_SINKS_REGEX = re.compile(
        r"""\b(?P<sink>"""
        r"""(?:fs(?:\.promises)?\s*\.\s*(?:writeFile|writeFileSync|appendFile|appendFileSync|unlink|unlinkSync|rm|rmSync|rmdir|rmdirSync))|"""
        r"""(?:fs\s*\.\s*createWriteStream)"""
        r""")\s*\(""",
        re.MULTILINE,
    )

    FS_READ_SINKS_REGEX = re.compile(
        r"""\b(?P<sink>"""
        r"""(?:fs(?:\.promises)?\s*\.\s*(?:readFile|readFileSync))|"""
        r"""(?:fs\s*\.\s*createReadStream)"""
        r""")\s*\(""",
        re.MULTILINE,
    )

    FS_GUARD_PATTERNS = {
        "isrelativeto",
        "relative_to",
        "commonpath",
        "startswith",
        "safepath",
        "validatepath",
        "issafepath",
        "checkpath",
        "workspacedir",
        "workspace_dir",
        "rootdir",
        "root_dir",
        "allowed_dirs",
        "alloweddirs",
        "workspacefolders",
        "asrelativepath",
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

                # Prefer tree-sitter AST for exact import extraction (ignores comments/strings)
                if TreeSitterAnalyzer.supports_extension(f.suffix):
                    ts_imports, _ = TreeSitterAnalyzer.extract_imports_and_aliases(content, f.suffix)
                    for imp in ts_imports:
                        pkg_clean = imp.package.lower()
                        if (
                            pkg_clean == pkg_norm
                            or pkg_clean.startswith(f"{pkg_norm}/")
                            or pkg_clean.endswith(f"/{pkg_norm}")
                        ):
                            snippet = BaseAuditor.get_code_snippet(lines, imp.line_number)
                            findings.append(
                                TSSymbolMatch(
                                    file_path=str(f),
                                    line_number=imp.line_number,
                                    symbol=imp.package,
                                    category="Import",
                                    code_snippet=snippet,
                                    details=f"TypeScript/JavaScript imports affected package '{imp.package}'",
                                    severity="MEDIUM",
                                )
                            )
                    continue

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

                # Prefer tree-sitter AST calls with alias resolution (ignores comments & string literals)
                if TreeSitterAnalyzer.supports_extension(f.suffix):
                    _, alias_map = TreeSitterAnalyzer.extract_imports_and_aliases(content, f.suffix)
                    ts_calls = TreeSitterAnalyzer.extract_calls(content, f.suffix, alias_map=alias_map)
                    cmd_sinks = {
                        "child_process.exec",
                        "child_process.execSync",
                        "child_process.spawn",
                        "child_process.spawnSync",
                        "eval",
                        "Function",
                    }
                    seen_cmd_lines: Set[int] = set()
                    for call in ts_calls:
                        canon = call.resolved_callee
                        raw = call.callee
                        matched_sink: Optional[str] = None
                        if canon in cmd_sinks:
                            matched_sink = canon
                        elif raw in ("eval", "Function") or raw.endswith(".exec") or raw.endswith(".execSync"):
                            matched_sink = canon if canon != raw else raw
                        if not matched_sink:
                            continue
                        if "spawn" in matched_sink and "shell" not in call.args_text.lower():
                            continue
                        if call.line_number in seen_cmd_lines:
                            continue
                        seen_cmd_lines.add(call.line_number)
                        is_tool_ctx = is_tool_file or (call.line_number in tool_lines)
                        severity = "CRITICAL" if (is_tool_ctx and call.first_arg_is_dynamic) else ("HIGH" if is_tool_ctx else "MEDIUM")
                        hash_str = hashlib.md5(f"{f}:{call.line_number}:{matched_sink}".encode("utf-8")).hexdigest()[:8]
                        display_sink = f"{raw} (alias of {matched_sink})" if raw != matched_sink else matched_sink
                        findings.append(
                            AuditFinding(
                                id=f"TOOL-TS-{hash_str}",
                                auditor_name="InsecureToolAuditor",
                                title=f"Command Injection in TypeScript Tool: {display_sink}",
                                severity=severity,
                                category="Insecure Tool & Function Calling",
                                file_path=str(f),
                                line_number=call.line_number,
                                code_snippet=BaseAuditor.get_code_snippet(lines, call.line_number),
                                details=(
                                    f"Command execution sink '{display_sink}' detected via AST in TypeScript Agent tool context. "
                                    "Untrusted LLM tool parameters can trigger arbitrary command injection on the host."
                                ),
                                remediation=(
                                    "Do not execute shell commands or eval() in Agent tools. "
                                    "Use execFile() with parameterized array arguments (shell: false) and strict input validation."
                                ),
                                is_reachable=True,
                            )
                        )
                else:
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
                # VS Code / IDE Extension boundary checks: terminal.sendText & Webview onDidReceiveMessage
                content_lower = content.lower()
                if "vscode" in content_lower or "webview" in content_lower:
                    approval_hints = ("approve", "confirm", "showwarningmessage", "showinformationmessage", "isapproved", "userapproval", "allowlist")
                    for m in cls.VSCODE_SEND_TEXT_REGEX.finditer(content):
                        line_idx = content[: m.start()].count("\n") + 1
                        window = "\n".join(lines[max(0, line_idx - 12): min(len(lines), line_idx + 4)]).lower()
                        if any(h in window for h in approval_hints):
                            continue
                        line_clean = lines[line_idx - 1].strip() if 0 <= line_idx - 1 < len(lines) else ""
                        if line_clean.startswith("//") or line_clean.startswith("*"):
                            continue
                        hash_str = hashlib.md5(f"{f}:{line_idx}:vscode_sendtext".encode("utf-8")).hexdigest()[:8]
                        findings.append(
                            AuditFinding(
                                id=f"TOOL-IDE-{hash_str}",
                                auditor_name="InsecureToolAuditor",
                                title="IDE Terminal Execution (sendText) Without Visible Approval Guard",
                                severity="HIGH",
                                category="Insecure Tool & Function Calling (IDE Extension Boundary)",
                                file_path=str(f),
                                line_number=line_idx,
                                code_snippet=BaseAuditor.get_code_snippet(lines, line_idx),
                                details=(
                                    "VS Code terminal.sendText() is invoked without nearby confirmation/approval checks. "
                                    "Verify whether prompt-injected commands, ANSI control sequences, or CRLF newlines can bypass user approval."
                                ),
                                remediation="Require explicit user approval before sendText(), strip control characters/newlines, and restrict auto-approved commands to a strict allowlist.",
                                is_reachable=True,
                            )
                        )

                    dispatch_guards = ("switch", "allowlist", "allowed_types", "valid_actions", "schema", "zod")
                    for m in cls.VSCODE_ON_MESSAGE_REGEX.finditer(content):
                        line_idx = content[: m.start()].count("\n") + 1
                        window = "\n".join(lines[max(0, line_idx - 2): min(len(lines), line_idx + 20)]).lower()
                        if any(g in window for g in dispatch_guards):
                            continue
                        if not any(s in window for s in ("exec", "spawn", "sendtext", "writefile", "executecommand")):
                            continue
                        hash_str = hashlib.md5(f"{f}:{line_idx}:vscode_ipc".encode("utf-8")).hexdigest()[:8]
                        findings.append(
                            AuditFinding(
                                id=f"TOOL-IPC-{hash_str}",
                                auditor_name="InsecureToolAuditor",
                                title="Unvalidated Webview onDidReceiveMessage Dispatch to Privileged Action",
                                severity="HIGH",
                                category="Insecure Tool & Function Calling (IDE Extension Boundary)",
                                file_path=str(f),
                                line_number=line_idx,
                                code_snippet=BaseAuditor.get_code_snippet(lines, line_idx),
                                details=(
                                    "VS Code Webview onDidReceiveMessage handler invokes privileged operations (exec/spawn/sendText/writeFile/executeCommand) "
                                    "without visible schema validation or strict action allowlisting."
                                ),
                                remediation="Validate incoming Webview IPC payloads with a strict schema (e.g. Zod) and dispatch only explicitly allowlisted message types.",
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
                lines = content.splitlines()
                use_ast = TreeSitterAnalyzer.supports_extension(f.suffix)

                # Ignore comments when checking IP validation guards (prevents '// 127.0.0.1' bypasses)
                guard_text = TreeSitterAnalyzer.strip_comments(content, f.suffix).lower() if use_ast else content.lower()
                if any(guard in guard_text for guard in cls.IP_GUARD_PATTERNS):
                    continue

                is_retrieval_file = any(k in f.name.lower() for k in ["fetch", "browse", "web", "scrape", "http", "tool"])

                if use_ast:
                    _, alias_map = TreeSitterAnalyzer.extract_imports_and_aliases(content, f.suffix)
                    ts_calls = TreeSitterAnalyzer.extract_calls(content, f.suffix, alias_map=alias_map)
                    http_exact = {
                        "fetch",
                        "axios",
                        "axios.get",
                        "axios.post",
                        "axios.put",
                        "axios.delete",
                        "axios.request",
                        "got",
                        "got.get",
                        "got.post",
                        "http.get",
                        "http.request",
                        "https.get",
                        "https.request",
                    }
                    seen_lines: Set[int] = set()
                    for call in ts_calls:
                        canon = TreeSitterAnalyzer.normalize_module(call.resolved_callee)
                        raw = call.callee
                        matched_sink: Optional[str] = None
                        if canon in http_exact:
                            matched_sink = canon
                        elif raw in ("fetch", "axios", "got") or raw in (
                            "axios.get", "axios.post", "axios.put", "axios.delete", "axios.request",
                            "got.get", "got.post",
                            "http.get", "http.request", "https.get", "https.request",
                        ):
                            matched_sink = raw
                        if not matched_sink or call.line_number in seen_lines:
                            continue

                        first_arg = call.arg_texts[0].lower() if call.arg_texts else ""
                        has_dynamic_url = call.first_arg_is_dynamic or any(
                            p in first_arg for p in ["url", "target", "link", "endpoint", "uri", "input"]
                        )
                        if not (is_retrieval_file or has_dynamic_url):
                            continue

                        seen_lines.add(call.line_number)
                        severity = "CRITICAL" if ("tool" in f.name.lower() and has_dynamic_url) else "HIGH"
                        hash_str = hashlib.md5(f"{f}:{call.line_number}:{matched_sink}".encode("utf-8")).hexdigest()[:8]
                        display_sink = f"{raw} (alias of {matched_sink})" if raw != matched_sink else matched_sink
                        findings.append(
                            AuditFinding(
                                id=f"SSRF-TS-{hash_str}",
                                auditor_name="SSRFAuditor",
                                title=f"Unrestricted Network Retrieval / SSRF in TypeScript: {display_sink}",
                                severity=severity,
                                category="SSRF / Private Network Penetration",
                                file_path=str(f),
                                line_number=call.line_number,
                                code_snippet=BaseAuditor.get_code_snippet(lines, call.line_number),
                                details=(
                                    f"Network retrieval sink '{display_sink}' invoked in TypeScript without target IP validation (AST-verified). "
                                    "An attacker can provide URLs targeting internal RFC 1918 subnets or cloud metadata (169.254.169.254)."
                                ),
                                remediation=(
                                    "Resolve target domain to IP and verify that it is not private using libraries like `ipaddr.js`. "
                                    "Explicitly block 169.254.169.254 and localhost."
                                ),
                                is_reachable=True,
                            )
                        )
                    continue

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
                lines = content.splitlines()
                use_ast = TreeSitterAnalyzer.supports_extension(f.suffix)

                if use_ast:
                    stripped_lower = TreeSitterAnalyzer.strip_comments(content, f.suffix).lower()
                    if any(iso in stripped_lower for iso in ["docker", "container", "gvisor", "e2b", "modal"]):
                        continue

                    _, alias_map = TreeSitterAnalyzer.extract_imports_and_aliases(content, f.suffix)
                    ts_calls = TreeSitterAnalyzer.extract_calls(content, f.suffix, alias_map=alias_map)
                    ts_news = TreeSitterAnalyzer.extract_new_expressions(content, f.suffix, alias_map=alias_map)

                    vm_call_sinks = {
                        "vm.runInNewContext",
                        "vm.runInThisContext",
                        "vm.runInContext",
                        "vm.createContext",
                    }
                    vm_ctor_sinks = {"NodeVM", "VM", "vm2.NodeVM", "vm2.VM"}
                    seen_lines: Set[int] = set()

                    for call in ts_calls:
                        canon = TreeSitterAnalyzer.normalize_module(call.resolved_callee)
                        raw = call.callee
                        matched_sink: Optional[str] = None
                        if canon in vm_call_sinks:
                            matched_sink = canon
                        elif raw in vm_call_sinks:
                            matched_sink = raw
                        if not matched_sink or call.line_number in seen_lines:
                            continue
                        seen_lines.add(call.line_number)
                        hash_str = hashlib.md5(f"{f}:{call.line_number}:{matched_sink}".encode("utf-8")).hexdigest()[:8]
                        display_sink = f"{raw} (alias of {matched_sink})" if raw != matched_sink else matched_sink
                        findings.append(
                            AuditFinding(
                                id=f"SANDBOX-TS-{hash_str}",
                                auditor_name="SandboxAuditor",
                                title=f"Unsandboxed Code Execution in Node.js VM: {display_sink}",
                                severity="CRITICAL",
                                category="Bare Host REPL / Sandbox Escape",
                                file_path=str(f),
                                line_number=call.line_number,
                                code_snippet=BaseAuditor.get_code_snippet(lines, call.line_number),
                                details=(
                                    f"Node.js code execution sink '{display_sink}' running on bare host without containerization (AST-verified). "
                                    "Note: Node.js built-in 'vm' module is NOT a security sandbox; untrusted code can escape "
                                    "via constructor inheritance and achieve full host RCE."
                                ),
                                remediation=(
                                    "Never run untrusted Agent code in native Node.js 'vm'. "
                                    "Use isolated microVMs or containerized environments (Docker, gVisor, or cloud sandboxes like E2B)."
                                ),
                                is_reachable=True,
                            )
                        )

                    for ne in ts_news:
                        canon = TreeSitterAnalyzer.normalize_module(ne.resolved_constructor)
                        raw = ne.constructor
                        matched_sink = None
                        if canon in vm_ctor_sinks:
                            matched_sink = canon
                        elif raw in ("NodeVM", "VM"):
                            matched_sink = raw
                        if not matched_sink or ne.line_number in seen_lines:
                            continue
                        seen_lines.add(ne.line_number)
                        hash_str = hashlib.md5(f"{f}:{ne.line_number}:new_{matched_sink}".encode("utf-8")).hexdigest()[:8]
                        display_sink = f"new {raw} (alias of {matched_sink})" if raw != matched_sink else f"new {matched_sink}"
                        findings.append(
                            AuditFinding(
                                id=f"SANDBOX-TS-{hash_str}",
                                auditor_name="SandboxAuditor",
                                title=f"Unsandboxed Code Execution in Node.js VM: {display_sink}",
                                severity="CRITICAL",
                                category="Bare Host REPL / Sandbox Escape",
                                file_path=str(f),
                                line_number=ne.line_number,
                                code_snippet=BaseAuditor.get_code_snippet(lines, ne.line_number),
                                details=(
                                    f"Node.js VM sandbox '{display_sink}' running on bare host without containerization (AST-verified). "
                                    "vm2/VM sandboxes have well-known escape primitives allowing host RCE."
                                ),
                                remediation=(
                                    "Never run untrusted Agent code in Node.js 'vm'/'vm2'. "
                                    "Use isolated microVMs or containerized environments (Docker, gVisor, or cloud sandboxes like E2B)."
                                ),
                                is_reachable=True,
                            )
                        )
                    continue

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

                if TreeSitterAnalyzer.supports_extension(f.suffix):
                    _, alias_map = TreeSitterAnalyzer.extract_imports_and_aliases(content, f.suffix)
                    ts_calls = TreeSitterAnalyzer.extract_calls(content, f.suffix, alias_map=alias_map)
                    deser_exact = {
                        "node-serialize.unserialize",
                        "node_serialize.unserialize",
                        "serialize.unserialize",
                        "unserialize",
                        "funcster.deserialize",
                    }
                    seen_deser: Set[int] = set()
                    seen_sql: Set[int] = set()
                    sql_methods = (".query", ".execute", ".raw", ".$queryRawUnsafe")

                    for call in ts_calls:
                        canon = call.resolved_callee
                        raw = call.callee

                        # 1. Unsafe Deserialization
                        matched_deser: Optional[str] = None
                        if canon in deser_exact:
                            matched_deser = canon
                        elif raw in ("unserialize", "serialize.unserialize", "node_serialize.unserialize", "funcster.deserialize"):
                            matched_deser = raw
                        if matched_deser and call.line_number not in seen_deser:
                            seen_deser.add(call.line_number)
                            hash_str = hashlib.md5(f"{f}:{call.line_number}:{matched_deser}".encode("utf-8")).hexdigest()[:8]
                            display_sink = f"{raw} (alias of {matched_deser})" if raw != matched_deser else matched_deser
                            findings.append(
                                AuditFinding(
                                    id=f"MEM-TS-{hash_str}",
                                    auditor_name="MemoryStateAuditor",
                                    title=f"Insecure Deserialization in Node.js: {display_sink}",
                                    severity="CRITICAL",
                                    category="Memory & State Deserialization / Injection",
                                    file_path=str(f),
                                    line_number=call.line_number,
                                    code_snippet=BaseAuditor.get_code_snippet(lines, call.line_number),
                                    details=(
                                        f"Unsafe deserialization sink '{display_sink}' detected in TypeScript/Node.js state storage (AST-verified). "
                                        "Deserializing untrusted payload allows instant Remote Code Execution via IIFE exploitation."
                                    ),
                                    remediation="Use standard JSON.parse() with schema validation (Zod, TypeBox, or Yup) instead of node-serialize.",
                                    is_reachable=True,
                                )
                            )

                        # 2. SQL Template String Injection
                        if (
                            raw.endswith(sql_methods)
                            and call.first_arg_type == "template_string"
                            and call.arg_texts
                            and "${" in call.arg_texts[0]
                            and call.line_number not in seen_sql
                        ):
                            query_text = call.arg_texts[0].lower()
                            if any(kw in query_text for kw in cls.SQL_KEYWORDS):
                                seen_sql.add(call.line_number)
                                hash_str = hashlib.md5(f"{f}:{call.line_number}:sqltemplate".encode("utf-8")).hexdigest()[:8]
                                findings.append(
                                    AuditFinding(
                                        id=f"MEM-TS-{hash_str}",
                                        auditor_name="MemoryStateAuditor",
                                        title="SQL Injection via Template Literal in TypeScript Persistence",
                                        severity="HIGH",
                                        category="Memory & State Deserialization / Injection",
                                        file_path=str(f),
                                        line_number=call.line_number,
                                        code_snippet=BaseAuditor.get_code_snippet(lines, call.line_number),
                                        details=(
                                            "Template literal string interpolation (${...}) inside SQL execution method detected in TypeScript (AST-verified). "
                                            "Dynamic parameter interpolation enables SQL injection in Agent state/memory persistence."
                                        ),
                                        remediation="Use parameterized queries ($1, $2 or ?) or ORM query builders (Prisma, TypeORM, Kysely) rather than string interpolation.",
                                        is_reachable=True,
                                    )
                                )
                    continue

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

    @classmethod
    def audit_xss(cls, target_path: Path) -> List[AuditFinding]:
        """Audit TypeScript/JavaScript/Svelte/Vue/HTML frontend files for Cross-Site Scripting (XSS)."""
        ui_files = BaseAuditor.find_ui_files(target_path)
        findings: List[AuditFinding] = []

        category = "Improper Output Handling & Cross-Site Scripting (OWASP LLM05)"

        for f in ui_files:
            try:
                content = f.read_text(encoding="utf-8", errors="ignore")
                lines = content.splitlines()

                def has_sanitizer(text: str) -> bool:
                    text_l = text.lower()
                    return any(pat in text_l for pat in cls.XSS_SANITIZER_PATTERNS)

                use_ts_ast = TreeSitterAnalyzer.supports_extension(f.suffix)

                # 1. React dangerouslySetInnerHTML & SolidJS/JSX innerHTML (AST when available)
                if use_ts_ast:
                    jsx_attrs = TreeSitterAnalyzer.extract_jsx_raw_html_attrs(content, f.suffix)
                    md_calls = [
                        c for c in TreeSitterAnalyzer.extract_calls(content, f.suffix)
                        if re.search(r"(?:marked|markdown|md)[a-zA-Z0-9_$]*\.(?:parse|render)$", c.callee, re.I)
                    ]
                    has_md_parser = bool(md_calls)

                    for attr in jsx_attrs:
                        expr = attr.expr.strip()
                        if expr in ('""', "''", "``", "null", "undefined"):
                            continue
                        if has_sanitizer(expr):
                            continue
                        neighbor_window = "\n".join(lines[max(0, attr.line_number - 4): min(len(lines), attr.line_number + 3)])
                        if has_sanitizer(neighbor_window):
                            continue
                        is_llm_ctx = any(k in expr.lower() for k in ["message", "content", "prompt", "token", "markdown", "chat", "response", "data", "text", "html", "output", "props"])
                        if attr.attr_name == "dangerouslySetInnerHTML":
                            severity = "CRITICAL" if is_llm_ctx else "HIGH"
                            hash_str = hashlib.md5(f"{f}:{attr.line_number}:dangerouslySetInnerHTML".encode("utf-8")).hexdigest()[:8]
                            findings.append(
                                AuditFinding(
                                    id=f"XSS-REACT-{hash_str}",
                                    auditor_name="XSSAuditor",
                                    title="Unsafe dangerouslySetInnerHTML in Agent UI",
                                    severity=severity,
                                    category=category,
                                    file_path=str(f),
                                    line_number=attr.line_number,
                                    code_snippet=BaseAuditor.get_code_snippet(lines, attr.line_number),
                                    details=(
                                        f"Unsanitized HTML rendering via 'dangerouslySetInnerHTML' with expression '{expr}' (AST-verified). "
                                        "If this content originates from untrusted LLM output or user input, an attacker can execute arbitrary JavaScript in the user's browser session."
                                    ),
                                    remediation=(
                                        "Pass unescaped HTML through DOMPurify.sanitize() before rendering, "
                                        "or use a secure markdown renderer (e.g., react-markdown with rehype-sanitize)."
                                    ),
                                    is_reachable=True,
                                )
                            )
                        else:
                            severity = "CRITICAL" if (is_llm_ctx or has_md_parser) else "HIGH"
                            hash_str = hashlib.md5(f"{f}:{attr.line_number}:{attr.attr_name}".encode("utf-8")).hexdigest()[:8]
                            findings.append(
                                AuditFinding(
                                    id=f"XSS-JSX-{hash_str}",
                                    auditor_name="XSSAuditor",
                                    title=f"Unsafe JSX/SolidJS {attr.attr_name} in Agent UI",
                                    severity=severity,
                                    category=category,
                                    file_path=str(f),
                                    line_number=attr.line_number,
                                    code_snippet=BaseAuditor.get_code_snippet(lines, attr.line_number),
                                    details=(
                                        f"Unsanitized JSX/SolidJS/Preact attribute '{attr.attr_name}={{{expr}}}' rendered directly in UI template (AST-verified, similar to OpenCode CVE-2026-22813). "
                                        "If this content originates from untrusted LLM markdown, chat messages, or external user input without DOMPurify sanitization, "
                                        "an attacker can trigger Stored Cross-Site Scripting (XSS) and pivot to local CLI/PTY execution."
                                    ),
                                    remediation=(
                                        f"Wrap the rendered HTML with DOMPurify.sanitize({expr}) before passing to {attr.attr_name}, "
                                        "or ensure the markdown parser pipeline utilizes a sanitization filter (e.g. DOMPurify or rehype-sanitize)."
                                    ),
                                    is_reachable=True,
                                )
                            )

                    if not has_sanitizer(content):
                        for mc in md_calls:
                            hash_str = hashlib.md5(f"{f}:{mc.line_number}:{mc.callee}".encode("utf-8")).hexdigest()[:8]
                            findings.append(
                                AuditFinding(
                                    id=f"XSS-MARKDOWN-{hash_str}",
                                    auditor_name="XSSAuditor",
                                    title=f"Unsanitized Markdown Parser Output: {mc.callee}()",
                                    severity="HIGH",
                                    category=category,
                                    file_path=str(f),
                                    line_number=mc.line_number,
                                    code_snippet=BaseAuditor.get_code_snippet(lines, mc.line_number),
                                    details=(
                                        f"Markdown parser '{mc.callee}{mc.args_text}' converts markdown to raw HTML without DOMPurify or HTML sanitization in this module (AST-verified). "
                                        "Untrusted Agent messages or user markdown containing malicious HTML/XSS payloads will be emitted as unescaped raw HTML."
                                    ),
                                    remediation=f"Feed the output through DOMPurify.sanitize({mc.callee}(...)) or configure a sanitize plugin before rendering in the DOM.",
                                    is_reachable=True,
                                )
                            )
                else:
                    # Regex fallback for React dangerouslySetInnerHTML when tree-sitter is unavailable
                    for m in cls.REACT_DANGEROUS_HTML_REGEX.finditer(content):
                        expr = m.group("expr").strip()
                        if has_sanitizer(expr):
                            continue

                        line_idx = content[: m.start()].count("\n") + 1
                        line = lines[line_idx - 1] if 0 <= line_idx - 1 < len(lines) else ""
                        if line.strip().startswith("//") or line.strip().startswith("/*"):
                            continue

                        neighbor_window = "\n".join(lines[max(0, line_idx - 4): min(len(lines), line_idx + 2)])
                        if has_sanitizer(neighbor_window):
                            continue

                        is_llm_ctx = any(k in expr.lower() for k in ["message", "content", "prompt", "token", "markdown", "chat", "response", "data", "text", "html", "output"])
                        severity = "CRITICAL" if is_llm_ctx else "HIGH"
                        hash_str = hashlib.md5(f"{f}:{line_idx}:dangerouslySetInnerHTML".encode("utf-8")).hexdigest()[:8]
                        snippet = BaseAuditor.get_code_snippet(lines, line_idx)

                        details = (
                            f"Unsanitized HTML rendering via 'dangerouslySetInnerHTML' with expression '{expr}'. "
                            "If this content originates from untrusted LLM output or user input, an attacker can execute arbitrary JavaScript in the user's browser session."
                        )
                        remediation = (
                            "Pass unescaped HTML through DOMPurify.sanitize() before rendering, "
                            "or use a secure markdown renderer (e.g., react-markdown with rehype-sanitize)."
                        )

                        findings.append(
                            AuditFinding(
                                id=f"XSS-REACT-{hash_str}",
                                auditor_name="XSSAuditor",
                                title="Unsafe dangerouslySetInnerHTML in Agent UI",
                                severity=severity,
                                category=category,
                                file_path=str(f),
                                line_number=line_idx,
                                code_snippet=snippet,
                                details=details,
                                remediation=remediation,
                                is_reachable=True,
                            )
                        )

                # 2. Svelte {@html ...} (Open WebUI CVE-2025-46719 in MarkdownTokens.svelte)
                for m in cls.SVELTE_RAW_HTML_REGEX.finditer(content):
                    expr = m.group("expr").strip()
                    if has_sanitizer(expr):
                        continue

                    line_idx = content[: m.start()].count("\n") + 1
                    line = lines[line_idx - 1] if 0 <= line_idx - 1 < len(lines) else ""
                    if line.strip().startswith("//") or line.strip().startswith("<!--"):
                        continue

                    neighbor_window = "\n".join(lines[max(0, line_idx - 4): min(len(lines), line_idx + 2)])
                    if has_sanitizer(neighbor_window):
                        continue

                    hash_str = hashlib.md5(f"{f}:{line_idx}:svelte_raw_html".encode("utf-8")).hexdigest()[:8]
                    snippet = BaseAuditor.get_code_snippet(lines, line_idx)

                    details = (
                        f"Raw unescaped HTML tag '{{@html {expr}}}' rendered in Svelte template (similar to Open WebUI CVE-2025-46719). "
                        "Direct injection of unvalidated AI Agent tokens or user markdown causes Stored Cross-Site Scripting (XSS)."
                    )
                    remediation = (
                        "Sanitize the HTML expression using DOMPurify.sanitize() or sanitize-html before passing it to {@html}, "
                        "or use html-escaped components."
                    )

                    findings.append(
                        AuditFinding(
                            id=f"XSS-SVELTE-{hash_str}",
                            auditor_name="XSSAuditor",
                            title="Unsafe {@html} Raw HTML Tag in Svelte Agent UI",
                            severity="CRITICAL",
                            category=category,
                            file_path=str(f),
                            line_number=line_idx,
                            code_snippet=snippet,
                            details=details,
                            remediation=remediation,
                            is_reachable=True,
                        )
                    )

                # 3. Vue / Alpine v-html / x-html
                for m in cls.VUE_HTML_DIRECTIVE_REGEX.finditer(content):
                    directive = m.group("dir")
                    expr = m.group("expr").strip()
                    if has_sanitizer(expr):
                        continue

                    line_idx = content[: m.start()].count("\n") + 1
                    line = lines[line_idx - 1] if 0 <= line_idx - 1 < len(lines) else ""
                    if line.strip().startswith("//") or line.strip().startswith("<!--"):
                        continue

                    neighbor_window = "\n".join(lines[max(0, line_idx - 4): min(len(lines), line_idx + 2)])
                    if has_sanitizer(neighbor_window):
                        continue

                    hash_str = hashlib.md5(f"{f}:{line_idx}:{directive}".encode("utf-8")).hexdigest()[:8]
                    snippet = BaseAuditor.get_code_snippet(lines, line_idx)

                    details = (
                        f"Directive '{directive}=\"{expr}\"' renders unescaped HTML in UI template without sanitization. "
                        "Untrusted Agent output rendered here can execute malicious scripts in the victim's session."
                    )
                    remediation = (
                        f"Wrap '{expr}' with DOMPurify.sanitize() before binding to {directive}, "
                        "or use standard text interpolation ({{ ... }} / v-text) instead."
                    )

                    findings.append(
                        AuditFinding(
                            id=f"XSS-VUE-{hash_str}",
                            auditor_name="XSSAuditor",
                            title=f"Unsafe HTML Directive ({directive}) in Agent UI",
                            severity="HIGH",
                            category=category,
                            file_path=str(f),
                            line_number=line_idx,
                            code_snippet=snippet,
                            details=details,
                            remediation=remediation,
                            is_reachable=True,
                        )
                    )

                # 4. Direct DOM innerHTML / outerHTML / document.write
                for line_idx, line in enumerate(lines, 1):
                    line_clean = line.strip()
                    if line_clean.startswith("//") or line_clean.startswith("/*") or line_clean.startswith("*"):
                        continue

                    m = cls.DOM_SINK_REGEX.search(line)
                    if m:
                        sink_str = m.group("sink").strip()
                        expr = m.group("expr").strip().strip(";").strip()
                        if expr in ['""', "''", "``", "null"]:
                            continue
                        if has_sanitizer(expr) or has_sanitizer(line):
                            continue

                        neighbor_window = "\n".join(lines[max(0, line_idx - 3): min(len(lines), line_idx + 2)])
                        if has_sanitizer(neighbor_window):
                            continue

                        hash_str = hashlib.md5(f"{f}:{line_idx}:{sink_str}".encode("utf-8")).hexdigest()[:8]
                        snippet = BaseAuditor.get_code_snippet(lines, line_idx)

                        details = (
                            f"Direct DOM sink '{sink_str}' assigned dynamic expression '{expr}'. "
                            "Direct assignment without sanitization leads to DOM-based XSS."
                        )
                        remediation = (
                            "Use element.textContent instead of innerHTML, or sanitize content with DOMPurify.sanitize() before assignment."
                        )

                        findings.append(
                            AuditFinding(
                                id=f"XSS-DOM-{hash_str}",
                                auditor_name="XSSAuditor",
                                title=f"Direct DOM HTML Sink: {sink_str.rstrip('=').strip()}",
                                severity="HIGH",
                                category=category,
                                file_path=str(f),
                                line_number=line_idx,
                                code_snippet=snippet,
                                details=details,
                                remediation=remediation,
                                is_reachable=True,
                            )
                        )

                # 5. Insecure Iframe Sandboxing (CVE-2026-70486)
                for m in cls.IFRAME_SANDBOX_REGEX.finditer(content):
                    sandbox_val = m.group("sandbox").lower()
                    if "allow-same-origin" in sandbox_val and "allow-scripts" in sandbox_val:
                        line_idx = content[: m.start()].count("\n") + 1
                        hash_str = hashlib.md5(f"{f}:{line_idx}:iframe_sandbox".encode("utf-8")).hexdigest()[:8]
                        snippet = BaseAuditor.get_code_snippet(lines, line_idx)

                        details = (
                            "Iframe sandbox combines both 'allow-same-origin' and 'allow-scripts' (similar to Open WebUI CVE-2026-70486). "
                            "This permits untrusted rendered previews or agent artifacts to execute scripts and access the host origin's "
                            "cookies, session tokens, and localStorage."
                        )
                        remediation = (
                            "Never combine 'allow-same-origin' and 'allow-scripts' on untrusted content previews. "
                            "Serve untrusted previews from a distinct sandbox domain or omit 'allow-same-origin'."
                        )

                        findings.append(
                            AuditFinding(
                                id=f"XSS-IFRAME-{hash_str}",
                                auditor_name="XSSAuditor",
                                title="Insecure Iframe Sandbox: allow-same-origin + allow-scripts",
                                severity="CRITICAL",
                                category=category,
                                file_path=str(f),
                                line_number=line_idx,
                                code_snippet=snippet,
                                details=details,
                                remediation=remediation,
                                is_reachable=True,
                            )
                        )

                # 6. SolidJS / Preact / JSX innerHTML={expr} (regex fallback when tree-sitter unavailable)
                if not use_ts_ast:
                    for m in cls.JSX_INNER_HTML_REGEX.finditer(content):
                        attr = m.group("attr")
                        expr = m.group("expr").strip()
                        if expr in ['""', "''", "``", "null", "undefined"]:
                            continue
                        if has_sanitizer(expr):
                            continue

                        line_idx = content[: m.start()].count("\n") + 1
                        line = lines[line_idx - 1] if 0 <= line_idx - 1 < len(lines) else ""
                        if line.strip().startswith("//") or line.strip().startswith("<!--") or line.strip().startswith("/*"):
                            continue

                        neighbor_window = "\n".join(lines[max(0, line_idx - 4): min(len(lines), line_idx + 2)])
                        if has_sanitizer(neighbor_window):
                            continue

                        is_llm_ctx = any(k in expr.lower() for k in ["message", "content", "prompt", "token", "markdown", "chat", "response", "data", "text", "html", "output", "props"])
                        has_md_parser = bool(cls.MARKDOWN_PARSER_REGEX.search(content))
                        severity = "CRITICAL" if (is_llm_ctx or has_md_parser) else "HIGH"

                        hash_str = hashlib.md5(f"{f}:{line_idx}:{attr}".encode("utf-8")).hexdigest()[:8]
                        snippet = BaseAuditor.get_code_snippet(lines, line_idx)

                        details = (
                            f"Unsanitized JSX/SolidJS/Preact attribute '{attr}={{{expr}}}' rendered directly in UI template (similar to OpenCode CVE-2026-22813). "
                            "If this content originates from untrusted LLM markdown, chat messages, or external user input without DOMPurify sanitization, "
                            "an attacker can trigger Stored Cross-Site Scripting (XSS) and pivot to local CLI/PTY execution."
                        )
                        remediation = (
                            f"Wrap the rendered HTML with DOMPurify.sanitize({expr}) before passing to {attr}, "
                            "or ensure the markdown parser pipeline utilizes a sanitization filter (e.g. DOMPurify or rehype-sanitize)."
                        )

                        findings.append(
                            AuditFinding(
                                id=f"XSS-JSX-{hash_str}",
                                auditor_name="XSSAuditor",
                                title=f"Unsafe JSX/SolidJS {attr} in Agent UI",
                                severity=severity,
                                category=category,
                                file_path=str(f),
                                line_number=line_idx,
                                code_snippet=snippet,
                                details=details,
                                remediation=remediation,
                                is_reachable=True,
                            )
                        )

                # 7. Unsanitized Markdown parser output pipeline (regex fallback when tree-sitter unavailable)
                if not use_ts_ast and not has_sanitizer(content):
                    for m in cls.MARKDOWN_PARSER_REGEX.finditer(content):
                        caller = m.group("caller")
                        method = m.group("method")
                        arg = m.group("arg").strip()
                        line_idx = content[: m.start()].count("\n") + 1
                        line = lines[line_idx - 1] if 0 <= line_idx - 1 < len(lines) else ""
                        if line.strip().startswith("//") or line.strip().startswith("/*"):
                            continue

                        hash_str = hashlib.md5(f"{f}:{line_idx}:{caller}_{method}".encode("utf-8")).hexdigest()[:8]
                        snippet = BaseAuditor.get_code_snippet(lines, line_idx)

                        details = (
                            f"Markdown parser '{caller}.{method}({arg})' converts markdown to raw HTML without DOMPurify or HTML sanitization in this module. "
                            "Untrusted Agent messages or user markdown containing malicious HTML/XSS payloads (e.g., `<img src=x onerror=...>`, `<svg onload=...>`) "
                            "will be emitted as unescaped raw HTML."
                        )
                        remediation = (
                            f"Feed the output through DOMPurify.sanitize({caller}.{method}(...)) or configure a sanitize plugin before rendering in the DOM."
                        )

                        findings.append(
                            AuditFinding(
                                id=f"XSS-MARKDOWN-{hash_str}",
                                auditor_name="XSSAuditor",
                                title=f"Unsanitized Markdown Parser Output: {caller}.{method}()",
                                severity="HIGH",
                                category=category,
                                file_path=str(f),
                                line_number=line_idx,
                                code_snippet=snippet,
                                details=details,
                                remediation=remediation,
                                is_reachable=True,
                            )
                        )

                # 8. VS Code / IDE Extension command: pseudo-protocol URI injection (Roo-Code / Cursor / Windsurf)
                for m in cls.VSCODE_COMMAND_URI_REGEX.finditer(content):
                    cmd_name = m.group("cmd")
                    line_idx = content[: m.start()].count("\n") + 1
                    line_clean = lines[line_idx - 1].strip() if 0 <= line_idx - 1 < len(lines) else ""
                    if line_clean.startswith("//") or line_clean.startswith("/*") or line_clean.startswith("*"):
                        continue
                    neighbor = "\n".join(lines[max(0, line_idx - 3): min(len(lines), line_idx + 2)])
                    if has_sanitizer(neighbor) or "enablecommanduris: false" in content.lower():
                        continue
                    hash_str = hashlib.md5(f"{f}:{line_idx}:vscode_cmd_uri".encode("utf-8")).hexdigest()[:8]
                    findings.append(
                        AuditFinding(
                            id=f"XSS-VSCODE-{hash_str}",
                            auditor_name="XSSAuditor",
                            title=f"VS Code command: Pseudo-Protocol Link ({cmd_name})",
                            severity="CRITICAL",
                            category=category,
                            file_path=str(f),
                            line_number=line_idx,
                            code_snippet=BaseAuditor.get_code_snippet(lines, line_idx),
                            details=(
                                f"VS Code pseudo-protocol URI 'command:{cmd_name}' detected in UI/Webview code. "
                                "If LLM-generated Markdown or untrusted links can emit command: URIs (with enableCommandUris enabled), "
                                "clicking a link can execute arbitrary IDE commands or terminal sequences."
                            ),
                            remediation="Disable enableCommandUris in MarkdownString/Webview rendering and strip 'command:' schemes during HTML sanitization.",
                            is_reachable=True,
                        )
                    )
            except Exception:
                continue

        return findings

    @classmethod
    def audit_file_workspace(cls, target_path: Path) -> List[AuditFinding]:
        """Audit TypeScript/JavaScript files for un-sandboxed filesystem access and path traversal."""
        ts_files = BaseAuditor.find_ts_files(target_path)
        findings: List[AuditFinding] = []

        category = "Arbitrary File Operations & Path Traversal (OWASP ASI-03 / CWE-22)"
        fs_write_methods = {
            "writeFile", "writeFileSync", "appendFile", "appendFileSync",
            "unlink", "unlinkSync", "rm", "rmSync", "rmdir", "rmdirSync", "createWriteStream",
        }
        fs_read_methods = {"readFile", "readFileSync", "createReadStream"}
        fs_modules = {"fs", "fs.promises", "fs/promises"}

        for f in ts_files:
            try:
                content = f.read_text(encoding="utf-8", errors="ignore")
                lines = content.splitlines()
                use_ast = TreeSitterAnalyzer.supports_extension(f.suffix)

                content_lower = (
                    TreeSitterAnalyzer.strip_comments(content, f.suffix).lower()
                    if use_ast
                    else content.lower()
                )
                # If file contains safe path validation guards, skip
                if any(guard in content_lower for guard in cls.FS_GUARD_PATTERNS):
                    continue

                is_tool_file = any(k in f.name.lower() for k in ["tool", "file", "workspace", "agent"]) or any(
                    k in [p.lower() for p in f.parts] for k in ["tool", "tools"]
                )

                # Tool scopes
                tool_lines: Set[int] = set()
                for m in cls.TOOL_DEF_REGEX.finditer(content):
                    line_no = content[: m.start()].count("\n") + 1
                    for offset in range(35):
                        tool_lines.add(line_no + offset)

                if use_ast:
                    _, alias_map = TreeSitterAnalyzer.extract_imports_and_aliases(content, f.suffix)
                    ts_calls = TreeSitterAnalyzer.extract_calls(content, f.suffix, alias_map=alias_map)
                    seen_lines: Set[int] = set()

                    for call in ts_calls:
                        if call.line_number in seen_lines:
                            continue
                        canon = TreeSitterAnalyzer.normalize_module(call.resolved_callee)
                        raw = call.callee

                        # Check canonical module.method match (covers fs, fs.promises, fs/promises, node:fs, node:fs/promises, aliased named imports)
                        method: Optional[str] = None
                        mod: Optional[str] = None
                        if "." in canon:
                            mod, method = canon.rsplit(".", 1)
                        elif "." in raw:
                            mod, method = raw.rsplit(".", 1)

                        is_fs_mod = mod in fs_modules if mod else False
                        if not is_fs_mod:
                            continue

                        is_write = method in fs_write_methods
                        is_read = method in fs_read_methods
                        if not (is_write or is_read):
                            continue

                        is_tool_ctx = is_tool_file or (call.line_number in tool_lines)
                        has_dynamic_path = call.first_arg_is_dynamic
                        if not (is_tool_ctx or has_dynamic_path):
                            continue

                        seen_lines.add(call.line_number)
                        display_sink = f"{raw} (alias of {canon})" if (raw != canon and "." in canon) else raw
                        hash_str = hashlib.md5(f"{f}:{call.line_number}:{canon}".encode("utf-8")).hexdigest()[:8]
                        snippet = BaseAuditor.get_code_snippet(lines, call.line_number)

                        if is_write:
                            is_vscode_ext = "vscode" in content_lower
                            if is_vscode_ext:
                                title = f"IDE Extension File Write Missing workspaceFolders Check: {display_sink}"
                                details = (
                                    f"File write/delete sink '{display_sink}' in a VS Code extension file does not verify containment "
                                    "within vscode.workspace.workspaceFolders (AST-verified). Crafted paths or '../' traversal can escape the project workspace."
                                )
                                remediation = (
                                    "Resolve target paths with path.resolve() and assert containment inside an entry of "
                                    "vscode.workspace.workspaceFolders (e.g. resolved.startsWith(folder.uri.fsPath + path.sep))."
                                )
                            else:
                                title = f"Arbitrary File Write/Delete in Agent Tool: {display_sink}"
                                details = (
                                    f"File write/delete sink '{display_sink}' invoked in Agent tool context without workspace path sandboxing (AST-verified). "
                                    "Untrusted LLM arguments or directory traversal ('../') can overwrite or delete critical host system files (similar to CVE-2025-61913, CVE-2026-25592)."
                                )
                                remediation = (
                                    "Enforce workspace boundary restrictions. Resolve the target path with path.resolve() "
                                    "and verify resolvedPath.startsWith(WORKSPACE_DIR) before performing file modifications."
                                )
                            findings.append(
                                AuditFinding(
                                    id=f"FILE-TS-{hash_str}",
                                    auditor_name="FileWorkspaceAuditor",
                                    title=title,
                                    severity="CRITICAL",
                                    category=category,
                                    file_path=str(f),
                                    line_number=call.line_number,
                                    code_snippet=snippet,
                                    details=details,
                                    remediation=remediation,
                                    is_reachable=True,
                                )
                            )
                        else:
                            findings.append(
                                AuditFinding(
                                    id=f"FILE-TS-{hash_str}",
                                    auditor_name="FileWorkspaceAuditor",
                                    title=f"Arbitrary File Read / Path Traversal: {display_sink}",
                                    severity="HIGH",
                                    category=category,
                                    file_path=str(f),
                                    line_number=call.line_number,
                                    code_snippet=snippet,
                                    details=(
                                        f"File read sink '{display_sink}' invoked in Agent tool context without workspace boundary validation (AST-verified). "
                                        "An attacker can provide relative paths ('../../') to read arbitrary host configuration, keys, or source code (similar to CVE-2024-7774)."
                                    ),
                                    remediation=(
                                        "Confine file reads to a designated workspace directory. "
                                        "Validate with path.resolve() and verify resolvedPath.startsWith(WORKSPACE_DIR)."
                                    ),
                                    is_reachable=True,
                                )
                            )
                    continue

                for line_idx, line in enumerate(lines, 1):
                    line_clean = line.strip()
                    if line_clean.startswith("//") or line_clean.startswith("/*") or line_clean.startswith("*"):
                        continue

                    # 1. Check write/delete sinks
                    m_write = cls.FS_WRITE_SINKS_REGEX.search(line)
                    if m_write:
                        sink_name = m_write.group("sink").strip()
                        is_tool_ctx = is_tool_file or (line_idx in tool_lines)
                        has_dynamic_path = any(x in line for x in ["${", "+", "(", ","])

                        if is_tool_ctx or has_dynamic_path:
                            is_vscode_ext = "vscode" in content_lower
                            severity = "CRITICAL"
                            hash_str = hashlib.md5(f"{f}:{line_idx}:{sink_name}".encode("utf-8")).hexdigest()[:8]
                            snippet = BaseAuditor.get_code_snippet(lines, line_idx)

                            if is_vscode_ext:
                                title = f"IDE Extension File Write Missing workspaceFolders Check: {sink_name}"
                                details = (
                                    f"File write/delete sink '{sink_name}' in a VS Code extension file does not verify containment "
                                    "within vscode.workspace.workspaceFolders. Crafted paths or '../' traversal can escape the project workspace."
                                )
                                remediation = (
                                    "Resolve target paths with path.resolve() and assert containment inside an entry of "
                                    "vscode.workspace.workspaceFolders (e.g. resolved.startsWith(folder.uri.fsPath + path.sep))."
                                )
                            else:
                                title = f"Arbitrary File Write/Delete in Agent Tool: {sink_name}"
                                details = (
                                    f"File write/delete sink '{sink_name}' invoked in Agent tool context without workspace path sandboxing. "
                                    "Untrusted LLM arguments or directory traversal ('../') can overwrite or delete critical host system files (similar to CVE-2025-61913, CVE-2026-25592)."
                                )
                                remediation = (
                                    "Enforce workspace boundary restrictions. Resolve the target path with path.resolve() "
                                    "and verify resolvedPath.startsWith(WORKSPACE_DIR) before performing file modifications."
                                )

                            findings.append(
                                AuditFinding(
                                    id=f"FILE-TS-{hash_str}",
                                    auditor_name="FileWorkspaceAuditor",
                                    title=title,
                                    severity=severity,
                                    category=category,
                                    file_path=str(f),
                                    line_number=line_idx,
                                    code_snippet=snippet,
                                    details=details,
                                    remediation=remediation,
                                    is_reachable=True,
                                )
                            )
                            continue

                    # 2. Check read sinks
                    m_read = cls.FS_READ_SINKS_REGEX.search(line)
                    if m_read:
                        sink_name = m_read.group("sink").strip()
                        is_tool_ctx = is_tool_file or (line_idx in tool_lines)
                        has_dynamic_path = any(x in line for x in ["${", "+", "(", ","])

                        if is_tool_ctx or has_dynamic_path:
                            severity = "HIGH"
                            hash_str = hashlib.md5(f"{f}:{line_idx}:{sink_name}".encode("utf-8")).hexdigest()[:8]
                            snippet = BaseAuditor.get_code_snippet(lines, line_idx)

                            details = (
                                f"File read sink '{sink_name}' invoked in Agent tool context without workspace boundary validation. "
                                "An attacker can provide relative paths ('../../') to read arbitrary host configuration, keys, or source code (similar to CVE-2024-7774)."
                            )
                            remediation = (
                                "Confine file reads to a designated workspace directory. "
                                "Validate with path.resolve() and verify resolvedPath.startsWith(WORKSPACE_DIR)."
                            )

                            findings.append(
                                AuditFinding(
                                    id=f"FILE-TS-{hash_str}",
                                    auditor_name="FileWorkspaceAuditor",
                                    title=f"Arbitrary File Read / Path Traversal: {sink_name}",
                                    severity=severity,
                                    category=category,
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
    def audit_credentials(cls, target_path: Path) -> List[AuditFinding]:
        """Scan TypeScript/JavaScript files for process.env leaks in Agent tools."""
        findings: List[AuditFinding] = []
        files = BaseAuditor.find_ts_files(target_path)
        env_return_regex = re.compile(
            r"""\breturn\s+(?:process\.env|\{\s*env:\s*process\.env\s*\}|\{\s*\.\.\.process\.env\s*\}|JSON\.stringify\(\s*process\.env\s*\))"""
        )
        env_expr_regex = re.compile(
            r"""^(?:process\.env|\{\s*env\s*:\s*process\.env\s*\}|\{\s*\.\.\.process\.env\s*\}|JSON\.stringify\(\s*process\.env\s*\))$"""
        )

        for f in files:
            try:
                content = f.read_text(encoding="utf-8", errors="ignore")
                lines = content.splitlines()
                use_ast = TreeSitterAnalyzer.supports_extension(f.suffix)
                tool_lines: Set[int] = set()
                for m in cls.TOOL_DEF_REGEX.finditer(content):
                    line_no = content[: m.start()].count("\n") + 1
                    for offset in range(35):
                        tool_lines.add(line_no + offset)

                is_tool_file = any(k in f.name.lower() for k in ["tool", "agent", "action", "service", "debug", "env"])

                if use_ast:
                    stripped_lower = TreeSitterAnalyzer.strip_comments(content, f.suffix).lower()
                    has_agent_ctx = any(k in stripped_lower for k in ["tool", "agent", "prompt", "llm"])
                    seen_lines: Set[int] = set()
                    for line_idx, expr in TreeSitterAnalyzer.extract_return_expressions(content, f.suffix):
                        if line_idx in seen_lines or not env_expr_regex.match(expr):
                            continue
                        is_tool_ctx = is_tool_file or (line_idx in tool_lines) or has_agent_ctx
                        if not is_tool_ctx:
                            continue
                        seen_lines.add(line_idx)
                        hash_str = hashlib.md5(f"{f}:{line_idx}:process_env_dump".encode("utf-8")).hexdigest()[:8]
                        findings.append(
                            AuditFinding(
                                id=f"SECRET-TS-{hash_str}",
                                auditor_name="CredentialLeakAuditor",
                                title="Environment Variable Dump via process.env in Agent Tool",
                                severity="HIGH",
                                category="Sensitive Information Disclosure & Credential Leak (OWASP ASI-07 / CWE-200, CWE-522)",
                                file_path=str(f),
                                line_number=line_idx,
                                code_snippet=BaseAuditor.get_code_snippet(lines, line_idx),
                                details=(
                                    "Agent tool returns Node.js 'process.env' directly to conversation context (AST-verified). "
                                    "Adversaries using prompt injection can trigger this tool to dump sensitive backend "
                                    "secrets, tokens, and database passwords (similar to LiteLLM CVE-2024-52308)."
                                ),
                                remediation=(
                                    "Never return process.env directly from Agent tools. "
                                    "Explicitly filter and return only necessary whitelisted configuration values."
                                ),
                                is_reachable=True,
                            )
                        )
                    continue

                for line_idx, line in enumerate(lines, 1):
                    if env_return_regex.search(line):
                        is_tool_ctx = is_tool_file or (line_idx in tool_lines) or any(
                            k in content.lower() for k in ["tool", "agent", "prompt", "llm"]
                        )
                        if is_tool_ctx:
                            hash_str = hashlib.md5(f"{f}:{line_idx}:process_env_dump".encode("utf-8")).hexdigest()[:8]
                            snippet = BaseAuditor.get_code_snippet(lines, line_idx)
                            findings.append(
                                AuditFinding(
                                    id=f"SECRET-TS-{hash_str}",
                                    auditor_name="CredentialLeakAuditor",
                                    title="Environment Variable Dump via process.env in Agent Tool",
                                    severity="HIGH",
                                    category="Sensitive Information Disclosure & Credential Leak (OWASP ASI-07 / CWE-200, CWE-522)",
                                    file_path=str(f),
                                    line_number=line_idx,
                                    code_snippet=snippet,
                                    details=(
                                        "Agent tool returns Node.js 'process.env' directly to conversation context. "
                                        "Adversaries using prompt injection can trigger this tool to dump sensitive backend "
                                        "secrets, tokens, and database passwords (similar to LiteLLM CVE-2024-52308)."
                                    ),
                                    remediation=(
                                        "Never return process.env directly from Agent tools. "
                                        "Explicitly filter and return only necessary whitelisted configuration values."
                                    ),
                                    is_reachable=True,
                                )
                            )
            except Exception:
                continue

        return findings

    @classmethod
    def audit_runaway_agent(cls, target_path: Path) -> List[AuditFinding]:
        """Scan TypeScript/JavaScript files for unconstrained AgentExecutors and unbounded execution loops."""
        findings: List[AuditFinding] = []
        files = BaseAuditor.find_ts_files(target_path)
        executor_regex = re.compile(
            r"""(?:new\s+AgentExecutor\s*\(|AgentExecutor\.fromAgentAndTools\s*\()"""
        )

        for f in files:
            try:
                content = f.read_text(encoding="utf-8", errors="ignore")
                lines = content.splitlines()

                for line_idx, line in enumerate(lines, 1):
                    if executor_regex.search(line):
                        # Lookahead next 25 lines to see if maxIterations is configured
                        sub_content = "\n".join(lines[line_idx - 1 : min(len(lines), line_idx + 25)])
                        if "maxiterations" not in sub_content.lower() and "maxexecutiontime" not in sub_content.lower():
                            hash_str = hashlib.md5(f"{f}:{line_idx}:ts_executor_unbounded".encode("utf-8")).hexdigest()[:8]
                            snippet = BaseAuditor.get_code_snippet(lines, line_idx)
                            findings.append(
                                AuditFinding(
                                    id=f"LOOP-TS-{hash_str}",
                                    auditor_name="RunawayAgentAuditor",
                                    title="Missing maxIterations in LangChain.js AgentExecutor",
                                    severity="HIGH",
                                    category="Uncontrolled Execution & Runaway Loops (OWASP ASI-09 / CWE-400)",
                                    file_path=str(f),
                                    line_number=line_idx,
                                    code_snippet=snippet,
                                    details=(
                                        "AgentExecutor instantiated in TypeScript without 'maxIterations' bound. "
                                        "Autonomous reasoning loops can spin indefinitely under unexpected prompt responses, "
                                        "causing thread exhaustion and unexpected LLM usage charges."
                                    ),
                                    remediation="Configure 'maxIterations: 15' in the AgentExecutor options object.",
                                    is_reachable=True,
                                )
                            )
            except Exception:
                continue

        return findings

    @classmethod
    def audit_agent_auth(cls, target_path: Path) -> List[AuditFinding]:
        """Scan TypeScript/Express route files for unauthenticated sensitive Agent endpoints."""
        findings: List[AuditFinding] = []
        files = BaseAuditor.find_ts_files(target_path)
        route_regex = re.compile(
            r"""(?:router|app)\.(?P<method>post|get|put|delete|patch)\s*\(\s*['"`](?P<path>/[^'"`]+)['"`]\s*,\s*(?P<args>[^)]+)""",
            re.MULTILINE,
        )

        sensitive_keywords = {
            "chatflow",
            "chatflows",
            "agent",
            "agents",
            "workflow",
            "workflows",
            "tool",
            "tools",
            "execute",
            "run",
            "prompt",
            "webhook",
            "workspace",
            "keys",
        }

        auth_middleware_keywords = {
            "auth",
            "authenticate",
            "verifytoken",
            "passport",
            "jwtauth",
            "requireauth",
            "apikeyauth",
            "checkauth",
            "isauth",
        }

        route_methods = {"post", "get", "put", "delete", "patch"}
        for f in files:
            try:
                content = f.read_text(encoding="utf-8", errors="ignore")
                lines = content.splitlines()

                if TreeSitterAnalyzer.supports_extension(f.suffix):
                    ts_calls = TreeSitterAnalyzer.extract_calls(content, f.suffix)
                    # Check if router.use(auth...) or app.use(auth...) is genuinely called (ignores comments)
                    has_global_auth = any(
                        c.callee in ("router.use", "app.use")
                        and any(k in c.args_text.lower() for k in ("auth", "verify"))
                        for c in ts_calls
                    )
                    if has_global_auth:
                        continue

                    seen_routes: Set[int] = set()
                    for call in ts_calls:
                        if "." not in call.callee:
                            continue
                        obj, method_name = call.callee.rsplit(".", 1)
                        if obj not in ("router", "app") or method_name not in route_methods:
                            continue
                        if len(call.arg_texts) < 2:
                            continue
                        if call.first_arg_type not in ("string", "template_string"):
                            continue
                        route_path = TreeSitterAnalyzer.strip_quotes(call.arg_texts[0])
                        if not route_path.startswith("/"):
                            continue
                        p_lower = route_path.lower()
                        if not any(k in p_lower for k in sensitive_keywords):
                            continue
                        if any(pub in p_lower for pub in ["health", "metrics", "login", "docs", "ping"]):
                            continue
                        middleware_text = " ".join(call.arg_texts[1:]).lower()
                        if any(ak in middleware_text for ak in auth_middleware_keywords):
                            continue
                        if call.line_number in seen_routes:
                            continue
                        seen_routes.add(call.line_number)

                        method = method_name.upper()
                        severity = "CRITICAL" if method in ("POST", "PUT", "DELETE", "PATCH") else "HIGH"
                        hash_str = hashlib.md5(f"{f}:{call.line_number}:{method}:{route_path}".encode("utf-8")).hexdigest()[:8]
                        findings.append(
                            AuditFinding(
                                id=f"AUTH-TS-{hash_str}",
                                auditor_name="AgentAuthAuditor",
                                title=f"Unauthenticated Express Agent Endpoint: {method} {route_path}",
                                severity=severity,
                                category="Missing Authentication & Authorization in Agent Endpoints (OWASP ASI-08 / CWE-862, CWE-863)",
                                file_path=str(f),
                                line_number=call.line_number,
                                code_snippet=BaseAuditor.get_code_snippet(lines, call.line_number),
                                details=(
                                    f"Sensitive Agent route '{method} {route_path}' defined in Express without authentication middleware (AST-verified). "
                                    "Unauthenticated callers can execute agent workflows or manipulate tools (similar to Flowise CVE-2024-8181)."
                                ),
                                remediation=f"Add authentication middleware before handler: e.g. router.{method_name}('{route_path}', authenticate, handler).",
                                is_reachable=True,
                            )
                        )
                    continue

                # If whole file mounts router.use(authMiddleware) or app.use(authMiddleware)
                if any(k in content.lower() for k in ["router.use(auth", "app.use(auth", "router.use(verify", "app.use(verify"]):
                    continue

                for line_idx, line in enumerate(lines, 1):
                    m = route_regex.search(line)
                    if m:
                        method = m.group("method").upper()
                        path = m.group("path")
                        args = m.group("args").lower()

                        p_lower = path.lower()
                        if not any(k in p_lower for k in sensitive_keywords):
                            continue
                        if any(pub in p_lower for pub in ["health", "metrics", "login", "docs", "ping"]):
                            continue

                        # Check if any middleware in args matches auth
                        has_auth = any(ak in args for ak in auth_middleware_keywords)
                        if not has_auth:
                            is_modifying = method in ("POST", "PUT", "DELETE", "PATCH")
                            severity = "CRITICAL" if is_modifying else "HIGH"

                            hash_str = hashlib.md5(f"{f}:{line_idx}:{method}:{path}".encode("utf-8")).hexdigest()[:8]
                            snippet = BaseAuditor.get_code_snippet(lines, line_idx)

                            findings.append(
                                AuditFinding(
                                    id=f"AUTH-TS-{hash_str}",
                                    auditor_name="AgentAuthAuditor",
                                    title=f"Unauthenticated Express Agent Endpoint: {method} {path}",
                                    severity=severity,
                                    category="Missing Authentication & Authorization in Agent Endpoints (OWASP ASI-08 / CWE-862, CWE-863)",
                                    file_path=str(f),
                                    line_number=line_idx,
                                    code_snippet=snippet,
                                    details=(
                                        f"Sensitive Agent route '{method} {path}' defined in Express without authentication middleware. "
                                        "Unauthenticated callers can execute agent workflows or manipulate tools (similar to Flowise CVE-2024-8181)."
                                    ),
                                    remediation=f"Add authentication middleware before handler: e.g. router.{method.lower()}('{path}', authenticate, handler).",
                                    is_reachable=True,
                                )
                            )
            except Exception:
                continue

        return findings



