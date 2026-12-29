"""General RCE Auditor: ML Deserialization (torch.load/pickle/yaml), ZMQ IPC, SSTI, and Dynamic Loading."""

from __future__ import annotations

import ast
import hashlib
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from .base import AuditFinding, BaseAuditor


class RCEASTVisitor(ast.NodeVisitor):
    """AST Visitor detecting high-signal RCE vectors across ML runtimes, IPC sockets, and template engines."""

    CATEGORY = "Remote Code Execution (RCE) / Unsafe Deserialization & SSTI (CWE-502, CWE-94, CWE-1336)"

    UNSAFE_DESER_CALLS = {
        "pickle.load",
        "pickle.loads",
        "_pickle.load",
        "_pickle.loads",
        "cPickle.load",
        "cPickle.loads",
        "dill.load",
        "dill.loads",
        "cloudpickle.load",
        "cloudpickle.loads",
        "joblib.load",
        "marshal.load",
        "marshal.loads",
        "shelve.open",
    }

    SAFE_YAML_LOADERS = {"safeloader", "csafeloader", "baseloader", "cbaseloader"}

    SERVER_CONTEXT_HINTS = (
        "route", "router", "app", "endpoint", "handler", "server",
        "scheduler", "worker", "inference", "processor", "loader",
        "chat_template", "rerank", "multimodal", "disagg", "lora",
        "zmq", "socket", "rpc", "grpc", "api", "fastapi", "flask",
    )

    def __init__(self, file_path: str, source_lines: List[str], raw_content: str):
        self.file_path = file_path
        self.source_lines = source_lines
        self.raw_content_lower = raw_content.lower()
        self.file_path_lower = file_path.lower()
        self.findings: List[AuditFinding] = []

        self.has_sandboxed_jinja = "sandboxedenvironment" in self.raw_content_lower
        self.has_zmq_import = "zmq" in self.raw_content_lower
        self.has_deser_hint = any(k in self.raw_content_lower for k in ("pickle", "recv_pyobj", "dill", "cloudpickle"))
        self.has_jinja_import = "jinja2" in self.raw_content_lower
        self.has_mako_import = "mako" in self.raw_content_lower

        # Track variable names assigned from unsafe jinja2.Environment()
        self.unsafe_jinja_envs: Set[str] = set()
        self.safe_jinja_envs: Set[str] = set()

        self.in_tool_class = False
        self.in_tool_func = False
        self.current_func_name = ""

    def _resolve_call_name(self, node: ast.expr) -> str:
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Attribute):
            parts: List[str] = []
            curr: ast.expr = node
            while isinstance(curr, ast.Attribute):
                parts.append(curr.attr)
                curr = curr.value
            if isinstance(curr, ast.Name):
                parts.append(curr.id)
            return ".".join(reversed(parts))
        return ""

    def _is_tool_decorator(self, dec: ast.expr) -> bool:
        name = self._resolve_call_name(dec.func if isinstance(dec, ast.Call) else dec)
        return name.split(".")[-1].lower() == "tool"

    def _is_route_decorator(self, dec: ast.expr) -> bool:
        name = self._resolve_call_name(dec.func if isinstance(dec, ast.Call) else dec).lower()
        return any(k in name for k in (".get", ".post", ".put", ".delete", ".patch", ".route", ".websocket", "app.", "router."))

    def _is_literal(self, node: Optional[ast.expr]) -> bool:
        if node is None:
            return True
        if isinstance(node, ast.Constant):
            return True
        return False

    def _in_server_context(self) -> bool:
        hay = f"{self.file_path_lower} {self.current_func_name.lower()}"
        return any(h in hay for h in self.SERVER_CONTEXT_HINTS)

    def _add_finding(
        self,
        prefix: str,
        line_no: int,
        title: str,
        severity: str,
        details: str,
        remediation: str,
    ) -> None:
        hash_str = hashlib.md5(f"{self.file_path}:{line_no}:{prefix}:{title}".encode("utf-8")).hexdigest()[:8]
        snippet = BaseAuditor.get_code_snippet(self.source_lines, line_no)
        self.findings.append(
            AuditFinding(
                id=f"{prefix}-{hash_str}",
                auditor_name="RCEAuditor",
                title=title,
                severity=severity,
                category=self.CATEGORY,
                file_path=self.file_path,
                line_number=line_no,
                code_snippet=snippet,
                details=details,
                remediation=remediation,
                is_reachable=True,
            )
        )

    def _get_kwarg(self, node: ast.Call, name: str) -> Optional[ast.expr]:
        for kw in node.keywords:
            if kw.arg == name:
                return kw.value
        return None

    def _is_const_bool(self, node: Optional[ast.expr], expected: bool) -> bool:
        return isinstance(node, ast.Constant) and isinstance(node.value, bool) and node.value is expected

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        prev = self.in_tool_class
        if any("basetool" in self._resolve_call_name(b).lower() for b in node.bases):
            self.in_tool_class = True
        self.generic_visit(node)
        self.in_tool_class = prev

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._visit_func(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._visit_func(node)

    def _visit_func(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        prev_tool = self.in_tool_func
        prev_name = self.current_func_name
        self.current_func_name = node.name
        is_route = any(self._is_route_decorator(d) for d in node.decorator_list)
        if is_route:
            self.current_func_name = f"route_{node.name}"
        if self.in_tool_class or any(self._is_tool_decorator(d) for d in node.decorator_list):
            self.in_tool_func = True
        self.generic_visit(node)
        self.in_tool_func = prev_tool
        self.current_func_name = prev_name

    def visit_Assign(self, node: ast.Assign) -> None:
        if isinstance(node.value, ast.Call):
            cname = self._resolve_call_name(node.value.func)
            short = cname.split(".")[-1]
            if short == "SandboxedEnvironment" or short == "ImmutableSandboxedEnvironment":
                for t in node.targets:
                    if isinstance(t, ast.Name):
                        self.safe_jinja_envs.add(t.id)
            elif short == "Environment" and (cname.startswith("jinja2.") or self.has_jinja_import):
                for t in node.targets:
                    if isinstance(t, ast.Name):
                        self.unsafe_jinja_envs.add(t.id)
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        call_name = self._resolve_call_name(node.func)
        short_name = call_name.split(".")[-1]
        line_no = getattr(node, "lineno", 1)

        # 1. torch.load without weights_only=True (CVE-2026-15976, CVE-2026-126021)
        if call_name == "torch.load" or call_name.endswith(".torch.load"):
            wo = self._get_kwarg(node, "weights_only")
            if self._is_const_bool(wo, False):
                self._add_finding(
                    prefix="RCE-TORCH",
                    line_no=line_no,
                    title="Unsafe torch.load(weights_only=False) Arbitrary Code Execution",
                    severity="CRITICAL",
                    details=(
                        "torch.load() is explicitly called with weights_only=False, enabling arbitrary code execution "
                        "via malicious pickle payloads when loading model weights or checkpoints "
                        "(e.g. SGLang CVE-2026-15976, CVE-2026-126021)."
                    ),
                    remediation="Use safetensors (safetensors.torch.load_file) or enforce torch.load(..., weights_only=True).",
                )
            elif wo is None:
                self._add_finding(
                    prefix="RCE-TORCH",
                    line_no=line_no,
                    title="torch.load() Missing weights_only=True",
                    severity="HIGH",
                    details=(
                        "torch.load() is invoked without explicitly setting weights_only=True. "
                        "On PyTorch < 2.6 this defaults to insecure pickle deserialization, allowing RCE from untrusted weights."
                    ),
                    remediation="Pass weights_only=True explicitly or migrate checkpoints to safetensors format.",
                )

        # 2. Unsafe Python deserialization (pickle, dill, cloudpickle, joblib, marshal, shelve)
        elif call_name in self.UNSAFE_DESER_CALLS:
            # Skip if it's purely inside a dedicated MemoryStateAuditor scenario? No, keep it as RCE coverage when run standalone or in all.
            severity = "CRITICAL" if (self._in_server_context() or self.has_zmq_import) else "HIGH"
            self._add_finding(
                prefix="RCE-DESER",
                line_no=line_no,
                title=f"Unsafe Deserialization via {call_name}()",
                severity=severity,
                details=(
                    f"Call to '{call_name}()' deserializes untrusted binary data capable of executing arbitrary Python code "
                    "during unpickling (e.g. SGLang CVE-2026-3059, CVE-2026-3989, CVE-2026-86793; vLLM CVE-2026-115912)."
                ),
                remediation="Replace pickle/dill/joblib with safe data formats (JSON, msgpack, safetensors) or authenticate/verify integrity via HMAC.",
            )

        # 3. numpy.load(..., allow_pickle=True)
        elif call_name in ("np.load", "numpy.load"):
            ap = self._get_kwarg(node, "allow_pickle")
            if self._is_const_bool(ap, True):
                self._add_finding(
                    prefix="RCE-DESER",
                    line_no=line_no,
                    title="Unsafe numpy.load(allow_pickle=True)",
                    severity="HIGH",
                    details="numpy.load() with allow_pickle=True invokes pickle deserialization on loaded artifacts, enabling RCE from untrusted .npy/.npz files.",
                    remediation="Set allow_pickle=False or use safetensors for tensor serialization.",
                )

        # 4. yaml.load() without SafeLoader
        elif call_name == "yaml.load":
            loader = self._get_kwarg(node, "Loader")
            loader_name = self._resolve_call_name(loader).split(".")[-1].lower() if loader else ""
            if loader_name not in self.SAFE_YAML_LOADERS:
                self._add_finding(
                    prefix="RCE-DESER",
                    line_no=line_no,
                    title="Unsafe yaml.load() Without SafeLoader",
                    severity="HIGH",
                    details="yaml.load() without Loader=yaml.SafeLoader can instantiate arbitrary Python objects and execute code from crafted YAML.",
                    remediation="Use yaml.safe_load() or explicitly pass Loader=yaml.SafeLoader.",
                )

        # 5. ZMQ recv_pyobj() — implicit pickle.loads over IPC/network socket
        elif short_name == "recv_pyobj" and (self.has_zmq_import or "socket" in call_name.lower() or "zmq" in call_name.lower()):
            self._add_finding(
                prefix="RCE-ZMQ",
                line_no=line_no,
                title="Unsafe ZMQ recv_pyobj() Implicit Pickle Deserialization",
                severity="CRITICAL",
                details=(
                    "ZeroMQ recv_pyobj() calls pickle.loads() directly on incoming socket frames. "
                    "Any peer able to reach this socket can execute arbitrary code (e.g. SGLang CVE-2026-7301, CVE-2026-93034)."
                ),
                remediation="Replace recv_pyobj() with recv_json() or msgpack, bind IPC sockets locally, and enable CurveZMQ authentication.",
            )

        # 6. ZMQ / Socket bind to wildcard 0.0.0.0 or *
        elif short_name == "bind" and node.args and (self.has_zmq_import or "zmq" in call_name.lower()):
            first_arg = node.args[0]
            arg_text = ""
            if isinstance(first_arg, ast.Constant) and isinstance(first_arg.value, str):
                arg_text = first_arg.value
            else:
                try:
                    arg_text = ast.unparse(first_arg)
                except Exception:
                    arg_text = ""
            if "0.0.0.0" in arg_text or "tcp://*" in arg_text or "tcp://*:" in arg_text:
                severity = "CRITICAL" if self.has_deser_hint else "HIGH"
                self._add_finding(
                    prefix="RCE-ZMQ",
                    line_no=line_no,
                    title="Unauthenticated Wildcard ZMQ Socket Binding",
                    severity=severity,
                    details=(
                        f"ZMQ socket binds to wildcard interface ('{arg_text}') without authentication "
                        "(e.g. SGLang CVE-2026-7301, CVE-2026-14890). Combined with pickle/msgpack framing this enables remote RCE."
                    ),
                    remediation="Bind internal ZMQ sockets to 127.0.0.1 or unix IPC paths (ipc://...) and enforce CurveZMQ/mutual auth.",
                )

        # 7. SSTI: jinja2.Template(dynamic) / env.from_string(dynamic) / mako Template(dynamic)
        elif call_name in ("jinja2.Template", "Template") and self.has_jinja_import:
            if node.args and not self._is_literal(node.args[0]) and not self.has_sandboxed_jinja:
                self._add_finding(
                    prefix="RCE-SSTI",
                    line_no=line_no,
                    title="Unsandboxed Jinja2 Template() Rendering (SSTI -> RCE)",
                    severity="CRITICAL",
                    details=(
                        "Dynamic input is passed directly to unsandboxed jinja2.Template(). "
                        "Attacker-controlled templates (e.g. custom chat templates) can traverse Python object graphs to execute arbitrary code "
                        "(e.g. SGLang CVE-2026-5760)."
                    ),
                    remediation="Use jinja2.sandbox.SandboxedEnvironment() or disallow untrusted template strings.",
                )
        elif short_name == "from_string" and node.args and not self._is_literal(node.args[0]):
            recv_obj = call_name.rsplit(".", 1)[0] if "." in call_name else ""
            if recv_obj in self.unsafe_jinja_envs or (
                self.has_jinja_import
                and recv_obj not in self.safe_jinja_envs
                and not self.has_sandboxed_jinja
            ):
                self._add_finding(
                    prefix="RCE-SSTI",
                    line_no=line_no,
                    title=f"Unsandboxed Jinja2 {call_name}() (SSTI -> RCE)",
                    severity="CRITICAL",
                    details=(
                        f"Dynamic template string is compiled via unsandboxed '{call_name}()'. "
                        "Untrusted templates (such as tokenizer chat_template inputs) lead directly to RCE "
                        "(e.g. SGLang CVE-2026-5760)."
                    ),
                    remediation="Instantiate Jinja2 using jinja2.sandbox.SandboxedEnvironment (or ImmutableSandboxedEnvironment).",
                )
        elif call_name in ("mako.template.Template", "Template") and self.has_mako_import:
            if node.args and not self._is_literal(node.args[0]):
                self._add_finding(
                    prefix="RCE-SSTI",
                    line_no=line_no,
                    title="Unsafe Mako Template() Dynamic Compilation (SSTI -> RCE)",
                    severity="CRITICAL",
                    details="Mako templates allow embedded Python execution. Compiling dynamic untrusted strings leads directly to RCE.",
                    remediation="Do not compile untrusted user strings with Mako; use static templates with strict escaping.",
                )

        # 8. Dynamic code execution / module loading in non-@tool contexts
        elif call_name in ("exec", "eval", "builtins.exec", "builtins.eval") and not self.in_tool_func:
            if node.args and not self._is_literal(node.args[0]):
                severity = "CRITICAL" if self._in_server_context() else "HIGH"
                self._add_finding(
                    prefix="RCE-EXEC",
                    line_no=line_no,
                    title=f"Dynamic {short_name}() Outside @tool Context",
                    severity=severity,
                    details=(
                        f"'{call_name}()' executes a non-literal expression in '{self.current_func_name or 'module'}'. "
                        "If caller-controlled data reaches this sink (e.g. API payload, config, custom processor), it enables direct RCE."
                    ),
                    remediation="Replace eval/exec with ast.literal_eval(), declarative parsers, or an isolated sandbox (Docker/gVisor/E2B).",
                )
        elif call_name in ("importlib.import_module", "__import__", "builtins.__import__") and not self.in_tool_func:
            if node.args and not self._is_literal(node.args[0]):
                severity = "CRITICAL" if self._in_server_context() else "HIGH"
                self._add_finding(
                    prefix="RCE-IMPORT",
                    line_no=line_no,
                    title=f"Dynamic Module Loading via {call_name}()",
                    severity=severity,
                    details=(
                        f"'{call_name}()' loads a Python module from a dynamic argument. "
                        "Allowing untrusted module paths (e.g. custom logit processors or plugin names) enables arbitrary code execution "
                        "(e.g. SGLang CVE-2026-7304, CVE-2026-15969)."
                    ),
                    remediation="Validate module names against a strict hardcoded allowlist before calling importlib.import_module().",
                )

        self.generic_visit(node)


class RCEAuditor(BaseAuditor):
    """General RCE Auditor covering torch.load, unsafe deserialization, ZMQ IPC, SSTI, and dynamic imports."""

    name: str = "RCEAuditor"
    code: str = "rce"
    description: str = "Audits unsafe ML deserialization (torch.load/pickle/yaml), ZMQ sockets, SSTI (Jinja2/Mako/EJS), and dynamic code loading."
    category: str = "Remote Code Execution (RCE) / Unsafe Deserialization & SSTI (CWE-502, CWE-94, CWE-1336)"

    TS_SSTI_REGEX = re.compile(
        r"""\b(?P<call>(?:nunjucks\.renderString|ejs\.render|pug\.render|handlebars\.compile))\s*\(\s*(?P<arg>[^,\)\n]+)""",
        re.MULTILINE,
    )
    TS_ZMQ_BIND_REGEX = re.compile(
        r"""\.bind(?:Sync)?\s*\(\s*["'`]tcp://(?:0\.0\.0\.0|\*)""",
        re.IGNORECASE,
    )

    def audit(
        self,
        target_path: Optional[Path] = None,
        scan_env: bool = False,
        enable_reachability: bool = True,
        min_severity: Optional[str] = None,
        context: Optional[Dict[str, Any]] = None,
    ) -> List[AuditFinding]:
        if not target_path or not target_path.exists():
            return []

        findings: List[AuditFinding] = []

        # 1. Python AST analysis
        for py_file in self.find_python_files(target_path):
            try:
                content = py_file.read_text(encoding="utf-8", errors="ignore")
                tree = ast.parse(content, filename=str(py_file))
                visitor = RCEASTVisitor(str(py_file), content.splitlines(), content)
                visitor.visit(tree)
                findings.extend(visitor.findings)
            except Exception:
                continue

        # 2. TypeScript / JavaScript SSTI & ZMQ wildcard binding
        for ts_file in self.find_ts_files(target_path):
            try:
                content = ts_file.read_text(encoding="utf-8", errors="ignore")
                lines = content.splitlines()
                content_lower = content.lower()

                for m in self.TS_SSTI_REGEX.finditer(content):
                    arg = m.group("arg").strip()
                    if (arg.startswith('"') and arg.endswith('"')) or (arg.startswith("'") and arg.endswith("'")):
                        continue
                    line_no = content[: m.start()].count("\n") + 1
                    line = lines[line_no - 1].strip() if 0 <= line_no - 1 < len(lines) else ""
                    if line.startswith("//") or line.startswith("*"):
                        continue
                    call = m.group("call")
                    hash_str = hashlib.md5(f"{ts_file}:{line_no}:{call}".encode("utf-8")).hexdigest()[:8]
                    findings.append(
                        AuditFinding(
                            id=f"RCE-SSTI-{hash_str}",
                            auditor_name=self.name,
                            title=f"Dynamic Template Rendering via {call}() (SSTI -> RCE)",
                            severity="CRITICAL",
                            category=self.category,
                            file_path=str(ts_file),
                            line_number=line_no,
                            code_snippet=self.get_code_snippet(lines, line_no),
                            details=(
                                f"Dynamic expression '{arg}' passed to '{call}()'. "
                                "Untrusted template strings in server-side JS template engines can execute arbitrary code."
                            ),
                            remediation="Render static template files with typed context data; never compile untrusted template strings.",
                            is_reachable=True,
                        )
                    )

                if "zmq" in content_lower or "zeromq" in content_lower:
                    for m in self.TS_ZMQ_BIND_REGEX.finditer(content):
                        line_no = content[: m.start()].count("\n") + 1
                        hash_str = hashlib.md5(f"{ts_file}:{line_no}:zmq_bind".encode("utf-8")).hexdigest()[:8]
                        findings.append(
                            AuditFinding(
                                id=f"RCE-ZMQ-{hash_str}",
                                auditor_name=self.name,
                                title="Unauthenticated Wildcard ZMQ Socket Binding (JS/TS)",
                                severity="HIGH",
                                category=self.category,
                                file_path=str(ts_file),
                                line_number=line_no,
                                code_snippet=self.get_code_snippet(lines, line_no),
                                details="ZeroMQ socket binds to wildcard interface (0.0.0.0 / *) without authentication.",
                                remediation="Bind internal ZMQ sockets to 127.0.0.1 or IPC paths and enable authentication.",
                                is_reachable=True,
                            )
                        )
            except Exception:
                continue

        if min_severity:
            rank = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
            threshold = rank.get(min_severity.upper(), 0)
            findings = [f for f in findings if rank.get(f.severity.upper(), 0) >= threshold]

        return findings
