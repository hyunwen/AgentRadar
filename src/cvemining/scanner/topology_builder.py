"""Lightweight Attack Surface Topology Builder for backward chain reasoning & Mermaid visualization."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from .auditors.base import AuditFinding, BaseAuditor


class TopologyBuilder:
    """
    Extracts compact system-level security topology primitives from target source code
    and auditor findings without running heavy inter-procedural static analysis.

    Primitives:
    - crown_jewels: High-impact sinks (RCE, deserialization, SSTI, file write, credential dumps, host REPL)
    - bridges: Cross-boundary channels (HTTP ports, CORS rules, ZMQ/WS sockets, VS Code postMessage)
    - defense_gates: Observed defensive controls (DOMPurify, SandboxedEnvironment, auth middleware, workspace checks)
    - ingress_entries: Untrusted entry points (XSS sinks, unauthenticated routes, command: URIs)
    - parity_gaps: Monorepo baseline discrepancies (from ParityGapDetector)
    """

    PORT_LISTEN_REGEX = re.compile(
        r"""(?:\.listen\s*\(\s*(?P<port>\d{2,5}))|(?:port\s*[=:]\s*(?P<port2>\d{2,5}))""",
        re.IGNORECASE,
    )
    CORS_BRIDGE_REGEX = re.compile(
        r"""(?:Access-Control-Allow-Origin\s*:\s*["']?[^"'\n]+)|(?:cors\s*\([^)\n]*\))|(?:allow_origins\s*=\s*\[[^\]\n]+\])""",
        re.IGNORECASE,
    )
    IPC_BRIDGE_REGEX = re.compile(
        r"""\b(?:onDidReceiveMessage|postMessage|WebSocketServer|new\s+WebSocket|zmq\.Context|zeromq)\b""",
    )

    DEFENSE_SIGNALS = {
        "DOMPurify": ("dompurify", "sanitizehtml", "rehype-sanitize"),
        "Jinja2 SandboxedEnvironment": ("sandboxedenvironment",),
        "Workspace Boundary Check": ("is_relative_to", "commonpath", "workspacefolders", "secure_filename"),
        "Auth / Token Middleware": ("verify_token", "get_current_user", "login_required", "jwt_required", "authorization", "isallowedrequestorigin"),
        "Container / Sandbox Isolation": ("gvisor", "nsjail", "firecracker", "e2b"),
        "Safe Deserialization": ("safetensors", "weights_only=true", "safeloader"),
    }

    CROWN_JEWEL_AUDITORS = {
        "RCEAuditor",
        "InsecureToolAuditor",
        "SandboxAuditor",
        "FileWorkspaceAuditor",
        "MemoryStateAuditor",
        "CredentialLeakAuditor",
    }

    @classmethod
    def _short_label(cls, text: str, max_len: int = 44) -> str:
        clean = re.sub(r'["`<>|\r\n]+', " ", text).strip()
        clean = re.sub(r"\s+", " ", clean)
        return (clean[: max_len - 3] + "...") if len(clean) > max_len else clean

    @classmethod
    def _rel_path(cls, file_path: str, target_path: Optional[Path]) -> str:
        if not target_path or file_path == "manifest":
            return file_path
        try:
            root = target_path if target_path.is_dir() else target_path.parent
            return Path(file_path).resolve().relative_to(root.resolve()).as_posix()
        except Exception:
            return Path(file_path).name

    @classmethod
    def build(
        cls,
        target_path: Optional[Path],
        findings: List[AuditFinding],
        max_nodes_per_group: int = 10,
    ) -> Dict[str, Any]:
        """Construct structured topology dict from findings and lightweight source scan."""
        crown_jewels: List[Dict[str, Any]] = []
        ingress_entries: List[Dict[str, Any]] = []
        parity_gaps: List[Dict[str, Any]] = []
        bridges: List[Dict[str, Any]] = []
        seen_bridges: Set[str] = set()
        defense_gates: Set[str] = set()

        # 1. Map auditor findings into topology primitives
        sev_rank = {"CRITICAL": 3, "HIGH": 2, "MEDIUM": 1, "LOW": 0}
        sorted_findings = sorted(findings, key=lambda f: sev_rank.get(f.severity.upper(), 0), reverse=True)

        for f in sorted_findings:
            rel = cls._rel_path(f.file_path, target_path)
            node = {
                "id": f.id,
                "auditor": f.auditor_name,
                "severity": f.severity.upper(),
                "title": f.title,
                "location": f"{rel}:{f.line_number}" if f.line_number > 0 else rel,
            }
            if f.auditor_name == "ParityGapDetector":
                if len(parity_gaps) < max_nodes_per_group:
                    parity_gaps.append(node)
                if "cors" in f.title.lower() and len(bridges) < max_nodes_per_group:
                    key = f"cors:{node['location']}"
                    if key not in seen_bridges:
                        seen_bridges.add(key)
                        bridges.append({"type": "CORS/Daemon", "detail": f.title, "location": node["location"]})
            elif f.auditor_name in ("XSSAuditor", "AgentAuthAuditor", "SSRFAuditor"):
                if len(ingress_entries) < max_nodes_per_group:
                    ingress_entries.append(node)
            elif f.auditor_name in cls.CROWN_JEWEL_AUDITORS:
                if f.severity.upper() in ("CRITICAL", "HIGH") and len(crown_jewels) < max_nodes_per_group:
                    crown_jewels.append(node)

        # 2. Lightweight source scan for ports, CORS, IPC bridges, and active defense gates
        if target_path and target_path.exists():
            source_files = BaseAuditor.find_source_files(
                target_path,
                extensions=[".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"],
            )
            for sf in source_files[:400]:
                try:
                    content = sf.read_text(encoding="utf-8", errors="ignore")
                    content_lower = content.lower()
                    rel = cls._rel_path(str(sf), target_path)

                    for gate_name, patterns in cls.DEFENSE_SIGNALS.items():
                        if any(p in content_lower for p in patterns):
                            defense_gates.add(gate_name)

                    if len(bridges) < max_nodes_per_group:
                        m_port = cls.PORT_LISTEN_REGEX.search(content)
                        if m_port:
                            port = m_port.group("port") or m_port.group("port2")
                            key = f"port:{port}:{rel}"
                            if key not in seen_bridges:
                                seen_bridges.add(key)
                                bridges.append({"type": "Listener", "detail": f"Port {port}", "location": rel})

                    if len(bridges) < max_nodes_per_group:
                        m_cors = cls.CORS_BRIDGE_REGEX.search(content)
                        if m_cors:
                            detail = cls._short_label(m_cors.group(0), 40)
                            key = f"cors:{rel}"
                            if key not in seen_bridges:
                                seen_bridges.add(key)
                                bridges.append({"type": "CORS", "detail": detail, "location": rel})

                    if len(bridges) < max_nodes_per_group:
                        m_ipc = cls.IPC_BRIDGE_REGEX.search(content)
                        if m_ipc:
                            detail = m_ipc.group(0)
                            key = f"ipc:{detail}:{rel}"
                            if key not in seen_bridges:
                                seen_bridges.add(key)
                                bridges.append({"type": "IPC", "detail": detail, "location": rel})
                except Exception:
                    continue

        return {
            "crown_jewels": crown_jewels,
            "bridges": bridges,
            "defense_gates": sorted(defense_gates),
            "ingress_entries": ingress_entries,
            "parity_gaps": parity_gaps,
        }

    @classmethod
    def render_mermaid(cls, topology: Dict[str, Any]) -> str:
        """Render a clean, GitHub-compatible Mermaid flowchart LR of the attack surface topology."""
        if not topology:
            return ""

        ingress = topology.get("ingress_entries", [])[:5]
        bridges = topology.get("bridges", [])[:5]
        jewels = topology.get("crown_jewels", [])[:5]
        gaps = topology.get("parity_gaps", [])[:4]
        gates = topology.get("defense_gates", [])[:6]

        if not (ingress or bridges or jewels or gaps):
            return ""

        lines = ["```mermaid", "flowchart LR"]

        if ingress:
            lines.append('    subgraph Ingress["Ingress / Exposed Surface"]')
            for i, n in enumerate(ingress, 1):
                lbl = cls._short_label(f"{n['title']} ({n['location']})")
                lines.append(f'        I{i}["{lbl}"]')
            lines.append("    end")

        if bridges:
            lines.append('    subgraph Bridges["Cross-Boundary Bridges"]')
            for i, b in enumerate(bridges, 1):
                lbl = cls._short_label(f"{b['type']}: {b['detail']} ({b['location']})")
                lines.append(f'        B{i}["{lbl}"]')
            lines.append("    end")

        if jewels:
            lines.append('    subgraph Jewels["Crown Jewels (High-Impact Sinks)"]')
            for i, j in enumerate(jewels, 1):
                lbl = cls._short_label(f"[{j['severity']}] {j['title']} ({j['location']})")
                lines.append(f'        J{i}["{lbl}"]')
            lines.append("    end")

        if gaps:
            lines.append('    subgraph Gaps["Security Parity Gaps"]')
            for i, g in enumerate(gaps, 1):
                lbl = cls._short_label(f"{g['title']} ({g['location']})")
                lines.append(f'        P{i}["{lbl}"]')
            lines.append("    end")

        if gates:
            lines.append('    subgraph Gates["Observed Defense Gates"]')
            for i, g in enumerate(gates, 1):
                lines.append(f'        G{i}["{cls._short_label(g)}"]')
            lines.append("    end")

        # Connect layers conceptually to guide backward reasoning
        if ingress and bridges:
            lines.append("    I1 -.-> B1")
        if bridges and jewels:
            lines.append("    B1 -.-> J1")
        elif ingress and jewels:
            lines.append("    I1 -.-> J1")
        if gaps and jewels:
            lines.append("    P1 -.-> J1")

        lines.append("```")
        return "\n".join(lines)
