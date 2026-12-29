"""Auditor modules and registry for AgentRadar security scanning."""

from __future__ import annotations

from typing import Dict, List, Optional, Type

from .base import AuditFinding, BaseAuditor
from .dependency_auditor import DependencyAuditor
from .insecure_tool_auditor import InsecureToolAuditor
from .memory_state_auditor import MemoryStateAuditor
from .sandbox_auditor import SandboxAuditor
from .ssrf_auditor import SSRFAuditor
from .xss_auditor import XSSAuditor
from .file_workspace_auditor import FileWorkspaceAuditor
from .credential_leak_auditor import CredentialLeakAuditor
from .runaway_agent_auditor import RunawayAgentAuditor
from .agent_auth_auditor import AgentAuthAuditor
from .rce_auditor import RCEAuditor
from ..parity_detector import ParityGapDetector

AUDITOR_REGISTRY: Dict[str, Type[BaseAuditor]] = {
    "dependency": DependencyAuditor,
    "tool": InsecureToolAuditor,
    "ssrf": SSRFAuditor,
    "sandbox": SandboxAuditor,
    "memory": MemoryStateAuditor,
    "xss": XSSAuditor,
    "file": FileWorkspaceAuditor,
    "path": FileWorkspaceAuditor,
    "secret": CredentialLeakAuditor,
    "leak": CredentialLeakAuditor,
    "loop": RunawayAgentAuditor,
    "dos": RunawayAgentAuditor,
    "auth": AgentAuthAuditor,
    "rbac": AgentAuthAuditor,
    "rce": RCEAuditor,
    "deser": RCEAuditor,
    "ssti": RCEAuditor,
    "zmq": RCEAuditor,
    "parity": ParityGapDetector,
    "gap": ParityGapDetector,
    "baseline": ParityGapDetector,
}


def get_all_auditors() -> List[BaseAuditor]:
    """Instantiate all registered auditors in standard execution order."""
    return [
        DependencyAuditor(),
        InsecureToolAuditor(),
        SSRFAuditor(),
        SandboxAuditor(),
        MemoryStateAuditor(),
        XSSAuditor(),
        FileWorkspaceAuditor(),
        CredentialLeakAuditor(),
        RunawayAgentAuditor(),
        AgentAuthAuditor(),
        RCEAuditor(),
        ParityGapDetector(),
    ]


def get_auditors_by_selection(modules: Optional[List[str]] = None) -> List[BaseAuditor]:
    """
    Retrieve and instantiate auditors based on code names or shortcuts.
    Supported codes: 'dependency', 'tool', 'ssrf', 'sandbox', 'memory', 'xss', 'file' (or 'path'), 'secret' (or 'leak'), 'loop' (or 'dos'), 'auth' (or 'rbac'), or 'all'.
    """
    if not modules or "all" in [m.lower() for m in modules]:
        return get_all_auditors()

    auditors: List[BaseAuditor] = []
    for mod in modules:
        mod_clean = mod.strip().lower()
        if mod_clean in AUDITOR_REGISTRY:
            auditors.append(AUDITOR_REGISTRY[mod_clean]())
        else:
            # Check for partial or friendly name match
            matched = False
            for code_key, cls in AUDITOR_REGISTRY.items():
                if mod_clean in code_key or mod_clean in cls.name.lower():
                    auditors.append(cls())
                    matched = True
                    break
            if not matched:
                raise ValueError(
                    f"Unknown auditor module '{mod}'. Available modules: {list(AUDITOR_REGISTRY.keys()) + ['all']}"
                )

    return auditors


__all__ = [
    "AuditFinding",
    "BaseAuditor",
    "DependencyAuditor",
    "InsecureToolAuditor",
    "SSRFAuditor",
    "SandboxAuditor",
    "MemoryStateAuditor",
    "XSSAuditor",
    "FileWorkspaceAuditor",
    "CredentialLeakAuditor",
    "RunawayAgentAuditor",
    "AgentAuthAuditor",
    "RCEAuditor",
    "ParityGapDetector",
    "AUDITOR_REGISTRY",
    "get_all_auditors",
    "get_auditors_by_selection",
]
