"""Custom YAML rule auditor for user-defined security checks (--rules rules.yaml)."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml

from .base import AuditFinding, BaseAuditor


class CustomRuleAuditor(BaseAuditor):
    """
    Executes user-defined regex rules loaded from a YAML file.

    Expected YAML schema:
        rules:
          - id: CUSTOM-MCP-001
            title: "Unvalidated MCP Shell Call"
            severity: CRITICAL          # LOW | MEDIUM | HIGH | CRITICAL
            category: "Custom Rule"
            languages: [".py", ".ts"]   # optional, defaults to common code/UI extensions
            pattern: "mcp\\.call_tool\\s*\\([^)]*shell"
            exclude_pattern: "allowlist" # optional regex skipped if matched on the same line or nearby window
            message: "MCP tool invocation exposes shell flag."
            remediation: "Validate tool arguments against a strict allowlist."
    """

    name: str = "CustomRuleAuditor"
    code: str = "custom"
    description: str = "Runs custom user-defined regex rules from a YAML file (--rules)."
    category: str = "Custom Security Rule"

    DEFAULT_EXTENSIONS = [".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".svelte", ".vue", ".html", ".json", ".yaml", ".yml"]

    def __init__(self, rules_path: Path):
        self.rules_path = Path(rules_path)
        self.rules: List[Dict[str, Any]] = self._load_rules(self.rules_path)

    @classmethod
    def _load_rules(cls, rules_path: Path) -> List[Dict[str, Any]]:
        if not rules_path.exists():
            raise FileNotFoundError(f"Custom rules file not found: {rules_path}")
        raw = yaml.safe_load(rules_path.read_text(encoding="utf-8")) or {}
        rule_list = raw.get("rules", raw) if isinstance(raw, dict) else raw
        if not isinstance(rule_list, list):
            raise ValueError("Custom rules YAML must contain a list of rules (top-level or under 'rules:').")

        compiled: List[Dict[str, Any]] = []
        for idx, item in enumerate(rule_list, 1):
            if not isinstance(item, dict) or not item.get("pattern"):
                raise ValueError(f"Custom rule #{idx} is missing required 'pattern' field.")
            rule_id = str(item.get("id") or f"CUSTOM-{idx:03d}")
            exts = item.get("languages") or cls.DEFAULT_EXTENSIONS
            norm_exts = [e.lower() if e.startswith(".") else f".{e.lower()}" for e in exts]
            flags = 0 if item.get("case_sensitive", False) else re.IGNORECASE
            compiled.append(
                {
                    "id": rule_id,
                    "title": str(item.get("title") or rule_id),
                    "severity": str(item.get("severity") or "MEDIUM").upper(),
                    "category": str(item.get("category") or cls.category),
                    "extensions": norm_exts,
                    "regex": re.compile(str(item["pattern"]), flags | re.MULTILINE),
                    "exclude_regex": re.compile(str(item["exclude_pattern"]), flags) if item.get("exclude_pattern") else None,
                    "message": str(item.get("message") or f"Matched custom rule '{rule_id}'."),
                    "remediation": str(item.get("remediation") or "Review this match and apply appropriate hardening."),
                }
            )
        return compiled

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

        sev_rank = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
        min_rank = sev_rank.get(min_severity.upper(), 0) if min_severity else 0

        # Collect candidate files across the union of rule extensions
        all_exts = sorted({ext for r in self.rules for ext in r["extensions"]})
        files = self.find_source_files(target_path, extensions=all_exts)
        findings: List[AuditFinding] = []

        for f in files:
            ext = f.suffix.lower()
            applicable = [r for r in self.rules if ext in r["extensions"] and sev_rank.get(r["severity"], 1) >= min_rank]
            if not applicable:
                continue
            try:
                content = f.read_text(encoding="utf-8", errors="ignore")
                lines = content.splitlines()
            except Exception:
                continue

            for rule in applicable:
                for m in rule["regex"].finditer(content):
                    line_no = content[: m.start()].count("\n") + 1
                    line_clean = lines[line_no - 1].strip() if 0 <= line_no - 1 < len(lines) else ""
                    if line_clean.startswith(("#", "//", "/*")):
                        continue
                    if rule["exclude_regex"]:
                        window = "\n".join(lines[max(0, line_no - 3) : min(len(lines), line_no + 2)])
                        if rule["exclude_regex"].search(window):
                            continue
                    digest = hashlib.md5(f"{f}:{line_no}:{rule['id']}".encode("utf-8")).hexdigest()[:8]
                    findings.append(
                        AuditFinding(
                            id=f"{rule['id']}-{digest}",
                            auditor_name=self.name,
                            title=rule["title"],
                            severity=rule["severity"],
                            category=rule["category"],
                            file_path=str(f),
                            line_number=line_no,
                            code_snippet=self.get_code_snippet(lines, line_no),
                            details=rule["message"],
                            remediation=rule["remediation"],
                            is_reachable=True,
                        )
                    )

        return findings
