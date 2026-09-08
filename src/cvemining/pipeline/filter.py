"""3-Tier Filtering Pipeline - Layer 1 (Whitelist) & Layer 2 (Rules & Exclusion)."""

from __future__ import annotations

import re
from typing import Dict, List, Optional, Tuple
from pydantic import BaseModel

from ..config import settings
from ..models.cve import RawAdvisory


class FilterResult(BaseModel):
    passed: bool
    stage: str  # "L1_WHITELIST", "L2_KEYWORD", "REJECTED"
    framework: Optional[str] = None
    package_name: Optional[str] = None
    reason: str


class AdvisoryFilter:
    """Implements Layer 1 (Whitelist) and Layer 2 (Keyword & Noise Rejection)."""

    def __init__(self):
        self.packages_config = settings.load_packages_whitelist()
        self.keywords_config = settings.load_keywords_config()
        self._init_mappings()

    def _init_mappings(self) -> None:
        # Build lookup table: lower_package_name -> framework_name
        self.pkg_to_framework: Dict[str, str] = {}
        self.repo_to_framework: Dict[str, str] = {}

        for group, items in self.packages_config.items():
            if isinstance(items, list):
                for item in items:
                    fw_name = item.get("name", "Unknown")
                    for pkg in item.get("packages", []):
                        self.pkg_to_framework[pkg.lower()] = fw_name
                    for repo in item.get("repos", []):
                        self.repo_to_framework[repo.lower()] = fw_name

        self.positive_keywords: List[str] = [
            k.lower() for k in self.keywords_config.get("positive_keywords", [])
        ]
        self.negative_keywords: List[str] = [
            k.lower() for k in self.keywords_config.get("negative_keywords", [])
        ]
        self.cwe_interest: List[str] = self.keywords_config.get("agent_cwe_interest", [])

    def _check_negative_keywords(self, text: str) -> Optional[str]:
        """Check if text contains noise keywords that warrant instant rejection."""
        lower_text = text.lower()
        for neg in self.negative_keywords:
            pattern = rf"\b{re.escape(neg)}\b"
            if re.search(pattern, lower_text):
                # Extra check: if it explicitly mentions LangChain, AutoGen etc., don't reject purely on negative keyword
                for pkg in self.pkg_to_framework:
                    if pkg in lower_text:
                        return None
                return neg
        return None

    def check_l1_whitelist(self, advisory: RawAdvisory) -> Optional[Tuple[str, str]]:
        """Check if advisory matches package or repository whitelist.
        Returns: (framework_name, matched_package_or_repo)
        """
        # 1. Check affected packages
        for pkg in advisory.affected_packages:
            pkg_lower = pkg.lower()
            if pkg_lower in self.pkg_to_framework:
                return (self.pkg_to_framework[pkg_lower], pkg)

        # 2. Check title or references for GitHub repos or packages
        full_text = f"{advisory.title} {advisory.summary} {' '.join(advisory.references)}".lower()
        for pkg, fw in self.pkg_to_framework.items():
            pattern = rf"\b{re.escape(pkg)}\b"
            if re.search(pattern, full_text):
                return (fw, pkg)

        for repo, fw in self.repo_to_framework.items():
            if repo in full_text:
                return (fw, repo)

        return None

    def check_l2_keywords(self, advisory: RawAdvisory) -> Tuple[bool, str]:
        """Check if advisory matches Agent security keywords without matching exclusion patterns."""
        combined_text = f"{advisory.title}\n{advisory.summary}\n{advisory.description}"

        # 1. Negative exclusion check
        neg_hit = self._check_negative_keywords(combined_text)
        if neg_hit:
            return False, f"Rejected by negative noise keyword: '{neg_hit}'"

        # 2. Positive keyword check
        lower_text = combined_text.lower()
        matched_pos = []
        for kw in self.positive_keywords:
            if kw in lower_text:
                matched_pos.append(kw)

        if matched_pos:
            return True, f"Matched positive keywords: {', '.join(matched_pos[:3])}"

        return False, "Did not match positive LLM Agent keywords"

    def evaluate(self, advisory: RawAdvisory) -> FilterResult:
        """Evaluate advisory through L1 and L2 filters."""
        # Layer 1: Whitelist
        l1_match = self.check_l1_whitelist(advisory)
        if l1_match:
            fw_name, pkg_name = l1_match
            # Also check if it's completely overridden by a negative keyword without actual agent relevance
            combined_text = f"{advisory.title}\n{advisory.summary}\n{advisory.description}"
            neg_hit = self._check_negative_keywords(combined_text)
            if neg_hit and fw_name == "Unknown":
                return FilterResult(
                    passed=False,
                    stage="REJECTED",
                    reason=f"Rejected by negative keyword '{neg_hit}'"
                )

            return FilterResult(
                passed=True,
                stage="L1_WHITELIST",
                framework=fw_name,
                package_name=pkg_name,
                reason=f"Matched whitelisted package/repo '{pkg_name}' ({fw_name})"
            )

        # Layer 2: Rules & Keywords
        l2_passed, l2_reason = self.check_l2_keywords(advisory)
        if l2_passed:
            return FilterResult(
                passed=True,
                stage="L2_KEYWORD",
                framework="AI/LLM Agent",
                package_name=advisory.affected_packages[0] if advisory.affected_packages else "general",
                reason=l2_reason
            )

        return FilterResult(
            passed=False,
            stage="REJECTED",
            reason=l2_reason
        )
