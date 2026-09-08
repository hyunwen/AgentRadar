"""Multi-source Advisory Fusion and Deduplication."""

from __future__ import annotations

from typing import Dict, List, Optional
from ..models.cve import RawAdvisory, AggregatedCVE
from ..models.classification import LLMClassificationResult

SEVERITY_RANK = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "MODERATE": 2,
    "LOW": 1,
    "UNKNOWN": 0
}


class AdvisoryFusion:
    """Fuses advisories from multiple sources by CVE ID."""

    @staticmethod
    def _pick_severity(s1: str, s2: str) -> str:
        r1 = SEVERITY_RANK.get(s1.upper(), 0)
        r2 = SEVERITY_RANK.get(s2.upper(), 0)
        return s1 if r1 >= r2 else s2

    @classmethod
    def fuse(
        cls,
        advisories: List[RawAdvisory],
        classification: Optional[LLMClassificationResult] = None,
        framework_hint: Optional[str] = None
    ) -> Optional[AggregatedCVE]:
        """Fuse a collection of advisories sharing the same CVE ID."""
        if not advisories:
            return None

        # Canonical ID
        cve_id = None
        ghsa_id = None
        for adv in advisories:
            if adv.cve_id and adv.cve_id.startswith("CVE-"):
                cve_id = adv.cve_id
            if adv.source == "ghsa" and adv.source_id.startswith("GHSA-"):
                ghsa_id = adv.source_id

        if not cve_id:
            cve_id = ghsa_id or advisories[0].source_id

        # Title: Pick longest informative title
        title = ""
        for adv in advisories:
            t = (adv.title or adv.summary).strip()
            if len(t) > len(title):
                title = t

        # Description: Pick longest comprehensive description
        description = ""
        for adv in advisories:
            d = (adv.description or "").strip()
            if len(d) > len(description):
                description = d

        # Severity & CVSS
        severity = "UNKNOWN"
        cvss_score: Optional[float] = None
        cvss_vector: Optional[str] = None

        for adv in advisories:
            if adv.severity:
                severity = cls._pick_severity(severity, adv.severity)
            if adv.cvss_score is not None:
                if cvss_score is None or adv.cvss_score > cvss_score:
                    cvss_score = adv.cvss_score
            if adv.cvss_vector and not cvss_vector:
                cvss_vector = adv.cvss_vector

        # CWEs & References
        cwe_set = set()
        ref_set = set()
        pkg_set = set()
        sources_set = set()
        affected_v_list = []
        fixed_v_list = []

        published_dates = []
        updated_dates = []

        for adv in advisories:
            sources_set.add(adv.source)
            for cwe in adv.cwe_ids:
                cwe_set.add(cwe)
            for ref in adv.references:
                ref_set.add(ref)
            for pkg in adv.affected_packages:
                pkg_set.add(pkg)
            if adv.affected_versions:
                affected_v_list.append(adv.affected_versions)
            if adv.fixed_versions:
                fixed_v_list.append(adv.fixed_versions)
            if adv.published_at:
                published_dates.append(adv.published_at)
            if adv.updated_at:
                updated_dates.append(adv.updated_at)

        package_name = next(iter(pkg_set)) if pkg_set else "unknown"
        framework = framework_hint or (classification.agent_framework if classification else "AI/LLM Agent")

        published_at = min(published_dates) if published_dates else None
        updated_at = max(updated_dates) if updated_dates else None

        return AggregatedCVE(
            cve_id=cve_id,
            ghsa_id=ghsa_id,
            title=title,
            description=description,
            framework=framework,
            package_name=package_name,
            severity=severity,
            cvss_score=cvss_score,
            cvss_vector=cvss_vector,
            cwe_ids=sorted(list(cwe_set)),
            affected_versions="; ".join(set(affected_v_list)) if affected_v_list else None,
            fixed_versions="; ".join(set(fixed_v_list)) if fixed_v_list else None,
            references=sorted(list(ref_set)),
            published_at=published_at,
            updated_at=updated_at,
            sources=sorted(list(sources_set)),
            classification=classification
        )

    @classmethod
    def identify_duplicates(cls, cves: List[AggregatedCVE]) -> List[AggregatedCVE]:
        """Detect duplicate CVE entries describing the same underlying issue across repositories and link them."""
        import re

        def extract_issue_keys(refs: List[str]) -> List[str]:
            keys = []
            for url in refs:
                m = re.search(r'github\.com/[^/]+/([^/]+)/(issues|pull)/(\d+)', url.lower())
                if m:
                    keys.append(f"{m.group(1)}:{m.group(2)}/{m.group(3)}")
            return keys

        # Known manual mapping pairs of verified identical CVE assignments
        known_duplicates = {
            "CVE-2023-38896": "CVE-2023-36095"
        }

        # Map each issue key to the primary CVE ID
        issue_to_primary: Dict[str, str] = {}
        cve_map: Dict[str, AggregatedCVE] = {c.cve_id: c for c in cves}

        # Sort CVEs so that earlier published or smaller numerical CVE ID is primary
        sorted_cves = sorted(cves, key=lambda x: (x.published_at or "9999", x.cve_id))

        for cve in sorted_cves:
            # Check known duplicates first
            if cve.cve_id in known_duplicates:
                target_primary_id = known_duplicates[cve.cve_id]
                cve.duplicate_of = target_primary_id
                if target_primary_id in cve_map:
                    if cve.cve_id not in cve_map[target_primary_id].aliases:
                        cve_map[target_primary_id].aliases.append(cve.cve_id)
                continue

            issue_keys = extract_issue_keys(cve.references)
            matched_primary_id = None

            for key in issue_keys:
                if key in issue_to_primary:
                    matched_primary_id = issue_to_primary[key]
                    break

            if matched_primary_id and matched_primary_id != cve.cve_id:
                cve.duplicate_of = matched_primary_id
                if matched_primary_id in cve_map:
                    if cve.cve_id not in cve_map[matched_primary_id].aliases:
                        cve_map[matched_primary_id].aliases.append(cve.cve_id)
            else:
                for key in issue_keys:
                    issue_to_primary[key] = cve.cve_id

        # Resolve transitive duplicate chains (e.g. if A -> B and B -> C, then A -> C)
        for cve_id, cve in cve_map.items():
            curr = cve.duplicate_of
            visited = set()
            while curr and curr in cve_map and curr != cve_id and curr not in visited:
                visited.add(curr)
                if cve_map[curr].duplicate_of:
                    curr = cve_map[curr].duplicate_of
                else:
                    break
            if curr and curr != cve_id:
                cve.duplicate_of = curr
                if cve.cve_id not in cve_map[curr].aliases:
                    cve_map[curr].aliases.append(cve.cve_id)
                cve.aliases = []

        # Deduplicate and sort aliases on all primaries
        for cve in cve_map.values():
            if cve.aliases:
                cve.aliases = sorted(list(set(cve.aliases)))

        return list(cve_map.values())
