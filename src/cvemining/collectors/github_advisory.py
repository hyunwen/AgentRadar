"""GitHub Advisory Database (GHSA) Collector."""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional
import httpx

from ..config import settings
from ..models.cve import RawAdvisory
from .base import BaseCollector

logger = logging.getLogger(__name__)


class GitHubAdvisoryCollector(BaseCollector):
    """Fetches security advisories from GitHub Advisory Database REST API."""

    source_name: str = "ghsa"
    BASE_URL = "https://api.github.com/advisories"

    def __init__(self, token: Optional[str] = None):
        self.token = token or settings.github_token
        self.headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "cvemining-agent-security/0.1.0"
        }
        if self.token:
            self.headers["Authorization"] = f"Bearer {self.token}"

    def _parse_item(self, item: Dict[str, Any]) -> RawAdvisory:
        cve_id = item.get("cve_id")
        ghsa_id = item.get("ghsa_id", "")
        summary = item.get("summary") or ""
        description = item.get("description") or ""
        severity = (item.get("severity") or "UNKNOWN").upper()

        cvss_data = item.get("cvss") or {}
        cvss_score = cvss_data.get("score")
        cvss_vector = cvss_data.get("vector_string")

        # CWEs
        cwes = []
        for c in item.get("cwes", []):
            cwe_id = c.get("cwe_id")
            if cwe_id:
                cwes.append(cwe_id)

        # Affected packages
        affected_pkgs: List[str] = []
        affected_versions_list: List[str] = []
        fixed_versions_list: List[str] = []

        for vuln in item.get("vulnerabilities", []):
            pkg_info = vuln.get("package") or {}
            pkg_name = pkg_info.get("name")
            if pkg_name and pkg_name not in affected_pkgs:
                affected_pkgs.append(pkg_name)
            
            v_range = vuln.get("vulnerable_version_range")
            if v_range:
                affected_versions_list.append(v_range)

            f_version = vuln.get("first_patched_version")
            if f_version:
                fixed_versions_list.append(f_version)

        # References
        references: List[str] = []
        for ref in item.get("references", []):
            if isinstance(ref, str):
                references.append(ref)
            elif isinstance(ref, dict) and "url" in ref:
                references.append(ref["url"])

        return RawAdvisory(
            source=self.source_name,
            source_id=ghsa_id or cve_id or "unknown",
            cve_id=cve_id,
            title=summary or (description[:80] + "..." if len(description) > 80 else description),
            summary=summary,
            description=description,
            severity=severity,
            cvss_score=float(cvss_score) if cvss_score is not None else None,
            cvss_vector=cvss_vector,
            cwe_ids=cwes,
            affected_packages=affected_pkgs,
            affected_versions="; ".join(affected_versions_list) if affected_versions_list else None,
            fixed_versions="; ".join(fixed_versions_list) if fixed_versions_list else None,
            references=references,
            published_at=item.get("published_at"),
            updated_at=item.get("updated_at"),
            raw_json=item
        )

    def fetch_since(
        self,
        since: Optional[str] = None,
        limit: Optional[int] = None,
        ecosystems: Optional[List[str]] = None
    ) -> List[RawAdvisory]:
        """Fetch advisories incrementally by updated_since."""
        ecosystems = ecosystems or ["pip", "npm"]
        results: List[RawAdvisory] = []
        seen_ids = set()

        per_page = 100
        if limit and limit < per_page:
            per_page = limit

        with httpx.Client(headers=self.headers, timeout=30.0) as client:
            for eco in ecosystems:
                page = 1
                while True:
                    params: Dict[str, Any] = {
                        "ecosystem": eco,
                        "per_page": per_page,
                        "page": page,
                        "sort": "updated",
                        "direction": "asc"
                    }
                    if since:
                        params["updated_since"] = since

                    try:
                        resp = client.get(self.BASE_URL, params=params)
                        if resp.status_code == 403:
                            logger.warning("GitHub API rate limit hit. Returning results collected so far.")
                            break
                        resp.raise_for_status()
                        items = resp.json()
                        if not items:
                            break

                        for it in items:
                            adv = self._parse_item(it)
                            key = adv.cve_id or adv.source_id
                            if key not in seen_ids:
                                seen_ids.add(key)
                                results.append(adv)

                            if limit and len(results) >= limit:
                                return results

                        page += 1
                        if len(items) < per_page:
                            break
                    except Exception as e:
                        logger.error(f"Error fetching from GitHub Advisory API ({eco}, page {page}): {e}")
                        break

        return results

    def fetch_by_cve(self, cve_id: str) -> Optional[RawAdvisory]:
        """Fetch specific advisory by CVE ID."""
        with httpx.Client(headers=self.headers, timeout=20.0) as client:
            try:
                resp = client.get(self.BASE_URL, params={"cve_id": cve_id})
                resp.raise_for_status()
                items = resp.json()
                if items:
                    return self._parse_item(items[0])
            except Exception as e:
                logger.error(f"Error fetching CVE {cve_id} from GitHub Advisory: {e}")
        return None
