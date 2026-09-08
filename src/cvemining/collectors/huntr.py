"""Huntr / Protect AI Security Advisory Collector."""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional
import httpx

from ..config import settings
from ..models.cve import RawAdvisory
from .base import BaseCollector

logger = logging.getLogger(__name__)


class HuntrCollector(BaseCollector):
    """Fetches AI/ML & Agent specific security advisories from Huntr / Protect AI."""

    source_name: str = "huntr"
    HUNTR_API_URL = "https://api.huntr.com/v1/bounties"

    def __init__(self, token: Optional[str] = None):
        self.token = token
        self.headers = {
            "User-Agent": "cvemining-collector/0.1.0",
            "Accept": "application/json"
        }

    def _parse_bounty(self, item: Dict[str, Any]) -> RawAdvisory:
        bounty_id = item.get("id") or item.get("slug", "unknown")
        cve_id = item.get("cveId") or item.get("cve_id")
        title = item.get("title") or item.get("vulnerabilityTitle") or ""
        desc = item.get("description") or item.get("vulnerabilityDescription") or title

        cvss = item.get("cvss") or {}
        score = cvss.get("score")
        vector = cvss.get("vector")
        severity = (item.get("severity") or "UNKNOWN").upper()

        pkg = item.get("package") or item.get("repository", {}).get("name") or "unknown"
        cwes = []
        if item.get("cwe"):
            cwes.append(item["cwe"] if item["cwe"].startswith("CWE-") else f"CWE-{item['cwe']}")

        refs = []
        if item.get("url"):
            refs.append(item["url"])
        elif bounty_id:
            refs.append(f"https://huntr.com/bounties/{bounty_id}")

        return RawAdvisory(
            source=self.source_name,
            source_id=str(bounty_id),
            cve_id=cve_id,
            title=title,
            summary=title,
            description=desc,
            severity=severity,
            cvss_score=float(score) if score is not None else None,
            cvss_vector=vector,
            cwe_ids=cwes,
            affected_packages=[pkg] if pkg and pkg != "unknown" else [],
            affected_versions=item.get("vulnerableVersions"),
            fixed_versions=item.get("fixedVersions"),
            references=refs,
            published_at=item.get("disclosedAt") or item.get("publishedAt"),
            updated_at=item.get("updatedAt"),
            raw_json=item
        )

    def fetch_since(
        self,
        since: Optional[str] = None,
        limit: Optional[int] = None
    ) -> List[RawAdvisory]:
        """Fetch advisories from Huntr feed."""
        results: List[RawAdvisory] = []
        try:
            with httpx.Client(headers=self.headers, timeout=20.0) as client:
                params: Dict[str, Any] = {"limit": limit or 50}
                resp = client.get(self.HUNTR_API_URL, params=params)
                if resp.status_code == 200:
                    items = resp.json()
                    bounties = items.get("data", items) if isinstance(items, dict) else items
                    for it in bounties:
                        if isinstance(it, dict):
                            results.append(self._parse_bounty(it))
                            if limit and len(results) >= limit:
                                break
        except Exception as e:
            logger.debug(f"Huntr API direct query note: {e}. Huntr CVEs are also captured via GHSA & NVD.")

        return results

    def fetch_by_cve(self, cve_id: str) -> Optional[RawAdvisory]:
        """Fetch Huntr details by CVE."""
        try:
            with httpx.Client(headers=self.headers, timeout=15.0) as client:
                resp = client.get(f"{self.HUNTR_API_URL}", params={"cveId": cve_id})
                if resp.status_code == 200:
                    data = resp.json()
                    bounties = data.get("data", data) if isinstance(data, dict) else data
                    if bounties and len(bounties) > 0:
                        return self._parse_bounty(bounties[0])
        except Exception:
            pass
        return None
