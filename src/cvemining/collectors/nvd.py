"""National Vulnerability Database (NVD 2.0) API Collector."""

from __future__ import annotations

import logging
import time
from typing import Any, Dict, List, Optional
import httpx

from ..config import settings
from ..models.cve import RawAdvisory
from .base import BaseCollector

logger = logging.getLogger(__name__)


class NVDCollector(BaseCollector):
    """Fetches official CVE data from NIST NVD 2.0 API."""

    source_name: str = "nvd"
    BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

    def __init__(self, api_key: Optional[str] = None):
        self.api_key = api_key or settings.nvd_api_key
        self.headers = {
            "User-Agent": "cvemining-collector/0.1.0"
        }
        if self.api_key:
            self.headers["apiKey"] = self.api_key

    def _parse_cve_item(self, item: Dict[str, Any]) -> RawAdvisory:
        cve_obj = item.get("cve", {})
        cve_id = cve_obj.get("id", "UNKNOWN")

        # English description
        desc_text = ""
        for desc in cve_obj.get("descriptions", []):
            if desc.get("lang") == "en":
                desc_text = desc.get("value", "")
                break
        if not desc_text and cve_obj.get("descriptions"):
            desc_text = cve_obj["descriptions"][0].get("value", "")

        # CVSS Metrics
        metrics = cve_obj.get("metrics", {})
        cvss_score: Optional[float] = None
        cvss_vector: Optional[str] = None
        severity = "UNKNOWN"

        # Check CVSS v3.1 then v3.0 then v2.0
        cvss31 = metrics.get("cvssMetricV31", [])
        if cvss31:
            data = cvss31[0].get("cvssData", {})
            cvss_score = data.get("baseScore")
            cvss_vector = data.get("vectorString")
            severity = data.get("baseSeverity", "UNKNOWN")
        else:
            cvss30 = metrics.get("cvssMetricV30", [])
            if cvss30:
                data = cvss30[0].get("cvssData", {})
                cvss_score = data.get("baseScore")
                cvss_vector = data.get("vectorString")
                severity = data.get("baseSeverity", "UNKNOWN")

        # CWEs
        cwes: List[str] = []
        for w in cve_obj.get("weaknesses", []):
            for d in w.get("description", []):
                val = d.get("value")
                if val and val.startswith("CWE-"):
                    cwes.append(val)

        # References
        references: List[str] = []
        for r in cve_obj.get("references", []):
            url = r.get("url")
            if url:
                references.append(url)

        title = desc_text[:100] + "..." if len(desc_text) > 100 else desc_text

        return RawAdvisory(
            source=self.source_name,
            source_id=cve_id,
            cve_id=cve_id,
            title=title,
            summary=title,
            description=desc_text,
            severity=severity.upper(),
            cvss_score=float(cvss_score) if cvss_score is not None else None,
            cvss_vector=cvss_vector,
            cwe_ids=list(set(cwes)),
            affected_packages=[],
            affected_versions=None,
            fixed_versions=None,
            references=references,
            published_at=cve_obj.get("published"),
            updated_at=cve_obj.get("lastModified"),
            raw_json=cve_obj
        )

    def fetch_since(
        self,
        since: Optional[str] = None,
        limit: Optional[int] = None,
        keyword: Optional[str] = None
    ) -> List[RawAdvisory]:
        """Fetch advisories incrementally from NVD 2.0 API."""
        results: List[RawAdvisory] = []
        results_per_page = 200
        if limit and limit < results_per_page:
            results_per_page = limit

        start_index = 0
        with httpx.Client(headers=self.headers, timeout=40.0) as client:
            while True:
                params: Dict[str, Any] = {
                    "resultsPerPage": results_per_page,
                    "startIndex": start_index
                }
                if keyword:
                    params["keywordSearch"] = keyword
                if since:
                    # Format standard ISO timestamp for NVD: YYYY-MM-DDTHH:MM:SS.000
                    clean_since = since.replace("Z", ".000")
                    if "." not in clean_since:
                        clean_since += ".000"
                    params["lastModStartDate"] = clean_since

                try:
                    resp = client.get(self.BASE_URL, params=params)
                    if resp.status_code == 403:
                        logger.warning("NVD rate limit hit or invalid API key.")
                        break
                    resp.raise_for_status()
                    data = resp.json()

                    vulnerabilities = data.get("vulnerabilities", [])
                    if not vulnerabilities:
                        break

                    for v in vulnerabilities:
                        adv = self._parse_cve_item(v)
                        results.append(adv)
                        if limit and len(results) >= limit:
                            return results

                    total_results = data.get("totalResults", 0)
                    start_index += len(vulnerabilities)
                    if start_index >= total_results:
                        break

                    # Honor NVD rate limits (0.6s with API key, 6s without)
                    time.sleep(0.7 if self.api_key else 5.0)

                except Exception as e:
                    logger.error(f"Error fetching from NVD API: {e}")
                    break

        return results

    def fetch_by_cve(self, cve_id: str) -> Optional[RawAdvisory]:
        """Direct lookup of a CVE by ID in NVD."""
        with httpx.Client(headers=self.headers, timeout=25.0) as client:
            try:
                resp = client.get(self.BASE_URL, params={"cveId": cve_id})
                resp.raise_for_status()
                data = resp.json()
                vulns = data.get("vulnerabilities", [])
                if vulns:
                    return self._parse_cve_item(vulns[0])
            except Exception as e:
                logger.error(f"Error querying NVD for {cve_id}: {e}")
        return None
