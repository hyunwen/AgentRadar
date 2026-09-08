"""Google OSV (Open Source Vulnerabilities, osv.dev) Collector."""

from __future__ import annotations

import logging
import math
import re
from typing import Any, Dict, List, Optional, Set
import httpx

from ..config import settings
from ..models.cve import RawAdvisory
from .base import BaseCollector

logger = logging.getLogger(__name__)

ECOSYSTEM_MAP = {
    "pypi": "PyPI",
    "pip": "PyPI",
    "npm": "npm",
    "go": "Go",
    "golang": "Go",
    "nuget": "NuGet",
    "cargo": "crates.io",
    "crates.io": "crates.io"
}


def calculate_cvss31_score(vector: str) -> Optional[float]:
    """Calculate CVSS v3.1 base score from vector string according to FIRST specification."""
    if not vector or not ("CVSS:3.1" in vector or "CVSS:3.0" in vector):
        return None
    try:
        clean_vector = vector.replace("CVSS:3.1/", "").replace("CVSS:3.0/", "")
        parts = dict(p.split(":") for p in clean_vector.split("/") if ":" in p)

        av_map = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
        ac_map = {"L": 0.77, "H": 0.44}
        ui_map = {"N": 0.85, "R": 0.62}
        scope = parts.get("S", "U")
        if scope == "U":
            pr_map = {"N": 0.85, "L": 0.62, "H": 0.27}
        else:
            pr_map = {"N": 0.85, "L": 0.68, "H": 0.50}
        c_map = {"H": 0.56, "L": 0.22, "N": 0.0}
        i_map = {"H": 0.56, "L": 0.22, "N": 0.0}
        a_map = {"H": 0.56, "L": 0.22, "N": 0.0}

        av = av_map.get(parts.get("AV", "N"), 0.85)
        ac = ac_map.get(parts.get("AC", "L"), 0.77)
        pr = pr_map.get(parts.get("PR", "N"), 0.85)
        ui = ui_map.get(parts.get("UI", "N"), 0.85)
        c = c_map.get(parts.get("C", "N"), 0.0)
        i = i_map.get(parts.get("I", "N"), 0.0)
        a = a_map.get(parts.get("A", "N"), 0.0)

        iss = 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a))
        if scope == "U":
            impact = 6.42 * iss
        else:
            impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
        exploitability = 8.22 * av * ac * pr * ui

        if impact <= 0:
            return 0.0
        if scope == "U":
            score = min(impact + exploitability, 10.0)
        else:
            score = min(1.08 * (impact + exploitability), 10.0)
        return math.ceil(round(score, 4) * 10.0) / 10.0
    except Exception:
        return None


def severity_from_score(score: Optional[float]) -> str:
    """Derive severity label from numeric CVSS score."""
    if score is None:
        return "UNKNOWN"
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0.0:
        return "LOW"
    return "NONE"


class OSVCollector(BaseCollector):
    """Fetches open source vulnerability data from Google OSV (osv.dev) API."""

    source_name: str = "osv"
    BASE_URL = "https://api.osv.dev/v1"

    def __init__(self):
        self.headers = {
            "Content-Type": "application/json",
            "User-Agent": "AgentRadar-CVE-Miner/1.0"
        }

    def _get_whitelist_packages(self) -> List[Dict[str, str]]:
        """Extract packages and ecosystems from packages.json."""
        pkg_cfg = settings.load_packages_whitelist()
        queries: List[Dict[str, str]] = []
        seen: Set[str] = set()

        for group in ["frameworks", "platforms", "orchestration_and_rag", "coding_and_developer_agents"]:
            for item in pkg_cfg.get(group, []):
                for eco in item.get("ecosystems", []):
                    mapped_eco = ECOSYSTEM_MAP.get(eco.lower())
                    if not mapped_eco:
                        continue
                    for pkg in item.get("packages", []):
                        key = f"{mapped_eco}:{pkg}"
                        if key not in seen:
                            seen.add(key)
                            queries.append({"name": pkg, "ecosystem": mapped_eco})
        return queries

    def _parse_item(self, item: Dict[str, Any]) -> RawAdvisory:
        """Parse an OSV schema JSON object into a RawAdvisory."""
        item_id = item.get("id", "UNKNOWN")
        aliases = item.get("aliases", [])

        # 1. Determine canonical CVE ID and GHSA ID
        cve_id: Optional[str] = None
        if item_id.startswith("CVE-"):
            cve_id = item_id
        else:
            for alias in aliases:
                if alias.startswith("CVE-"):
                    cve_id = alias
                    break

        ghsa_id: Optional[str] = None
        if item_id.startswith("GHSA-"):
            ghsa_id = item_id
        else:
            for alias in aliases:
                if alias.startswith("GHSA-"):
                    ghsa_id = alias
                    break

        summary = item.get("summary") or ""
        details = item.get("details") or ""
        first_line = details.split("\n")[0].strip() if details else ""
        title = summary or (first_line[:100] + "..." if len(first_line) > 100 else first_line) or (cve_id or item_id)

        # 2. CVSS Vector, Score, and Severity
        cvss_score: Optional[float] = None
        cvss_vector: Optional[str] = None
        severity: str = "UNKNOWN"

        for sev in item.get("severity", []):
            s_type = sev.get("type", "")
            s_val = sev.get("score", "")
            if "CVSS_V3" in s_type or "CVSS:3" in s_val:
                cvss_vector = s_val
                cvss_score = calculate_cvss31_score(s_val)
                break
            elif "CVSS_V4" in s_type or "CVSS:4" in s_val:
                if not cvss_vector:
                    cvss_vector = s_val

        # Check database_specific for explicit severity
        db_specific = item.get("database_specific") or {}
        explicit_sev = db_specific.get("severity")
        if explicit_sev:
            norm_sev = str(explicit_sev).upper()
            if norm_sev == "MODERATE":
                norm_sev = "MEDIUM"
            severity = norm_sev
        elif cvss_score is not None:
            severity = severity_from_score(cvss_score)

        # 3. CWE IDs
        cwe_ids: List[str] = []
        for cwe in db_specific.get("cwe_ids", []):
            if cwe and cwe.startswith("CWE-") and cwe not in cwe_ids:
                cwe_ids.append(cwe)

        if not cwe_ids and details:
            found_cwes = re.findall(r"\b(CWE-\d+)\b", details)
            for fc in found_cwes:
                if fc not in cwe_ids:
                    cwe_ids.append(fc)

        # 4. Affected packages, version ranges, and fixed versions
        affected_pkgs: List[str] = []
        affected_versions_list: List[str] = []
        fixed_versions_list: List[str] = []

        for aff in item.get("affected", []):
            pkg_info = aff.get("package") or {}
            pkg_name = pkg_info.get("name")
            if pkg_name and pkg_name not in affected_pkgs:
                affected_pkgs.append(pkg_name)

            for rng in aff.get("ranges", []):
                for ev in rng.get("events", []):
                    if "fixed" in ev:
                        fixed_versions_list.append(ev["fixed"])
                    elif "introduced" in ev and ev["introduced"] != "0":
                        affected_versions_list.append(f">={ev['introduced']}")

            for v in aff.get("versions", []):
                if v not in affected_versions_list and len(affected_versions_list) < 5:
                    affected_versions_list.append(v)

        # 5. References
        references: List[str] = []
        for ref in item.get("references", []):
            if isinstance(ref, dict) and "url" in ref:
                url = ref["url"]
                if url and url not in references:
                    references.append(url)
            elif isinstance(ref, str) and ref not in references:
                references.append(ref)

        return RawAdvisory(
            source=self.source_name,
            source_id=item_id,
            cve_id=cve_id,
            title=title,
            summary=summary,
            description=details or summary,
            severity=severity,
            cvss_score=cvss_score,
            cvss_vector=cvss_vector,
            cwe_ids=cwe_ids,
            affected_packages=affected_pkgs,
            affected_versions="; ".join(affected_versions_list) if affected_versions_list else None,
            fixed_versions="; ".join(set(fixed_versions_list)) if fixed_versions_list else None,
            references=references,
            published_at=item.get("published"),
            updated_at=item.get("modified"),
            raw_json=item
        )

    def fetch_by_cve(self, cve_id: str) -> Optional[RawAdvisory]:
        """Fetch vulnerability record by CVE ID from OSV."""
        with httpx.Client(headers=self.headers, timeout=20.0) as client:
            try:
                resp = client.get(f"{self.BASE_URL}/vulns/{cve_id}")
                if resp.status_code == 404:
                    return None
                resp.raise_for_status()
                return self._parse_item(resp.json())
            except Exception as e:
                logger.error(f"Error fetching CVE {cve_id} from OSV: {e}")
        return None

    def fetch_since(
        self,
        since: Optional[str] = None,
        limit: Optional[int] = None,
        packages: Optional[List[Dict[str, str]]] = None
    ) -> List[RawAdvisory]:
        """Fetch advisories for whitelisted packages incrementally via /v1/querybatch and /v1/vulns/{id}."""
        from concurrent.futures import ThreadPoolExecutor

        pkgs_to_query = packages or self._get_whitelist_packages()
        results: List[RawAdvisory] = []
        seen_ids: Set[str] = set()

        batch_size = 50
        limits = httpx.Limits(max_connections=60, max_keepalive_connections=30)
        with httpx.Client(headers=self.headers, timeout=30.0, limits=limits) as client:
            candidate_ids: List[str] = []

            for i in range(0, len(pkgs_to_query), batch_size):
                batch = pkgs_to_query[i:i + batch_size]
                queries = [{"package": p} for p in batch]

                try:
                    resp = client.post(
                        f"{self.BASE_URL}/querybatch",
                        json={"queries": queries}
                    )
                    resp.raise_for_status()
                    data = resp.json()

                    for r in data.get("results", []):
                        for v in r.get("vulns", []):
                            v_id = v.get("id", "")
                            if not v_id or v_id in seen_ids:
                                continue

                            # Incremental filter on modified / published timestamp
                            if since:
                                mod_time = v.get("modified") or v.get("published")
                                if mod_time and mod_time < since:
                                    continue

                            seen_ids.add(v_id)
                            candidate_ids.append(v_id)

                            if limit and len(candidate_ids) >= limit:
                                break
                        if limit and len(candidate_ids) >= limit:
                            break

                except Exception as e:
                    logger.error(f"Error executing OSV querybatch (chunk {i//batch_size}): {e}")

                if limit and len(candidate_ids) >= limit:
                    break

            logger.info(f"OSV: Identified {len(candidate_ids)} candidate vulnerability records. Fetching details...")

            # Concurrently fetch full vulnerability records for candidate IDs
            def _fetch_vuln(vid: str) -> Optional[RawAdvisory]:
                try:
                    r = client.get(f"{self.BASE_URL}/vulns/{vid}")
                    if r.status_code == 200:
                        return self._parse_item(r.json())
                except Exception as ex:
                    logger.debug(f"Failed to fetch OSV detail for {vid}: {ex}")
                return None

            with ThreadPoolExecutor(max_workers=30) as executor:
                fetched_items = list(executor.map(_fetch_vuln, candidate_ids))

            for item in fetched_items:
                if item:
                    results.append(item)
                    if limit and len(results) >= limit:
                        break

        return results
