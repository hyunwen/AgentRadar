"""CVE and Advisory models."""

from __future__ import annotations

from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field

from .classification import LLMClassificationResult


class RawAdvisory(BaseModel):
    """Raw advisory record fetched directly from a data source."""

    source: str = Field(description="Source name: ghsa, nvd, huntr")
    source_id: str = Field(description="Original ID in the source system (e.g. GHSA-xxx or CVE-xxx)")
    cve_id: Optional[str] = Field(default=None, description="Standard CVE ID (e.g. CVE-2023-xxxx)")
    title: str = Field(default="", description="Advisory title or short summary")
    summary: str = Field(default="", description="Summary of the vulnerability")
    description: str = Field(default="", description="Detailed description")
    severity: Optional[str] = Field(default="UNKNOWN", description="Severity (LOW, MEDIUM, HIGH, CRITICAL)")
    cvss_score: Optional[float] = Field(default=None, description="CVSS base score (0.0 - 10.0)")
    cvss_vector: Optional[str] = Field(default=None, description="CVSS vector string")
    cwe_ids: List[str] = Field(default_factory=list, description="Associated CWE IDs")
    affected_packages: List[str] = Field(default_factory=list, description="Names of affected packages")
    affected_versions: Optional[str] = Field(default=None, description="Version range affected")
    fixed_versions: Optional[str] = Field(default=None, description="Version where fix is introduced")
    references: List[str] = Field(default_factory=list, description="Reference URLs")
    published_at: Optional[str] = Field(default=None, description="ISO timestamp of publication")
    updated_at: Optional[str] = Field(default=None, description="ISO timestamp of last update")
    raw_json: Dict[str, Any] = Field(default_factory=dict, description="Full raw response payload")


class AggregatedCVE(BaseModel):
    """Unified and enriched CVE representation merged across multiple sources."""

    cve_id: str = Field(description="Canonical CVE ID, e.g. CVE-2024-XXXX")
    ghsa_id: Optional[str] = Field(default=None, description="GitHub Advisory ID if available")
    title: str = Field(default="", description="Normalized title")
    description: str = Field(default="", description="Comprehensive vulnerability description")
    framework: str = Field(default="Unknown", description="Target LLM Agent framework/platform")
    package_name: str = Field(default="unknown", description="Primary affected package or module")
    severity: str = Field(default="UNKNOWN", description="Highest severity rating")
    cvss_score: Optional[float] = Field(default=None, description="CVSS v3.1 score")
    cvss_vector: Optional[str] = Field(default=None, description="CVSS vector")
    cwe_ids: List[str] = Field(default_factory=list, description="Associated CWE IDs")
    affected_versions: Optional[str] = Field(default=None, description="Affected version specification")
    fixed_versions: Optional[str] = Field(default=None, description="Fixed version specification")
    references: List[str] = Field(default_factory=list, description="Merged list of reference URLs")
    published_at: Optional[str] = Field(default=None, description="Publication timestamp")
    updated_at: Optional[str] = Field(default=None, description="Latest update timestamp")
    sources: List[str] = Field(default_factory=list, description="List of data sources contributing to this CVE")
    
    # Duplicate / Alias tracking
    aliases: List[str] = Field(default_factory=list, description="Duplicate CVE IDs or known aliases describing the same issue")
    duplicate_of: Optional[str] = Field(default=None, description="Primary CVE ID if this record is a duplicate entry")

    # Enrichment fields
    classification: Optional[LLMClassificationResult] = Field(
        default=None,
        description="LLM evaluation and enrichment result"
    )
    markdown_path: Optional[str] = Field(
        default=None,
        description="Relative or absolute path to generated knowledge base markdown card"
    )
