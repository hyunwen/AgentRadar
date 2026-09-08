"""Data models for cvemining."""

from .cve import RawAdvisory, AggregatedCVE
from .classification import LLMClassificationResult, VulnerabilityCategory

__all__ = [
    "RawAdvisory",
    "AggregatedCVE",
    "LLMClassificationResult",
    "VulnerabilityCategory",
]
