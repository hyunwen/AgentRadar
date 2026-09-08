"""Base class for vulnerability data collectors."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import List, Optional

from ..models.cve import RawAdvisory


class BaseCollector(ABC):
    """Abstract collector defining data fetching contracts."""

    source_name: str = "base"

    @abstractmethod
    def fetch_since(
        self,
        since: Optional[str] = None,
        limit: Optional[int] = None
    ) -> List[RawAdvisory]:
        """Fetch advisories updated or published since a given ISO timestamp."""
        raise NotImplementedError

    @abstractmethod
    def fetch_by_cve(self, cve_id: str) -> Optional[RawAdvisory]:
        """Fetch details for a specific CVE ID."""
        raise NotImplementedError
