"""MCP Resources implementation for AgentRadar."""

from __future__ import annotations

from typing import Optional
from ..storage.db import DatabaseManager
from ..storage.markdown_generator import MarkdownGenerator


def get_cve_card_resource_impl(cve_id: str, db: Optional[DatabaseManager] = None) -> str:
    """
    Read or generate Markdown security card for a CVE resource (e.g. cve://CVE-2023-29374).
    """
    db_mgr = db or DatabaseManager()
    cve = db_mgr.get_cve(cve_id.strip().upper())
    if not cve:
        return f"# Error: Vulnerability '{cve_id}' not found in AgentRadar knowledge base."

    md_gen = MarkdownGenerator()
    return md_gen.template.render(cve=cve)


def get_stats_resource_impl(db: Optional[DatabaseManager] = None) -> str:
    """
    Read real-time knowledge base statistics overview for cve://stats.
    """
    db_mgr = db or DatabaseManager()
    stats = db_mgr.get_stats()
    md_gen = MarkdownGenerator()
    return md_gen.index_template.render(
        total_count=stats.get("total_agent_cves", 0),
        updated_time="Live",
        stats=stats
    )
