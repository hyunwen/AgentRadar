"""SQLite Database Manager for watermarks and CVE metadata storage."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from ..config import settings
from ..models.cve import AggregatedCVE


class DatabaseManager:
    """Manages SQLite storage for tracking watermarks and caching CVE data."""

    def __init__(self, db_path: Optional[Path] = None):
        self.db_path = db_path or settings.db_path
        self._init_db()

    def _get_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        """Create tables if they don't exist."""
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._get_connection() as conn:
            cursor = conn.cursor()
            # Watermark table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS watermarks (
                    source TEXT PRIMARY KEY,
                    last_sync_timestamp TEXT,
                    last_cursor TEXT,
                    updated_at TEXT
                )
            """)
            # CVE records table
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS cve_records (
                    cve_id TEXT PRIMARY KEY,
                    ghsa_id TEXT,
                    title TEXT,
                    framework TEXT,
                    package_name TEXT,
                    severity TEXT,
                    cvss_score REAL,
                    cwe_ids TEXT,
                    category TEXT,
                    is_llm_agent_related INTEGER,
                    confidence REAL,
                    sources TEXT,
                    markdown_path TEXT,
                    published_at TEXT,
                    updated_at TEXT,
                    aliases TEXT DEFAULT '[]',
                    duplicate_of TEXT DEFAULT NULL,
                    full_data TEXT
                )
            """)
            # Ensure aliases and duplicate_of exist on existing tables
            cursor.execute("PRAGMA table_info(cve_records)")
            cols = {row["name"] for row in cursor.fetchall()}
            if "aliases" not in cols:
                cursor.execute("ALTER TABLE cve_records ADD COLUMN aliases TEXT DEFAULT '[]'")
            if "duplicate_of" not in cols:
                cursor.execute("ALTER TABLE cve_records ADD COLUMN duplicate_of TEXT DEFAULT NULL")

            # Index on framework, severity, category, is_llm_agent_related
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_framework ON cve_records(framework)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_severity ON cve_records(severity)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_category ON cve_records(category)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_is_agent ON cve_records(is_llm_agent_related)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_duplicate_of ON cve_records(duplicate_of)")
            conn.commit()

    # --- Watermark Management ---

    def get_watermark(self, source: str) -> Optional[str]:
        """Get the latest sync timestamp for a given source."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT last_sync_timestamp FROM watermarks WHERE source = ?", (source,))
            row = cursor.fetchone()
            if row and row["last_sync_timestamp"]:
                return row["last_sync_timestamp"]
            return None

    def get_cursor(self, source: str) -> Optional[str]:
        """Get pagination cursor if any."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT last_cursor FROM watermarks WHERE source = ?", (source,))
            row = cursor.fetchone()
            return row["last_cursor"] if row else None

    def set_watermark(self, source: str, timestamp: str, cursor_val: Optional[str] = None) -> None:
        """Update watermark timestamp and optional cursor for a given source."""
        now = datetime.now(timezone.utc).isoformat()
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT INTO watermarks (source, last_sync_timestamp, last_cursor, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(source) DO UPDATE SET
                    last_sync_timestamp = excluded.last_sync_timestamp,
                    last_cursor = excluded.last_cursor,
                    updated_at = excluded.updated_at
            """, (source, timestamp, cursor_val, now))
            conn.commit()

    def reset_watermarks(self) -> None:
        """Reset all watermarks to trigger full backfill."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("DELETE FROM watermarks")
            conn.commit()

    # --- CVE Storage & Querying ---

    def upsert_cve(self, cve: AggregatedCVE) -> None:
        """Insert or update an aggregated CVE record."""
        category = cve.classification.vulnerability_category if cve.classification else "Unclassified"
        is_agent = 1 if (cve.classification and cve.classification.is_llm_agent_related) else 0
        confidence = cve.classification.confidence if cve.classification else 0.0

        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT INTO cve_records (
                    cve_id, ghsa_id, title, framework, package_name,
                    severity, cvss_score, cwe_ids, category, is_llm_agent_related,
                    confidence, sources, markdown_path, published_at, updated_at,
                    aliases, duplicate_of, full_data
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(cve_id) DO UPDATE SET
                    ghsa_id = COALESCE(excluded.ghsa_id, cve_records.ghsa_id),
                    title = excluded.title,
                    framework = excluded.framework,
                    package_name = excluded.package_name,
                    severity = excluded.severity,
                    cvss_score = excluded.cvss_score,
                    cwe_ids = excluded.cwe_ids,
                    category = excluded.category,
                    is_llm_agent_related = excluded.is_llm_agent_related,
                    confidence = excluded.confidence,
                    sources = excluded.sources,
                    markdown_path = excluded.markdown_path,
                    published_at = COALESCE(excluded.published_at, cve_records.published_at),
                    updated_at = excluded.updated_at,
                    aliases = excluded.aliases,
                    duplicate_of = excluded.duplicate_of,
                    full_data = excluded.full_data
            """, (
                cve.cve_id,
                cve.ghsa_id,
                cve.title,
                cve.framework,
                cve.package_name,
                cve.severity,
                cve.cvss_score,
                json.dumps(cve.cwe_ids),
                category,
                is_agent,
                confidence,
                json.dumps(cve.sources),
                cve.markdown_path,
                cve.published_at,
                cve.updated_at,
                json.dumps(cve.aliases),
                cve.duplicate_of,
                cve.model_dump_json()
            ))
            conn.commit()

    def get_cve(self, cve_id: str) -> Optional[AggregatedCVE]:
        """Fetch a single CVE by ID."""
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT full_data FROM cve_records WHERE cve_id = ?", (cve_id,))
            row = cursor.fetchone()
            if row and row["full_data"]:
                return AggregatedCVE.model_validate_json(row["full_data"])
            return None

    def list_cves(
        self,
        framework: Optional[str] = None,
        category: Optional[str] = None,
        severity: Optional[str] = None,
        agent_only: bool = True,
        include_duplicates: bool = False,
        limit: int = 100,
        offset: int = 0
    ) -> List[AggregatedCVE]:
        """List CVE records with optional filters."""
        query = "SELECT full_data FROM cve_records WHERE 1=1"
        params: List[Any] = []

        if agent_only:
            query += " AND is_llm_agent_related = 1"
        if not include_duplicates:
            query += " AND (duplicate_of IS NULL OR duplicate_of = '')"
        if framework:
            query += " AND LOWER(framework) = LOWER(?)"
            params.append(framework)
        if category:
            query += " AND LOWER(category) = LOWER(?)"
            params.append(category)
        if severity:
            query += " AND LOWER(severity) = LOWER(?)"
            params.append(severity)

        query += " ORDER BY published_at DESC LIMIT ? OFFSET ?"
        params.extend([limit, offset])

        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(query, params)
            rows = cursor.fetchall()
            return [AggregatedCVE.model_validate_json(r["full_data"]) for r in rows]

    def get_stats(self, include_duplicates: bool = False) -> Dict[str, Any]:
        """Generate summary statistics for the dashboard/CLI."""
        dup_filter = "" if include_duplicates else " AND (duplicate_of IS NULL OR duplicate_of = '')"
        with self._get_connection() as conn:
            cursor = conn.cursor()

            # Total counts
            cursor.execute(f"SELECT COUNT(*) as total FROM cve_records WHERE is_llm_agent_related = 1{dup_filter}")
            total_agent_cves = cursor.fetchone()["total"]

            # By framework
            cursor.execute(f"""
                SELECT framework, COUNT(*) as cnt
                FROM cve_records
                WHERE is_llm_agent_related = 1{dup_filter}
                GROUP BY framework
                ORDER BY cnt DESC
            """)
            by_framework = {r["framework"]: r["cnt"] for r in cursor.fetchall()}

            # By category
            cursor.execute(f"""
                SELECT category, COUNT(*) as cnt
                FROM cve_records
                WHERE is_llm_agent_related = 1{dup_filter}
                GROUP BY category
                ORDER BY cnt DESC
            """)
            by_category = {r["category"]: r["cnt"] for r in cursor.fetchall()}

            # By severity
            cursor.execute(f"""
                SELECT severity, COUNT(*) as cnt
                FROM cve_records
                WHERE is_llm_agent_related = 1{dup_filter}
                GROUP BY severity
                ORDER BY cnt DESC
            """)
            by_severity = {r["severity"]: r["cnt"] for r in cursor.fetchall()}

            return {
                "total_agent_cves": total_agent_cves,
                "by_framework": by_framework,
                "by_category": by_category,
                "by_severity": by_severity
            }

    def find_cves_by_package(
        self, package_name: str, agent_only: bool = True, include_duplicates: bool = False
    ) -> List[AggregatedCVE]:
        """Find CVEs targeting a specific package name or framework."""
        norm_pkg = package_name.strip().lower().replace("-", "_")
        dup_filter = "" if include_duplicates else " AND (duplicate_of IS NULL OR duplicate_of = '')"
        agent_filter = " AND is_llm_agent_related = 1" if agent_only else ""

        # Avoid matching generic keywords as substrings of unrelated packages
        GENERIC_KEYWORDS = {
            "app", "core", "client", "server", "web", "tool", "api", "cli", "sdk",
            "agent", "base", "main", "test", "common", "utils", "util", "lib", "node"
        }

        if norm_pkg in GENERIC_KEYWORDS or len(norm_pkg) < 4:
            query = f"""
                SELECT full_data FROM cve_records
                WHERE (
                    REPLACE(LOWER(package_name), '-', '_') = ?
                    OR REPLACE(LOWER(framework), '-', '_') = ?
                )
                {agent_filter}{dup_filter}
                ORDER BY cvss_score DESC
            """
            params = [norm_pkg, norm_pkg]
        else:
            query = f"""
                SELECT full_data FROM cve_records
                WHERE (
                    REPLACE(LOWER(package_name), '-', '_') = ?
                    OR REPLACE(LOWER(framework), '-', '_') = ?
                    OR REPLACE(LOWER(package_name), '-', '_') LIKE ?
                    OR REPLACE(LOWER(package_name), '-', '_') LIKE ?
                )
                {agent_filter}{dup_filter}
                ORDER BY cvss_score DESC
            """
            params = [norm_pkg, norm_pkg, f"{norm_pkg}_%", f"%/{norm_pkg}"]

        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(query, params)
            rows = cursor.fetchall()
            return [AggregatedCVE.model_validate_json(r["full_data"]) for r in rows]
