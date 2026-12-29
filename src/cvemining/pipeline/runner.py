"""Pipeline Runner - Coordinates ingestion, filtering, enrichment, and storage."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone
import logging
from typing import Dict, List, Optional

from rich.console import Console
from rich.table import Table
from rich.progress import (
    Progress,
    SpinnerColumn,
    BarColumn,
    TextColumn,
    TaskProgressColumn,
    TimeRemainingColumn,
    MofNCompleteColumn,
)

from ..config import settings
from ..collectors.github_advisory import GitHubAdvisoryCollector
from ..collectors.nvd import NVDCollector
from ..collectors.huntr import HuntrCollector
from ..collectors.osv import OSVCollector
from ..models.cve import RawAdvisory, AggregatedCVE
from ..storage.db import DatabaseManager
from ..storage.markdown_generator import MarkdownGenerator
from ..storage.vector_store import VectorStore
from .filter import AdvisoryFilter
from .llm_judge import LLMJudge
from .fusion import AdvisoryFusion

logger = logging.getLogger(__name__)
console = Console()


class PipelineRunner:
    """End-to-end sync runner for LLM Agent CVE mining."""

    def __init__(self, vector_backend: Optional[str] = None):
        self.db = DatabaseManager()
        self.md_gen = MarkdownGenerator()
        self.vector_store = VectorStore(backend=vector_backend)
        self.filter = AdvisoryFilter()
        self.llm_judge = LLMJudge()

        # Collectors
        self.ghsa_collector = GitHubAdvisoryCollector()
        self.nvd_collector = NVDCollector()
        self.osv_collector = OSVCollector()
        self.huntr_collector = None

    def run_sync(
        self,
        full_sync: bool = False,
        limit_per_source: Optional[int] = None,
        sources: Optional[List[str]] = None,
        vector_backend: Optional[str] = None,
        keyword: Optional[str] = None,
        skip_index: bool = False,
        from_config: bool = False,
    ) -> Dict[str, int]:
        """Execute synchronization, filtering, and knowledge base update."""
        if vector_backend:
            self.vector_store = VectorStore(backend=vector_backend)
        sources = sources or ["ghsa", "nvd", "osv"]
        start_time = datetime.now(timezone.utc).isoformat()

        console.print(f"[bold green]Starting CVE Mining Pipeline[/bold green] (Mode: {'FULL BACKFILL' if full_sync else 'INCREMENTAL'})")
        console.print(f"Target Sources: {', '.join(sources)}")
        if keyword:
            console.print(f"Target Keyword Search: [bold yellow]{keyword}[/bold yellow]")
        if not skip_index:
            console.print(f"Active Vector DB: [bold cyan]{self.vector_store.active_backend_name}[/bold cyan]")
        else:
            console.print(f"Vector DB Indexing: [bold yellow]SKIPPED[/bold yellow] (Fast Seeding Mode)")

        raw_advisories: List[RawAdvisory] = []

        # 1. Fetch from GHSA
        if "ghsa" in sources:
            since = None if full_sync else self.db.get_watermark("ghsa")
            console.print(f"Fetching GHSA advisories (Watermark: {since or 'Beginning'})...")
            ghsa_items = self.ghsa_collector.fetch_since(since=since, limit=limit_per_source)
            if not ghsa_items and not self.ghsa_collector.token:
                console.print("  [yellow]Notice: GitHub API unauthenticated IP rate limit reached (0/60 remaining).[/yellow]")
                console.print("  [dim]Tip: Set GITHUB_TOKEN in .env to unlock 5,000 requests/hr.[/dim]")
            else:
                console.print(f"  Fetched {len(ghsa_items)} advisories from GHSA.")
            raw_advisories.extend(ghsa_items)

        # 2. Fetch from NVD
        if "nvd" in sources:
            since = None if full_sync else self.db.get_watermark("nvd")
            if from_config and not keyword:
                import time
                pkg_cfg = settings.load_packages_whitelist()
                keywords_to_query: List[tuple[str, str]] = []
                seen_kw = set()
                for grp in ("frameworks", "platforms", "orchestration_and_rag", "coding_and_developer_agents"):
                    for entry in pkg_cfg.get(grp, []):
                        fw_name = entry.get("name", "")
                        primary_pkg = (entry.get("packages") or [""])[0]
                        kw = fw_name.lower() if " " in fw_name else (primary_pkg or fw_name).lower()
                        # Skip overly generic single words that cause NVD false hits
                        if kw in ("forge", "tare", "cursor", "interpreter") or len(kw) < 4 or kw in seen_kw:
                            continue
                        seen_kw.add(kw)
                        keywords_to_query.append((fw_name, kw))
                console.print(f"Fetching NVD advisories for [bold]{len(keywords_to_query)}[/bold] whitelisted frameworks (--from-config)...")
                nvd_items: List[RawAdvisory] = []
                for fw_name, kw in keywords_to_query:
                    batch = self.nvd_collector.fetch_since(since=since, limit=limit_per_source, keyword=kw)
                    kept = [
                        adv for adv in batch
                        if (adv.published_at or "9999") >= "2023-01-01"
                        and "in the linux kernel, the following vulnerability" not in adv.title.lower()
                        and "rejected reason:" not in adv.title.lower()
                        and (kw in adv.title.lower() or fw_name.lower() in adv.title.lower())
                    ]
                    if kept:
                        console.print(f"  [dim]{fw_name}[/dim] ({kw}): {len(kept)}/{len(batch)} relevant CVEs")
                    for adv in kept:
                        if not adv.affected_packages:
                            adv.affected_packages = [kw]
                    nvd_items.extend(kept)
                    time.sleep(0.7 if self.nvd_collector.api_key else 6.0)
                console.print(f"  Fetched {len(nvd_items)} total relevant advisories from NVD.")
                raw_advisories.extend(nvd_items)
            else:
                console.print(f"Fetching NVD advisories (Watermark: {since or 'Beginning'})...")
                nvd_items = self.nvd_collector.fetch_since(since=since, limit=limit_per_source, keyword=keyword)
                console.print(f"  Fetched {len(nvd_items)} advisories from NVD.")
                raw_advisories.extend(nvd_items)

        # 3. Fetch from Google OSV (osv.dev)
        if "osv" in sources:
            since = None if full_sync else self.db.get_watermark("osv")
            console.print(f"Fetching Google OSV advisories (Watermark: {since or 'Beginning'})...")
            osv_items = self.osv_collector.fetch_since(since=since, limit=limit_per_source)
            console.print(f"  Fetched {len(osv_items)} advisories from Google OSV.")
            raw_advisories.extend(osv_items)

        # 4. Optional: Fetch from Huntr only if explicitly requested
        if "huntr" in sources:
            if not self.huntr_collector:
                self.huntr_collector = HuntrCollector()
            since = None if full_sync else self.db.get_watermark("huntr")
            console.print(f"Fetching Huntr advisories (Watermark: {since or 'Beginning'})...")
            huntr_items = self.huntr_collector.fetch_since(since=since, limit=limit_per_source)
            if not huntr_items:
                console.print("  [dim]Notice: Huntr (Protect AI) syndicates AI bounties as official CVEs via NVD/GHSA.[/dim]")
            else:
                console.print(f"  Fetched {len(huntr_items)} advisories from Huntr.")
            raw_advisories.extend(huntr_items)

        if not raw_advisories:
            console.print("[yellow]No new advisories found across configured sources.[/yellow]")
            return {"fetched": 0, "processed": 0, "added_agent_cves": 0}

        stats = self.process_advisories(
            raw_advisories=raw_advisories,
            skip_index=skip_index
        )

        # Update Watermarks
        for src in sources:
            self.db.set_watermark(src, start_time)

        return stats

    def process_advisories(
        self,
        raw_advisories: List[RawAdvisory],
        skip_index: bool = False,
        skip_llm: bool = False
    ) -> Dict[str, int]:
        """Group, filter (L1/L2), evaluate (L3), fuse, deduplicate, store, and index advisories."""
        if not raw_advisories:
            console.print("[yellow]No advisories to process.[/yellow]")
            return {"fetched": 0, "rejected": 0, "added_agent_cves": 0}

        # 1. Group by CVE ID
        cve_groups: Dict[str, List[RawAdvisory]] = defaultdict(list)
        for adv in raw_advisories:
            key = adv.cve_id or adv.source_id
            cve_groups[key].append(adv)

        console.print(f"Grouped into [bold]{len(cve_groups)}[/bold] distinct CVE / Advisory candidates.")

        # 2. Process each candidate group through 3-tier filter
        candidate_cves: List[AggregatedCVE] = []
        rejected_count = 0

        with Progress(
            SpinnerColumn(),
            TextColumn("[bold cyan]{task.description}"),
            BarColumn(),
            MofNCompleteColumn(),
            TaskProgressColumn(),
            TimeRemainingColumn(),
            console=console
        ) as progress:
            eval_task = progress.add_task("[cyan]Evaluating & filtering candidates...", total=len(cve_groups))

            for key, adv_list in cve_groups.items():
                progress.advance(eval_task)

                # Run L1 / L2 Filter across items in the group
                passed_filter = False
                matched_stage = ""
                matched_fw = None
                matched_pkg = None

                for adv in adv_list:
                    eval_res = self.filter.evaluate(adv)
                    if eval_res.passed:
                        passed_filter = True
                        matched_stage = eval_res.stage
                        matched_fw = eval_res.framework
                        matched_pkg = eval_res.package_name
                        break

                if not passed_filter:
                    rejected_count += 1
                    continue

                # Layer 3: LLM Judge
                representative_adv = adv_list[0]
                if skip_llm:
                    judge_res = self.llm_judge._heuristic_fallback(representative_adv, framework_hint=matched_fw)
                else:
                    judge_res = self.llm_judge.judge(representative_adv, framework_hint=matched_fw)

                if not judge_res.is_llm_agent_related:
                    rejected_count += 1
                    continue

                # Multi-source Fusion
                fused_cve = AdvisoryFusion.fuse(
                    advisories=adv_list,
                    classification=judge_res,
                    framework_hint=matched_fw
                )
                if fused_cve:
                    candidate_cves.append(fused_cve)

        # 3. Cross-CVE Duplicate Detection & Alias Linking
        all_existing = self.db.list_cves(agent_only=True, include_duplicates=True, limit=10000)
        cve_dict = {c.cve_id: c for c in all_existing}
        for c in candidate_cves:
            cve_dict[c.cve_id] = c
        deduped_cves = AdvisoryFusion.identify_duplicates(list(cve_dict.values()))

        passed_cves: List[AggregatedCVE] = []
        cves_to_index: List[AggregatedCVE] = []
        cand_ids = {cand.cve_id for cand in candidate_cves}

        with Progress(
            SpinnerColumn(),
            TextColumn("[bold green]{task.description}"),
            BarColumn(),
            MofNCompleteColumn(),
            TaskProgressColumn(),
            TimeRemainingColumn(),
            console=console
        ) as progress:
            save_task = progress.add_task("[green]Saving knowledge cards & database...", total=len(deduped_cves))

            for c in deduped_cves:
                progress.advance(save_task)
                if c.cve_id in cand_ids:
                    passed_cves.append(c)
                    self.md_gen.generate(c)
                    self.db.upsert_cve(c)
                    if not c.duplicate_of:
                        cves_to_index.append(c)
                else:
                    old = cve_dict.get(c.cve_id)
                    if old and (set(old.aliases) != set(c.aliases) or old.duplicate_of != c.duplicate_of):
                        self.md_gen.generate(c)
                        self.db.upsert_cve(c)

        if not skip_index and cves_to_index:
            with Progress(
                SpinnerColumn(),
                TextColumn("[bold magenta]{task.description}"),
                BarColumn(),
                MofNCompleteColumn(),
                TaskProgressColumn(),
                TimeRemainingColumn(),
                console=console
            ) as progress:
                vec_task = progress.add_task(f"[magenta]Indexing into Vector DB ({self.vector_store.active_backend_name})...", total=len(cves_to_index))
                for c in cves_to_index:
                    self.vector_store.add_cve(c, save_fallback=False)
                    progress.advance(vec_task)
                self.vector_store.fallback_index._save()

        # 4. Refresh knowledge base index README
        stats = self.db.get_stats()
        self.md_gen.generate_index(stats)

        # Summary output
        console.print(f"[bold green]Processing Completed successfully![/bold green]")
        console.print(f"- Total raw advisories evaluated: {len(raw_advisories)}")
        console.print(f"- Rejected as noise / non-agent: {rejected_count}")
        console.print(f"- [bold cyan]Added / Updated LLM Agent CVEs: {len(passed_cves)}[/bold cyan]")

        return {
            "fetched": len(raw_advisories),
            "rejected": rejected_count,
            "added_agent_cves": len(passed_cves)
        }
