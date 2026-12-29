"""Command Line Interface (CLI) for cvemining."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Optional
import click
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.progress import (
    Progress,
    SpinnerColumn,
    TextColumn,
    BarColumn,
    TaskProgressColumn,
    TimeElapsedColumn,
)

from .pipeline.runner import PipelineRunner
from .storage.db import DatabaseManager
from .storage.markdown_generator import MarkdownGenerator
from .storage.vector_store import VectorStore
from .config import settings
from .seed_data import CANONICAL_AGENT_CVES

console = Console()


def _warn_if_db_empty(db: Optional[DatabaseManager] = None) -> bool:
    """Print friendly first-run guidance when local SQLite CVE database is missing or unseeded."""
    db_path = db.db_path if db else settings.db_path
    if not db_path.exists():
        console.print(
            "[yellow]Notice: Local CVE database not found.[/yellow] "
            "Run [bold cyan]agentradar seed --skip-llm --skip-index[/bold cyan] "
            "to initialize 1,576 offline advisories in seconds."
        )
        return True
    try:
        mgr = db or DatabaseManager()
        if mgr.get_stats().get("total_agent_cves", 0) == 0:
            console.print(
                "[yellow]Notice: Local CVE database is empty.[/yellow] "
                "Run [bold cyan]agentradar seed --skip-llm --skip-index[/bold cyan] "
                "to populate the knowledge base."
            )
            return True
    except Exception:
        pass
    return False


@click.group()
def cli():
    """LLM Agents CVE Mining & Knowledge Base CLI."""
    pass


@cli.command("seed")
@click.option("--backend", "-b", type=click.Choice(["qdrant", "chroma", "local"]), default=None, help="Vector database backend to use (overrides VECTOR_DB_TYPE).")
@click.option("--source", "-s", type=click.Choice(["osv", "canonical", "all"]), default="all", help="Seed source: 'osv' (1,576 pre-fetched OSV advisories), 'canonical' (hand-curated CVEs), or 'all' (default).")
@click.option("--skip-index", is_flag=True, default=False, help="Skip vector database indexing (useful when vector DB is not yet running).")
@click.option("--skip-llm", is_flag=True, default=False, help="Skip LLM semantic judge and use fast deterministic heuristic classifier.")
def seed_command(backend: Optional[str], source: str, skip_index: bool, skip_llm: bool):
    """Bootstrap knowledge base using pre-fetched seed data, filter, and index."""
    from datetime import datetime, timezone
    from .models.cve import RawAdvisory

    db = DatabaseManager()
    md_gen = MarkdownGenerator()
    runner = PipelineRunner(vector_backend=backend)

    console.print(f"[bold cyan]Starting Knowledge Base Seeding[/bold cyan] (Source: [bold yellow]{source.upper()}[/bold yellow])")

    # 1. Seed canonical hand-curated CVEs
    if source in ("canonical", "all"):
        console.print(f"Seeding {len(CANONICAL_AGENT_CVES)} canonical hand-curated Agent CVEs...")
        for cve in CANONICAL_AGENT_CVES:
            md_gen.generate(cve)
            db.upsert_cve(cve)
            if not skip_index:
                runner.vector_store.add_cve(cve)

    # 2. Seed pre-fetched OSV advisories
    if source in ("osv", "all"):
        seed_path = Path(__file__).resolve().parent.parent.parent / "data" / "seeds" / "osv_advisories.json"
        if not seed_path.exists():
            console.print(f"[yellow]Notice: OSV seed file not found at {seed_path}. You can generate it by running 'agentradar sync --full --sources osv'.[/yellow]")
        else:
            console.print(f"Loading pre-fetched OSV seed dataset from [dim]{seed_path}[/dim]...")
            with open(seed_path, "r", encoding="utf-8") as f:
                raw_data = json.load(f)
            raw_advisories = [RawAdvisory(**item) for item in raw_data]
            console.print(f"Loaded {len(raw_advisories)} raw advisories from OSV seed file. Processing through pipeline...")

            runner.process_advisories(
                raw_advisories=raw_advisories,
                skip_index=skip_index,
                skip_llm=skip_llm
            )

            # Set the OSV watermark to mark seed baseline
            now_iso = datetime.now(timezone.utc).isoformat()
            db.set_watermark("osv", now_iso)
            console.print(f"Set OSV sync watermark to [bold green]{now_iso}[/bold green]. Subsequent syncs will be incremental!")

    # 3. Refresh README index
    stats = db.get_stats()
    md_gen.generate_index(stats)
    console.print(f"[bold green]Seeding completed successfully![/bold green] Total Unique Agent CVEs: [bold]{stats.get('total_agent_cves', 0)}[/bold]")



@cli.command("sync")
@click.option("--full", is_flag=True, default=False, help="Run full historical sync instead of incremental.")
@click.option("--sources", default="ghsa,nvd,osv", help="Comma-separated data sources to query (ghsa, nvd, osv).")
@click.option("--limit", type=int, default=None, help="Maximum advisories to fetch per source.")
@click.option("--keyword", "-k", default=None, help="Keyword filter for upstream queries (e.g. langchain, autogen).")
@click.option("--from-config", is_flag=True, default=False, help="Iterate through whitelisted frameworks in config/packages.json for targeted NVD sync.")
@click.option("--backend", "-b", type=click.Choice(["qdrant", "chroma", "local"]), default=None, help="Vector database backend to use (overrides VECTOR_DB_TYPE).")
@click.option("--skip-index", is_flag=True, default=False, help="Skip vector database indexing (fast seeding/backfill mode).")
def sync_command(full: bool, sources: str, limit: Optional[int], keyword: Optional[str], from_config: bool, backend: Optional[str], skip_index: bool):
    """Synchronize, filter, and enrich LLM Agent CVEs."""
    source_list = [s.strip().lower() for s in sources.split(",") if s.strip()]
    runner = PipelineRunner(vector_backend=backend)
    runner.run_sync(full_sync=full, limit_per_source=limit, sources=source_list, vector_backend=backend, keyword=keyword, skip_index=skip_index, from_config=from_config)


@cli.command("query")
@click.argument("search_text")
@click.option("--framework", default=None, help="Filter by specific agent framework (e.g. langchain, autogen).")
@click.option("--limit", default=5, type=int, help="Number of results to return.")
@click.option("--backend", "-b", type=click.Choice(["qdrant", "chroma", "local"]), default=None, help="Vector database backend to query (overrides VECTOR_DB_TYPE).")
def query_command(search_text: str, framework: Optional[str], limit: int, backend: Optional[str]):
    """Semantic vector search across LLM Agent CVE knowledge base."""
    _warn_if_db_empty()
    vector_store = VectorStore(backend=backend)
    results = vector_store.search(query=search_text, limit=limit, framework=framework)

    if not results:
        console.print(f"[yellow]No matching CVEs found for query: '{search_text}' (Vector DB: {vector_store.active_backend_name})[/yellow]")
        return

    console.print(f"[bold green]Search Results for:[/bold green] '{search_text}' [dim](via {vector_store.active_backend_name})[/dim]")
    for r in results:
        meta = r.get("metadata", {})
        score = r.get("score", 0.0)
        cve_id = r.get("id")
        title = meta.get("title", "")
        fw = meta.get("framework", "")
        sev = meta.get("severity", "")
        category = meta.get("category", "")
        card_path = meta.get("markdown_path", "")

        panel_content = (
            f"[bold cyan]Framework:[/bold cyan] {fw} | "
            f"[bold red]Severity:[/bold red] {sev} | "
            f"[bold yellow]Category:[/bold yellow] {category} | "
            f"[dim]Score: {score}[/dim]\n"
            f"[bold]Title:[/bold] {title}\n"
            f"[blue]Knowledge Card:[/blue] {card_path or 'N/A'}"
        )
        console.print(Panel(panel_content, title=f"[bold]{cve_id}[/bold]", expand=False))


@cli.command("stats")
@click.option("--include-duplicates", is_flag=True, default=False, help="Include duplicate CVE assignments in counts.")
def stats_command(include_duplicates: bool):
    """Display knowledge base statistics."""
    db = DatabaseManager()
    if _warn_if_db_empty(db):
        return
    stats = db.get_stats(include_duplicates=include_duplicates)

    console.print(f"[bold cyan]LLM Agent CVE Knowledge Base Statistics[/bold cyan]")
    dup_note = " (including duplicate CVE assignments)" if include_duplicates else " (unique vulnerabilities)"
    console.print(f"Total Agent CVEs: [bold green]{stats['total_agent_cves']}[/bold green]{dup_note}\n")

    # By Framework
    table_fw = Table(title="By Framework / Ecosystem")
    table_fw.add_column("Framework", style="cyan")
    table_fw.add_column("CVE Count", style="green", justify="right")
    for fw, cnt in stats["by_framework"].items():
        table_fw.add_row(fw, str(cnt))
    console.print(table_fw)

    # By Category
    table_cat = Table(title="By Vulnerability Category")
    table_cat.add_column("Category", style="yellow")
    table_cat.add_column("CVE Count", style="green", justify="right")
    for cat, cnt in stats["by_category"].items():
        table_cat.add_row(cat, str(cnt))
    console.print(table_cat)

    # By Severity
    table_sev = Table(title="By Severity")
    table_sev.add_column("Severity", style="red")
    table_sev.add_column("CVE Count", style="green", justify="right")
    for sev, cnt in stats["by_severity"].items():
        table_sev.add_row(sev, str(cnt))
    console.print(table_sev)


@cli.command("list")
@click.option("--framework", default=None, help="Filter by framework.")
@click.option("--category", default=None, help="Filter by vulnerability category.")
@click.option("--severity", default=None, help="Filter by severity.")
@click.option("--include-duplicates", is_flag=True, default=False, help="Include duplicate CVE assignments.")
@click.option("--limit", default=20, type=int, help="Maximum entries to list.")
def list_command(framework: Optional[str], category: Optional[str], severity: Optional[str], include_duplicates: bool, limit: int):
    """List stored CVEs with optional filters."""
    db = DatabaseManager()
    if _warn_if_db_empty(db):
        return
    cves = db.list_cves(framework=framework, category=category, severity=severity, include_duplicates=include_duplicates, limit=limit)

    if not cves:
        console.print("[yellow]No CVE records match the specified filters.[/yellow]")
        return

    table = Table(title=f"LLM Agent CVEs (Total showing: {len(cves)})")
    table.add_column("CVE ID", style="bold cyan")
    table.add_column("Framework", style="magenta")
    table.add_column("Severity", style="red")
    table.add_column("Category", style="yellow")
    table.add_column("Title", style="white", max_width=50)

    for cve in cves:
        cat = cve.classification.vulnerability_category if cve.classification else "Unclassified"
        cve_display = f"{cve.cve_id}\n[dim](alias: {', '.join(cve.aliases)})[/dim]" if cve.aliases else cve.cve_id
        if cve.duplicate_of:
            cve_display = f"[dim]{cve.cve_id}\n(dup of {cve.duplicate_of})[/dim]"
        table.add_row(
            cve_display,
            cve.framework,
            cve.severity,
            cat,
            cve.title[:50] + "..." if len(cve.title) > 50 else cve.title
        )
    console.print(table)


@cli.command("export")
@click.option("--format", "fmt", type=click.Choice(["json", "csv"]), default="json", help="Export format.")
@click.option("--output", "-o", default=None, help="Output file path.")
def export_command(fmt: str, output: Optional[str]):
    """Export all LLM Agent CVEs to JSON or CSV."""
    db = DatabaseManager()
    if _warn_if_db_empty(db):
        return
    cves = db.list_cves(limit=100000)

    default_filename = f"llm_agent_cves.{fmt}"
    out_path = Path(output) if output else Path(default_filename)

    if fmt == "json":
        data = [cve.model_dump() for cve in cves]
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
    elif fmt == "csv":
        with open(out_path, "w", encoding="utf-8", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(["cve_id", "framework", "package", "severity", "cvss_score", "category", "title", "published_at", "markdown_path"])
            for c in cves:
                cat = c.classification.vulnerability_category if c.classification else ""
                writer.writerow([
                    c.cve_id, c.framework, c.package_name, c.severity,
                    c.cvss_score or "", cat, c.title, c.published_at or "", c.markdown_path or ""
                ])

    console.print(f"[bold green]Successfully exported {len(cves)} CVEs to {out_path}[/bold green]")


@cli.command("scan")
@click.argument("target", required=False, default=None)
@click.option("--env", is_flag=True, default=False, help="Scan packages installed in currently active Python environment.")
@click.option("--modules", "-m", default=None, help="Comma-separated auditor modules to run: dependency,tool,ssrf,sandbox,memory,xss,file,secret,loop,auth,rce,parity, or all.")
@click.option("--reachability/--no-reachability", default=True, help="Enable/disable Tier 2 AST source code reachability analysis.")
@click.option("--skip-llm", is_flag=True, default=False, help="Skip calling external LLM API (force offline AST-only mode).")
@click.option("--export-audit-pack", "-e", default=None, help="Export comprehensive Audit Prompt Pack markdown file for AI security agents.")
@click.option("--format", "-f", "output_format", type=click.Choice(["table", "json", "sarif"]), default="table", help="Output format (table, json, or sarif for GitHub Code Scanning).")
@click.option("--min-severity", type=click.Choice(["LOW", "MEDIUM", "HIGH", "CRITICAL"], case_sensitive=False), default=None, help="Minimum vulnerability severity.")
@click.option("--ai-limit", type=int, default=None, help="Maximum number of findings to deeply audit with AI/RAG (default: all).")
@click.option("--include-false-positives", is_flag=True, default=False, help="Include findings flagged as FALSE_POSITIVE or HARDENED by AI in exported audit pack.")
@click.option("--exclude", multiple=True, help="Glob pattern(s) to exclude (repeatable or comma-separated). Also reads .agentradarignore in target root.")
@click.option("--export-topology", default=None, help="Export lightweight Attack Surface Topology JSON file.")
@click.option("--diff", "diff_base", default=None, help="Incremental PR scan mode: only report findings on lines changed vs. git ref (e.g. origin/main, HEAD~1, or staged).")
@click.option("--rules", "rules_file", default=None, help="Path to custom YAML rules file (see config/custom_rules.example.yaml).")
def scan_command(
    target: Optional[str],
    env: bool,
    modules: Optional[str],
    reachability: bool,
    skip_llm: bool,
    export_audit_pack: Optional[str],
    output_format: str,
    min_severity: Optional[str],
    ai_limit: Optional[int],
    include_false_positives: bool,
    exclude: tuple,
    export_topology: Optional[str],
    diff_base: Optional[str],
    rules_file: Optional[str],
):
    """Scan project dependencies and code for LLM Agent vulnerabilities across 12 modular auditors."""
    from .scanner import AgentScanner

    target_path = Path(target).resolve() if target else (None if env else Path(".").resolve())
    scanner = AgentScanner()

    # Parse modules list and exclude globs
    mod_list = [m.strip() for m in modules.split(",") if m.strip()] if modules else None
    exclude_list = [p.strip() for item in exclude for p in item.split(",") if p.strip()] or None

    has_env_llm = bool(settings.openai_api_key)
    should_skip_llm = skip_llm

    if output_format == "table" and (not mod_list or any(m.lower() in ("dependency", "all") for m in mod_list)):
        _warn_if_db_empty(scanner.db)

    if output_format == "table":
        if not should_skip_llm:
            if has_env_llm:
                mode_tag = f"[bold magenta]Tier 1+2+3 (LLM Code Audit: {settings.llm_model})[/bold magenta]"
            else:
                mode_tag = "[bold cyan]Tier 1+2+3 (Offline RAG Heuristic Audit)[/bold cyan]"
        else:
            mode_tag = "[dim]Tier 1+2 (Fast Offline AST)[/dim]"
        console.print(f"[bold cyan][SCAN][/bold cyan] Starting AgentRadar Modular Security & Reachability Scan ({mode_tag})")
        if env:
            console.print("Target: [bold yellow]<Active Python Environment>[/bold yellow]")
        else:
            console.print(f"Target: [bold yellow]{target_path}[/bold yellow]")
        if mod_list:
            console.print(f"Active Modules: [bold green]{', '.join(mod_list)}[/bold green]")
        else:
            console.print("Active Modules: [bold green]all (12 registered auditors)[/bold green]")
        if diff_base:
            console.print(f"Diff Scope: [bold magenta]{diff_base}[/bold magenta]")
        if rules_file:
            console.print(f"Custom Rules: [bold cyan]{rules_file}[/bold cyan]")

    if output_format == "table":
        with Progress(
            SpinnerColumn(spinner_name="dots"),
            TextColumn("[bold cyan]{task.description}"),
            BarColumn(bar_width=25, complete_style="green", finished_style="bold green"),
            TaskProgressColumn(),
            TimeElapsedColumn(),
            console=console,
            transient=True,
        ) as progress:
            task_id = progress.add_task("[bold cyan]Initializing Security Audit...", total=10)

            def update_progress(desc: str, current: Optional[int] = None, total: Optional[int] = None):
                if current is not None and total is not None and total > 0:
                    progress.update(task_id, description=f"[bold cyan]{desc}", total=total, completed=current)
                else:
                    progress.update(task_id, description=f"[bold cyan]{desc}")

            report = scanner.scan(
                target_path=target_path,
                scan_env=env,
                enable_reachability=reachability,
                skip_llm=should_skip_llm,
                min_severity=min_severity,
                modules=mod_list,
                ai_limit=ai_limit,
                exclude=exclude_list,
                diff_base=diff_base,
                rules_file=Path(rules_file).resolve() if rules_file else None,
                progress_callback=update_progress,
            )
    else:
        report = scanner.scan(
            target_path=target_path,
            scan_env=env,
            enable_reachability=reachability,
            skip_llm=should_skip_llm,
            min_severity=min_severity,
            modules=mod_list,
            ai_limit=ai_limit,
            exclude=exclude_list,
            diff_base=diff_base,
            rules_file=Path(rules_file).resolve() if rules_file else None,
        )

    if output_format == "json":
        click.echo(json.dumps(report.to_dict(), indent=2, ensure_ascii=False))
        return
    if output_format == "sarif":
        click.echo(json.dumps(report.to_sarif(), indent=2, ensure_ascii=False))
        return

    # Render Terminal Summary
    if report.total_dependencies > 0:
        console.print(f"\n[bold]Dependencies Overview:[/bold] Discovered [cyan]{report.total_dependencies}[/cyan] dependencies.")

    if not report.findings:
        console.print("[bold green][+] Clean! No security vulnerabilities detected by active auditors.[/bold green]")
        return

    # Summary bar
    console.print(
        f"\n[bold]Total Findings: {report.total_findings_count}[/bold] | "
        f"[bold red][!] {report.critical_count} CRITICAL[/bold red] | "
        f"[bold yellow][*] {report.high_count} HIGH[/bold yellow] | "
        f"[cyan]{report.medium_count} MEDIUM[/cyan] | "
        f"[dim]{report.low_count} LOW[/dim]"
    )
    if report.vulnerable_matches:
        console.print(
            f"Known CVEs Breakdown: [bold red]{report.reachable_count} Reachable[/bold red] | "
            f"[bold yellow]{report.dormant_count} Installed Only[/bold yellow]"
        )

    # Master Findings Table
    table = Table(title=f"\nAgentRadar Security Findings ({report.total_findings_count} total issues)")
    table.add_column("Severity", justify="center", style="bold")
    table.add_column("Auditor / Category", style="cyan")
    table.add_column("Finding / Title", style="white", max_width=40)
    table.add_column("Location", style="yellow")
    table.add_column("Remediation / Details", style="green", max_width=45)

    for f in report.findings:
        sev = f.severity.upper()
        if sev == "CRITICAL":
            sev_badge = "[bold red]CRITICAL[/bold red]"
        elif sev == "HIGH":
            sev_badge = "[bold yellow]HIGH[/bold yellow]"
        elif sev == "MEDIUM":
            sev_badge = "[cyan]MEDIUM[/cyan]"
        else:
            sev_badge = "[dim]LOW[/dim]"

        aud_str = f"[bold]{f.auditor_name}[/bold]\n[dim]({f.category})[/dim]"
        title_str = f"[bold]{f.title}[/bold]\n[dim]ID: {f.id}[/dim]"

        loc_file = Path(f.file_path).name if f.file_path != "manifest" else "manifest"
        loc_str = f"{loc_file}:{f.line_number}" if f.line_number > 0 else loc_file

        rem_str = f.remediation[:80] + "..." if len(f.remediation) > 80 else f.remediation

        table.add_row(sev_badge, aud_str, title_str, loc_str, rem_str)

    console.print(table)

    analyzed_findings = [f for f in report.findings if f.llm_analysis]
    if not should_skip_llm and analyzed_findings:
        display_findings = analyzed_findings if ai_limit is None else analyzed_findings[:ai_limit]
        console.print(f"\n[bold magenta][AI-AUDIT] AI Security Auditor Deep Analysis & Exploit Hypotheses ({len(display_findings)} issues analyzed):[/bold magenta]")
        for f in display_findings:
            verdict_str = f.llm_verdict or "ANALYZED"
            v_upper = verdict_str.upper()
            if any(k in v_upper for k in ("VULN", "EXPLOIT", "CRITICAL")):
                verdict_color = "bold red"
            elif any(k in v_upper for k in ("POTENTIAL", "RISK", "SUSPICIOUS", "WARN")):
                verdict_color = "bold yellow"
            elif any(k in v_upper for k in ("SAFE", "FALSE_POSITIVE", "CLEAN")):
                verdict_color = "bold green"
            else:
                verdict_color = "bold magenta"

            rag_info = f"[bold]Similar Historical CVEs (via RAG):[/bold] [cyan]{', '.join(f.rag_references)}[/cyan]\n" if f.rag_references else ""
            panel_text = (
                f"[bold]Finding:[/bold] {f.title} ({f.id})\n"
                f"[bold]Auditor Module:[/bold] {f.auditor_name} | [bold]Location:[/bold] {f.file_path}:{f.line_number}\n"
                f"{rag_info}"
                f"[bold]Verdict:[/bold] [{verdict_color}]{verdict_str}[/{verdict_color}]\n"
                f"[bold]Exploitability Analysis:[/bold] {f.llm_analysis}\n"
                f"[bold]Remediation Code/Advice:[/bold] {f.llm_remediation or f.remediation}"
            )
            console.print(Panel(panel_text, title=f"[bold]{f.id} - AI Deep Audit[/bold]", expand=False))


    # Export prompt pack / topology if requested
    if export_topology:
        topo_path = Path(export_topology).resolve()
        topo_path.parent.mkdir(parents=True, exist_ok=True)
        topo_path.write_text(json.dumps(report.topology, indent=2, ensure_ascii=False), encoding="utf-8")
        console.print(f"\n[bold green][+] Exported Attack Surface Topology to:[/bold green] [bold cyan]{topo_path}[/bold cyan]")

    if export_audit_pack:
        pack_path = Path(export_audit_pack).resolve()
        report.export_audit_packs(pack_path, include_false_positives=include_false_positives)
        console.print(f"\n[bold green][+] Exported Audit Prompt Pack to:[/bold green] [bold cyan]{pack_path}[/bold cyan]")
        console.print("[dim]Tip: You can directly provide this file to an AI security auditor to analyze vulnerability exploitability and generate defense patches.[/dim]")


@cli.command("mcp")
@click.option("--transport", "-t", type=click.Choice(["streamable-http", "sse", "stdio"]), default="streamable-http", help="MCP transport protocol (default: streamable-http).")
@click.option("--host", default="127.0.0.1", help="Host to bind for HTTP/SSE server (default: 127.0.0.1).")
@click.option("--port", "-p", default=8000, type=int, help="Port for HTTP/SSE server (default: 8000).")
def mcp_command(transport: str, host: str, port: int):
    """Run the AgentRadar MCP Server for IDEs (Cursor, Claude) and security agents."""
    from .mcp.server import run_server

    if transport != "stdio":
        console.print(f"[bold cyan][MCP][/bold cyan] Launching AgentRadar MCP Server ({transport.upper()})...")
        console.print(f"Endpoint: [bold green]http://{host}:{port}/mcp[/bold green]")
        console.print("[dim]Connect via Claude Desktop, Cursor, or autonomous security agents.[/dim]")

    run_server(transport=transport, host=host, port=port)


def main():
    cli()


if __name__ == "__main__":
    main()
