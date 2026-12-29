# Changelog

All notable changes to **AgentRadar** are documented in this file.

## [0.2.0] - 2026-12-30

### Added
- **12 Modular Security Auditors**: Expanded from 5 to 12 auditors adding `XSSAuditor` (including SolidJS/JSX `innerHTML`, unsanitized Markdown pipelines, VS Code `command:` URIs), `FileWorkspaceAuditor` (including IDE `workspaceFolders` checks), `CredentialLeakAuditor`, `RunawayAgentAuditor`, `AgentAuthAuditor`, `RCEAuditor` (`torch.load`, unsafe deserialization, ZMQ IPC, SSTI, dynamic imports), and `ParityGapDetector` (monorepo sanitizer & daemon CORS/auth gaps).
- **Attack Surface Topology Builder**: Extracts `crown_jewels`, `bridges`, `defense_gates`, `ingress_entries`, and `parity_gaps`; emits `--export-topology topology.json` and embeds Mermaid topology diagrams in `audit_pack.md`.
- **Attack Chain Hypothesis Dossier**: Upgraded `AuditPromptPacker` to generate mission dossiers tailored for downstream autonomous agents (e.g., Claude Code, Codex).
- **Incremental PR Scan (`--diff`)**: Supports `--diff origin/main...HEAD`, `--diff HEAD~1`, and `--diff staged` to report only newly introduced/modified lines.
- **SARIF v2.1.0 Export (`--format sarif`)**: Ready for GitHub Code Scanning / Security Tab integration.
- **Custom YAML Rules Engine (`--rules`)**: Run user-defined regex rules without modifying Python code (see `config/custom_rules.example.yaml`).
- **Ignore Support**: Automatic `.agentradarignore` loading and repeatable `--exclude` globs.
- **Ecosystem Expansion**: Added **SGLang** (`sglang`, `sgl-kernel`, `sglang-router`, `sglang-omni`, 59 CVEs) and `vllm-omni`; synced latest 2023–2026 OSV/NVD data (**1,576 offline seeds**, **1,253 cards across 27 frameworks**).
- **Docs & CI**: Added Chinese documentation (`README_zh.md`) with switcher, `CONTRIBUTING.md`, test-only GitHub Actions CI (`.github/workflows/ci.yml`), and friendly first-run DB seed guidance.

### Fixed
- Eliminated random CVE fallback dumping and generic substring matching in RAG retrieval.
- Added default 30-day guardrail to `NVDCollector` to prevent accidental 1999–2022 legacy backfills.
- Persisted relative `markdown_path` before SQLite upsert so JSON/CSV exports include card paths.
- Tightened heuristic vulnerability classification priority (RCE reduced from 48% over-classification to accurate breakdown with DoS, Auth Bypass, SSRF, and SQLi).
- Merged duplicate `open-webui/` directory into `open_webui/`.
- Fixed cross-auditor deduplication (`pickle.loads` etc.) and isolated `tests/test_mcp.py` from live local vector store.
- Removed noisy scheduled bot sync workflow and purged 3,244 pre-2023 noise cards.
- Explicitly declared `packaging>=23.0` and `pyyaml>=6.0` in `pyproject.toml`.

## [0.1.0] - 2026-09-08

### Added
- Initial release with multi-source OSV/GHSA/NVD pipeline, 3-tier filtering, dual-mode knowledge base (SQLite + Markdown + Qdrant/Chroma/Local), 5 initial auditors, CLI, and FastMCP Server (6 tools, 2 resources, 2 prompts).
