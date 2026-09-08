# AgentRadar: LLM Agents CVE Mining Pipeline & Knowledge Base

<p align="center">
  <b>An automated system dedicated to collecting, filtering, analyzing, and building a structured knowledge base of Large Language Model (LLM) Agent CVEs.</b>
</p>

---

## 🌟 Core Architecture & Design Decisions

This project provides an end-to-end framework to discover, evaluate, catalog, and query security vulnerabilities (CVEs) across LLM Agent frameworks, multi-agent collaboration ecosystems, orchestration libraries, and execution sandboxes:

1. **Programming Language**: **Python (>= 3.10)**, utilizing Pydantic 2.x, HTTPX, ChromaDB, and the OpenAI SDK for a modular, high-extensibility pipeline.
2. **Incremental Update Mechanism**: **Timestamp Watermark + CLI / GitHub Actions Dual-Driver**. Local SQLite tracks each source's `last_updated_at` watermark; CLI provides manual sync while GitHub Actions executes scheduled daily incremental fetching.
3. **Multi-Source Aggregation**: Aggregates from **GitHub Advisory Database (GHSA)** (optimal timeliness for open source), **NVD 2.0 REST API** (canonical CVSS scores and CWE metadata), and **Huntr / Protect AI** (bounties for AI/ML vulnerabilities), deduplicated and merged by canonical `CVE-ID`.
4. **3-Tier Cascade Filtering Criteria**:
   - **Layer 1: Ecosystem Package & Repo Whitelist** (covers LangChain, AutoGen, CrewAI, Dify, Flowise, LlamaIndex, LiteLLM, vLLM, Ollama, Claude Code, Windsurf, OpenCode, Hermes, and more).
   - **Layer 2: Keywords & CWE Rules** (matches core concepts like Prompt Injection, Tool Calling, and Sandbox Escapes; strictly blocks SNMP Agent, User-Agent, Citrix Agent, and other non-AI noise).
   - **Layer 3: LLM Semantic Verification & Tagging** (uses OpenAI-compatible endpoints to verify relevance, classify vulnerability category, and synthesize root causes and mitigations).
5. **Dual-Mode Knowledge Base**:
   - **Human-Readable**: Individual Markdown knowledge cards per CVE (featuring YAML Frontmatter, affected version ranges, root cause analysis, attack vectors, mitigations, and PoC references).
   - **Machine-Queryable**: ChromaDB local vector store + SQLite metadata index, supporting natural language semantic retrieval and downstream Agent / Security tool RAG integration.

---

## 🏗️ Architecture Diagram

```mermaid
flowchart TD
    subgraph DataSources["Data Ingestion Layer"]
        S1["GitHub Advisory DB (GHSA)"]
        S2["NVD 2.0 REST API"]
        S3["Huntr.dev / Protect AI"]
    end

    subgraph SyncEngine["Scheduling & Watermark Engine"]
        WM["SQLite Watermark Tracking"]
        CLI["CLI Commands (agentradar sync)"]
        GHA["GitHub Actions (Scheduled Cron)"]
    end

    subgraph Pipeline["3-Tier Cascade Filter & Enrichment"]
        L1["Layer 1: Package & Repo Whitelist\n(LangChain, AutoGen, CrewAI, Dify, Claude Code, etc.)"]
        L2["Layer 2: Specialized Rules & Keyword Filtering\n(Prompt Injection, Tool Calling, Noise Exclusion)"]
        L3["Layer 3: LLM Semantic Judge & Enrichment\n(Binary Decision + Tagging + Root Cause Analysis)"]
        FUSE["Multi-Source Deduplication & Fusion by CVE-ID"]
    end

    subgraph KnowledgeBase["Dual-Mode Knowledge Base & Storage"]
        SQL[("SQLite Database\n(Metadata & Watermarks)")]
        MD["Markdown Knowledge Cards\n(/data/knowledge_base/**/*.md)"]
        VEC[("ChromaDB Vector Store\n(Local Persistent RAG Index)")]
    end

    CLI --> WM
    GHA --> WM
    WM --> DataSources
    DataSources --> L1
    L1 --> L2
    L2 --> L3
    L3 --> FUSE
    FUSE --> SQL
    FUSE --> MD
    FUSE --> VEC
```

---

## 📁 Repository Structure

```text
AgentRadar/
├── .github/
│   └── workflows/
│       └── scheduled_sync.yml         # GitHub Actions scheduled incremental workflow
├── config/
│   ├── packages.json                  # Layer 1: Agent ecosystem package whitelist
│   └── keywords.json                  # Layer 2: Positive keywords and exclusion patterns
├── data/
│   ├── cve.db                         # SQLite database (watermarks & CVE records)
│   ├── knowledge_base/                # Markdown knowledge cards by framework and year
│   │   ├── README.md                  # Auto-generated knowledge base global index
│   │   ├── langchain/
│   │   ├── autogen/
│   │   ├── dify/
│   │   ├── flowise/
│   │   ├── claude_code/
│   │   ├── windsurf/
│   │   └── ...
│   └── vector_store/                  # Qdrant / ChromaDB / resilient local vector index
├── src/
│   └── cvemining/
│       ├── cli.py                     # CLI entrypoint (sync, query, stats, seed, export)
│       ├── config.py                  # Pydantic Settings configuration management
│       ├── seed_data.py               # Canonical real-world LLM Agent CVE seed dataset
│       ├── models/                    # Pydantic data schemas
│       ├── collectors/                # Ingestion collectors (GHSA, NVD 2.0, Huntr)
│       ├── pipeline/                  # L1/L2 filter, L3 LLM judge, and fusion
│       └── storage/                   # SQLite, Markdown card renderer, and vector store
├── tests/                             # Automated test suite
├── .env.example                       # Environment variables template
├── pyproject.toml                     # Package metadata and dependencies
└── README.md
```

---

## 🚀 Quickstart

### 1. Installation

```bash
# Clone the repository
git clone https://github.com/hyunwen/AgentRadar.git
cd AgentRadar

# Install package in editable mode
pip install -e .
```

### 2. Environment Configuration

Copy `.env.example` to `.env`:

```bash
cp .env.example .env
```

Configure settings as needed:
- `OPENAI_API_KEY`: API key for any OpenAI-compatible provider (e.g. OpenAI, DeepSeek, Qwen)
- `OPENAI_BASE_URL`: e.g. `https://api.openai.com/v1` or `https://api.deepseek.com/v1`
- `EMBEDDING_BASE_URL`: (Optional) Custom endpoint for embeddings (e.g. separate cloud provider or local Ollama `http://localhost:11434/v1`)
- `EMBEDDING_API_KEY`: (Optional) API key for the embedding service if different from `OPENAI_API_KEY`
- `EMBEDDING_MODEL`: e.g. `text-embedding-3-small`, `bge-m3`, etc.
- `GITHUB_TOKEN`: (Optional) Increases GitHub Advisory API rate limits to 5,000 requests/hour
- `NVD_API_KEY`: (Optional) Increases NVD 2.0 request rate limits
- `VECTOR_DB_TYPE`: `qdrant` (recommended), `chroma`, or `local`
- `QDRANT_URL`: URL to your Qdrant instance (e.g. `http://localhost:6333` or deployed server)
- `QDRANT_API_KEY`: (Optional) API key for Qdrant Cloud or protected instances
- `QDRANT_COLLECTION_NAME`: Target Qdrant collection (default: `agent_radar_cves`)

> **Note**: Even without external API keys or vector databases configured, the built-in deterministic heuristic engine and local vector index ensure complete offline functionality out of the box.

---

## 💻 CLI Usage

You can use either `agentradar` or `python -m cvemining.cli`:

### 1. Bootstrap with Canonical Seed Data
Populate the knowledge base with major real-world LLM Agent CVEs (LangChain PALChain RCE, AutoGen Sandbox Escape, Flowise RCE, Dify SSRF, Claude Code CLI, Windsurf Cascade, etc.):
```bash
agentradar seed
```

### 2. Synchronize CVEs (Sync)
```bash
# Run incremental sync using SQLite timestamp watermarks
agentradar sync

# Run full historical sync with optional source selection and limits
agentradar sync --full --sources ghsa,nvd --limit 50
```

### 3. Semantic Vector Search & RAG (Query)
Query the knowledge base using natural language:
```bash
# Global semantic search
agentradar query "LangChain arbitrary code execution"

# Framework-specific search
agentradar query "Docker sandbox bypass" --framework autogen

# Coding agent search
agentradar query "Cascade agent untrusted workspace" --framework windsurf
```

### 4. Display Knowledge Base Statistics (Stats)
```bash
agentradar stats
```
Displays structured tables categorized by framework, vulnerability category, and severity.

### 5. Filter and List Records (List)
```bash
agentradar list --framework LangChain --severity CRITICAL
```

### 6. Export Data (Export)
```bash
agentradar export --format json -o data/llm_agent_cves.json
agentradar export --format csv -o data/llm_agent_cves.csv
```

---

## 🧪 Testing

Run the automated test suite:
```bash
pytest -v
```

---

## 🤖 GitHub Actions Automated Sync

The repository includes a ready-to-run GitHub Actions workflow (`.github/workflows/scheduled_sync.yml`):
- Executes automatically **every day at 02:00 UTC**.
- Pulls updates across sources, classifies new vulnerabilities, generates Markdown cards, and commits updates back to the repository.
