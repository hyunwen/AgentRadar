# AgentRadar: LLM Agents CVE Mining Pipeline, Security Scanner & Knowledge Base

<p align="center">
  <b>An automated system dedicated to collecting, filtering, analyzing, and building a structured knowledge base of Large Language Model (LLM) Agent CVEs — featuring a Two-Tier Reachability Scanner and Model Context Protocol (MCP) Server.</b>
</p>

---

## 🌟 Core Features & Architecture

AgentRadar provides an end-to-end security framework to discover, evaluate, catalog, and query vulnerabilities (CVEs) across LLM Agent frameworks, multi-agent collaboration ecosystems, orchestration libraries, and execution sandboxes:

1. **Multi-Source Aggregation**: Ingests from **Google OSV (`osv.dev`)**, **GitHub Advisory Database (GHSA)**, and **NVD 2.0 REST API**, deduplicated and cross-referenced with alias linking.
2. **Pre-Fetched Offline Seed Dataset**: Includes **1,397 complete raw advisories** (`data/seeds/osv_advisories.json`) covering 109+ Agent packages for instant offline bootstrapping without network re-crawling.
3. **3-Tier Cascade Filtering Criteria**:
   - **Layer 1: Ecosystem Package & Repo Whitelist** (covers LangChain, AutoGen, CrewAI, Dify, Flowise, LlamaIndex, LiteLLM, vLLM, Ollama, Claude Code, Windsurf, OpenCode, Hermes, and more).
   - **Layer 2: Keywords & CWE Heuristics** (matches Prompt Injection, Insecure Tool Call, Sandbox Escape; blocks User-Agent and SNMP noise).
   - **Layer 3: LLM Semantic Judge & Enrichment** (uses OpenAI-compatible endpoints or deterministic fallback to synthesize root causes, attack vectors, and remediation advice).
4. **Two-Tier Security & Reachability Scanner (`agentradar scan`)**:
   - **Tier 1 (Manifest Check)**: Scans `requirements.txt`, `pyproject.toml`, `package.json`, or the active Python runtime (`--env`) against CVE version intervals.
   - **Tier 2 (AST Reachability Analysis)**: Statically parses project Python source files (`ast.parse`) to detect if vulnerable classes/methods and dangerous sinks (`exec`, `eval`, `subprocess`, `os.system`) are actively imported and invoked.
   - **AI Audit Prompt Pack**: Generates structured prompt packages (`--export-audit-pack`) containing code slices and CVE root causes for downstream vulnerability mining agents.
5. **Model Context Protocol (MCP) Server (`agentradar mcp`)**:
   - Compatible with **Claude Desktop**, **Cursor**, **Windsurf**, and autonomous security agents.
   - Supports **Streamable HTTP** (`streamable-http`), **Server-Sent Events** (`sse`), and standard **stdio** transports.
   - Exposes 6 specialized tools, dynamic `cve://` resources, and audit prompt templates.
6. **Dual-Mode Knowledge Base**:
   - **Human-Readable**: Standardized 7-section Markdown knowledge cards per CVE (`data/knowledge_base/**/*.md`).
   - **Machine-Queryable**: Vector search (**Qdrant** / **ChromaDB** / local fallback) + SQLite relational metadata store (`data/cve.db`).

---

## 🏗️ Architecture Diagram

```mermaid
flowchart TD
    subgraph DataSources["1. Multi-Source Ingestion Layer"]
        S1["Google OSV (osv.dev)"]
        S2["GitHub Advisory DB (GHSA)"]
        S3["NVD 2.0 REST API"]
        SEED["Offline Seeds (~1,400 raw advisories)"]
    end

    subgraph Pipeline["2. Filtering, Enrichment & Deduplication"]
        L1["Layer 1: Ecosystem Whitelist (109+ Packages)"]
        L2["Layer 2: Heuristic Rules & CWE Mapping"]
        L3["Layer 3: LLM Semantic Judge & Root Cause Synthesis"]
        FUSE["Multi-Source Fusion & Alias Linking"]
    end

    subgraph KnowledgeBase["3. Storage & Knowledge Base"]
        SQL[("SQLite Database (Metadata & Watermarks)")]
        MD["Markdown Cards (/data/knowledge_base/**/*.md)"]
        VEC[("Qdrant / ChromaDB / Local Vector Store")]
    end

    subgraph Applications["4. Downstream Applications & Integrations"]
        SCAN["Two-Tier Security Scanner (agentradar scan)"]
        MCP["FastMCP Server (Streamable HTTP / SSE / stdio)"]
        CLI["CLI Tool (sync, seed, query, stats, list, export)"]
        IDE["Cursor / Claude Desktop / Windsurf IDE Copilots"]
        AUDIT["Autonomous Vulnerability Mining Agents"]
    end

    DataSources --> Pipeline
    Pipeline --> KnowledgeBase
    KnowledgeBase --> Applications
    MCP --> IDE
    SCAN --> AUDIT
```

---

## 📁 Repository Structure

```text
AgentRadar/
├── .github/workflows/
│   └── scheduled_sync.yml         # GitHub Actions scheduled incremental workflow
├── config/
│   ├── packages.json              # Layer 1: Agent ecosystem package whitelist
│   └── keywords.json              # Layer 2: Positive keywords and exclusion patterns
├── data/
│   ├── cve.db                     # SQLite database (watermarks & CVE records)
│   ├── seeds/
│   │   └── osv_advisories.json    # Pre-fetched offline OSV seed dataset (1,397 items)
│   ├── knowledge_base/            # Markdown knowledge cards by framework and year
│   │   ├── README.md              # Auto-generated global knowledge base dashboard
│   │   ├── langchain/
│   │   ├── autogen/
│   │   ├── flowise/
│   │   └── ...
│   └── vector_store/              # Qdrant / ChromaDB / fallback vector index
├── src/cvemining/
│   ├── cli.py                     # CLI entrypoint (sync, seed, scan, mcp, query, stats)
│   ├── config.py                  # Pydantic Settings configuration management
│   ├── collectors/                # Ingestion collectors (OSV, GHSA, NVD 2.0)
│   ├── pipeline/                  # L1/L2 filter, L3 LLM judge, fusion & progress runner
│   ├── scanner/                   # Two-tier scanner, AST reachability & audit prompt packer
│   ├── mcp/                       # Model Context Protocol server (tools, resources, prompts)
│   └── storage/                   # SQLite, Markdown card renderer, and Vector Store
├── tests/                         # Automated test suite (36 tests)
├── .env.example                   # Environment variables template
├── pyproject.toml                 # Package metadata and dependencies
└── README.md
```

---

## 🚀 Quickstart

### 1. Installation

```bash
# Clone the repository
git clone https://github.com/hyunwen/AgentRadar.git
cd AgentRadar

# Install in editable mode with development dependencies
pip install -e .
```

### 2. Environment Configuration

Copy `.env.example` to `.env`:

```bash
cp .env.example .env
```

Configure settings in `.env` as needed:
```env
# LLM Provider (Compatible with OpenAI, DeepSeek, Qwen, Ollama, etc.)
OPENAI_API_KEY="sk-..."
OPENAI_BASE_URL="https://api.openai.com/v1"
LLM_MODEL="gpt-4o-mini"

# Vector Database (Qdrant recommended)
VECTOR_DB_TYPE="qdrant"
QDRANT_URL="http://localhost:6333"
QDRANT_COLLECTION_NAME="agent_radar_cves"

# Optional Upstream API Tokens (Increases rate limits)
GITHUB_TOKEN=""
NVD_API_KEY=""
```

> **Note**: Even without external API keys or vector databases, the built-in deterministic heuristic engine and local vector index ensure complete offline functionality out of the box.

---

## 💻 CLI Usage

### 1. Bootstrap Knowledge Base (`seed`)
Populate the knowledge base using the pre-fetched offline OSV seed dataset (1,397 advisories) with real-time terminal progress bars:
```bash
# Full LLM evaluation and Qdrant vector indexing
agentradar seed --backend qdrant

# Fast offline seeding (without LLM tokens or external vector DB)
agentradar seed --skip-llm --skip-index
```

### 2. Synchronize Incremental CVEs (`sync`)
```bash
# Run incremental sync using SQLite timestamp watermarks (fetches only new CVEs)
agentradar sync

# Full historical sync across all sources
agentradar sync --full --sources osv,ghsa,nvd
```

### 3. Modular Security & Reachability Scan (`scan`)
AgentRadar features a pluggable **Modular Multi-Auditor Architecture** supporting both **Python (`.py`)** and **TypeScript / JavaScript (`.ts`, `.tsx`, `.js`, `.jsx`, `.mjs`)** Agent codebases, covering 5 independent vulnerability dimensions:
- **`dependency`** (`DependencyAuditor`): Scans manifests (`requirements.txt`, `pyproject.toml`, `package.json`) against 1,000+ known CVEs and verifies AST source code reachability across Python & TypeScript imports.
- **`tool`** (`InsecureToolAuditor`): Audits custom Python `@tool` and TypeScript `tool(...)` / `DynamicTool` implementations for command injection (`os.system`, `subprocess.run(shell=True)`, `child_process.exec`, `execSync`, `eval`).
- **`ssrf`** (`SSRFAuditor`): Audits network retrieval tools (`requests`, `httpx`, `fetch()`, `axios`, `got`) for unvalidated internal URL access, RFC 1918 subnets, and cloud metadata endpoints (`169.254.169.254`).
- **`sandbox`** (`SandboxAuditor`): Detects code execution runners (`PythonREPL`, `ShellTool`, Node.js `vm`, `vm2`) running directly on the bare host OS without containerization (Docker, gVisor, E2B).
- **`memory`** (`MemoryStateAuditor`): Audits Agent session memory for insecure deserialization (`pickle.loads`, `node-serialize.unserialize()`) and dynamic SQL concatenation / template literal injection.


```bash
# Full-spectrum scan across all 5 auditor modules
agentradar scan ./my_agent_project/

# Run targeted auditor modules (e.g. only custom tools and SSRF)
agentradar scan ./my_agent_project/ -m tool,ssrf

# Scan the currently active Python virtual environment
agentradar scan --env

# Force offline AST-only mode (skip LLM API calls)
agentradar scan ./my_agent_project/ --skip-llm

# Export Audit Prompt Pack for downstream AI security auditing agents
agentradar scan ./my_agent_project/ --export-audit-pack audit_pack.md

# Output JSON for CI/CD DevSecOps pipelines
agentradar scan ./my_agent_project/ --format json
```


### 4. Run the Model Context Protocol (MCP) Server (`mcp`)
Expose AgentRadar as an MCP Server to AI IDEs and autonomous agents:
```bash
# Launch Streamable HTTP / Server-Sent Events (SSE) server
agentradar mcp --transport sse --port 8000

# Launch Streamable HTTP server
agentradar mcp --transport streamable-http --port 8000

# Launch standard stdio server (for IDE configs)
agentradar mcp --transport stdio
```

#### Connecting to Cursor or Claude Desktop
Add to your `.cursor/mcp.json` or `claude_desktop_config.json`:
```json
{
  "mcpServers": {
    "agentradar": {
      "command": "agentradar",
      "args": ["mcp", "--transport", "stdio"]
    }
  }
}
```

### 5. Semantic Vector Search (`query`)
Query the knowledge base using natural language:
```bash
agentradar query "prompt injection in math chain execution"
agentradar query "Docker sandbox bypass" --framework autogen
agentradar query "arbitrary code execution in flowise"
```

### 6. Display Statistics & Export
```bash
# View dashboard breakdown by framework, category, and severity
agentradar stats

# List CVEs with filters
agentradar list --framework LangChain --severity CRITICAL

# Export all aggregated CVEs to JSON or CSV
agentradar export --format json -o data/llm_agent_cves.json
agentradar export --format csv -o data/llm_agent_cves.csv
```

---

## 🛠️ MCP Tools, Resources & Prompts Reference

When connected via MCP, AgentRadar exposes:

### Tools
- `search_cve(query, framework, limit)`: Semantic vector search over 1,000+ Agent CVEs.
- `get_cve_details(cve_id)`: Fetches 7-section root cause, attack vector, and remediation advice.
- `scan_project(project_path, scan_env, enable_reachability)`: Two-tier manifest and AST reachability analysis.
- `audit_code_snippet(code, target_package)`: In-memory AST detection of dangerous sinks (`exec`, `eval`, `popen`) and Agent anti-patterns.
- `check_package_version(package_name, installed_version)`: Rapid SemVer vulnerability check.
- `get_kb_stats()`: Global vulnerability metrics and active vector backend.

### Resources
- `cve://{cve_id}`: Directly reads dynamic Markdown knowledge cards into the LLM context.
- `cve://stats`: Real-time summary overview table.

### Prompts
- `audit_agent_tool`: Predefined audit template for evaluating custom Agent tool definitions.
- `variant_analysis`: Predefined template comparing target code against known CVE patterns for variant hunting.

---

## 🧪 Testing

Run the full automated test suite (36 tests covering collectors, filters, fusion, storage, scanner, and MCP):
```bash
pytest -v
```

---

## 🤖 GitHub Actions Automated Sync

The repository includes an automated workflow (`.github/workflows/scheduled_sync.yml`):
- Runs automatically **every day at 02:00 UTC**.
- Queries incremental updates from OSV, GHSA, and NVD, synthesizes Markdown cards, updates SQLite watermarks, and commits back to GitHub.

---

## 📄 License

MIT License. See [LICENSE](LICENSE) for details.
