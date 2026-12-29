# AgentRadar: LLM Agents CVE Mining Pipeline, Security Scanner & Knowledge Base

<p align="center">
  <a href="https://github.com/hyunwen/AgentRadar/actions/workflows/ci.yml"><img src="https://github.com/hyunwen/AgentRadar/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/python-3.10+-blue.svg" alt="Python 3.10+">
  <img src="https://img.shields.io/badge/license-MIT-green.svg" alt="MIT License">
  <img src="https://img.shields.io/badge/Agent%20CVEs-1%2C597-orange.svg" alt="1,597 Agent CVEs">
  <img src="https://img.shields.io/badge/auditors-12%20modules-purple.svg" alt="12 Auditors">
</p>

<p align="center">
  <b>An automated system dedicated to collecting, filtering, analyzing, and building a structured knowledge base of Large Language Model (LLM) Agent CVEs — featuring a Two-Tier Reachability Scanner and Model Context Protocol (MCP) Server.</b>
</p>

<p align="center">
  <b>English</b> | <a href="./README_zh.md">简体中文</a>
</p>

---

## ⚡ Example Output & Attack Surface Topology

```text
$ agentradar scan ./target --skip-llm --export-audit-pack audit_pack.md
Total Findings: 4 | [!] 2 CRITICAL | [*] 2 HIGH | 0 MEDIUM | 0 LOW
```

```mermaid
flowchart LR
    subgraph Ingress["Ingress / Exposed Surface"]
        I1["Unsafe JSX/SolidJS innerHTML (content-markdown.tsx:53)"]
    end
    subgraph Bridges["Cross-Boundary Bridges"]
        B1["CORS / Loopback Daemon :4096 (server.ts)"]
    end
    subgraph Jewels["Crown Jewels (High-Impact Sinks)"]
        J1["[CRITICAL] Unauthenticated PTY / RCE Sink (pty.ts:120)"]
    end
    subgraph Gaps["Security Parity Gaps"]
        P1["dompurify missing in @project/web (package.json:1)"]
    end
    I1 -.-> B1
    B1 -.-> J1
    P1 -.-> J1
```

---

## 🌟 Core Features & Architecture

AgentRadar provides an end-to-end security framework to discover, evaluate, catalog, and query vulnerabilities (CVEs) across LLM Agent frameworks, multi-agent collaboration ecosystems, orchestration libraries, and execution sandboxes:

1. **Multi-Source Aggregation**: Ingests from **Google OSV (`osv.dev`)**, **GitHub Advisory Database (GHSA)**, and **NVD 2.0 REST API**, deduplicated and cross-referenced with alias linking.
2. **Pre-Fetched Offline Seed Dataset**: Includes **1,576 complete raw advisories** (`data/seeds/osv_advisories.json`) covering 112+ Agent packages for instant offline bootstrapping without network re-crawling.
3. **3-Tier Cascade Filtering Criteria**:
   - **Layer 1: Ecosystem Package & Repo Whitelist** (covers LangChain, AutoGen, CrewAI, Dify, Flowise, LlamaIndex, LiteLLM, vLLM, SGLang, Ollama, Claude Code, Windsurf, OpenCode, Hermes, OpenClaw, and more).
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
   - **Human-Readable**: Standardized 7-section Markdown knowledge cards per CVE (`data/knowledge_base/**/*.md`, **1,597 cards across 27 frameworks**, 2023–2026).
   - **Machine-Queryable**: Vector search (**Qdrant** / **ChromaDB** / local fallback) + SQLite relational metadata store (`data/cve.db`).

---

## 🏗️ Architecture Diagram

```mermaid
flowchart TD
    subgraph DataSources["1. Multi-Source Ingestion Layer"]
        S1["Google OSV (osv.dev)"]
        S2["GitHub Advisory DB (GHSA)"]
        S3["NVD 2.0 REST API"]
        SEED["Offline Seeds (~1,550+ raw advisories)"]
    end

    subgraph Pipeline["2. Filtering, Enrichment & Deduplication"]
        L1["Layer 1: Ecosystem Whitelist (112+ Packages)"]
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
├── config/
│   ├── packages.json              # Layer 1: Agent ecosystem package whitelist
│   └── keywords.json              # Layer 2: Positive keywords and exclusion patterns
├── data/
│   ├── cve.db                     # SQLite database (watermarks & CVE records)
│   ├── seeds/
│   │   └── osv_advisories.json    # Pre-fetched offline OSV seed dataset (1,576 items)
│   ├── knowledge_base/            # Markdown knowledge cards by framework and year
│   │   ├── README.md              # Auto-generated global knowledge base dashboard
│   │   ├── langchain/
│   │   ├── autogen/
│   │   ├── flowise/
│   │   ├── sglang/
│   │   └── ...
│   └── vector_store/              # Qdrant / ChromaDB / fallback vector index
├── src/cvemining/
│   ├── cli.py                     # CLI entrypoint (sync, seed, scan, mcp, query, stats)
│   ├── config.py                  # Pydantic Settings configuration management
│   ├── collectors/                # Ingestion collectors (OSV, GHSA, NVD 2.0)
│   ├── pipeline/                  # L1/L2 filter, L3 LLM judge, fusion & progress runner
│   ├── scanner/                   # 12 modular auditors, AST/TS analyzers, parity detector & hypothesis packer
│   ├── mcp/                       # Model Context Protocol server (tools, resources, prompts)
│   └── storage/                   # SQLite, Markdown card renderer, and Vector Store
├── tests/                         # Automated test suite (169 tests)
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

# Install in editable mode (regex fallback for TS/JS)
pip install -e .

# Optional: enable tree-sitter AST engine for TS/TSX/JS analysis (auto-falls back to regex if omitted)
pip install -e ".[ts]"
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
Populate the local SQLite database (`data/cve.db`) and vector store using the pre-fetched offline OSV seed dataset (1,576 advisories) with real-time terminal progress bars. Run this once after cloning before using `query`, `stats`, or `scan`:
```bash
# Full LLM evaluation and Qdrant vector indexing
agentradar seed --backend qdrant

# Fast offline seeding (without LLM tokens or external vector DB)
agentradar seed --skip-llm --skip-index
```

### 2. Synchronize Incremental CVEs (`sync`)
```bash
# Run incremental sync using SQLite timestamp watermarks (fetches only new CVEs)
agentradar sync --sources osv

# Full historical sync from OSV (recommended — scoped strictly to whitelisted Agent packages)
agentradar sync --full --sources osv

# Targeted NVD lookup (always pass --keyword or --from-config to avoid pulling legacy CVEs)
agentradar sync --sources nvd --keyword sglang
agentradar sync --full --sources nvd --from-config
```

> **Note**: Always pass `--keyword` when syncing from NVD without a recent watermark; otherwise NVD returns unrelated legacy CVEs from 1999 onward.

### 3. Modular Security & Reachability Scan (`scan`)
AgentRadar features a pluggable **Modular Multi-Auditor Architecture** supporting both **Python (`.py`)** and **TypeScript / JavaScript (`.ts`, `.tsx`, `.js`, `.jsx`, `.mjs`)** Agent codebases across **12 independent security dimensions**:

| Module (`-m`) | Auditor | Languages | What It Detects |
| :--- | :--- | :--- | :--- |
| `dependency` | `DependencyAuditor` | Python, TS/JS | Known CVEs in manifests (`requirements.txt`, `pyproject.toml`, `package.json`) with AST import reachability |
| `tool` | `InsecureToolAuditor` | Python, TS/JS | Command injection & dynamic sinks in `@tool` / `DynamicTool` (`os.system`, `subprocess(..., shell=True)`, `child_process.exec`, `eval`) |
| `ssrf` | `SSRFAuditor` | Python, TS/JS | Unvalidated URL fetching (`requests`, `httpx`, `fetch`, `axios`, `got`) reaching RFC 1918 / `169.254.169.254` |
| `sandbox` | `SandboxAuditor` | Python, TS/JS | Bare-host code runners (`PythonREPL`, `ShellTool`, Node `vm`/`vm2`) lacking Docker / gVisor / E2B isolation |
| `memory` | `MemoryStateAuditor` | Python, TS/JS | Insecure session/memory deserialization (`pickle.loads`, `node-serialize.unserialize`) & SQL concatenation/template injection |
| `xss` | `XSSAuditor` | Python, TS/JS, UI | `HTMLResponse`, `render_template_string`, Jinja2 `autoescape=False`, React `dangerouslySetInnerHTML`, SolidJS/JSX `innerHTML`, Svelte `{@html}`, Vue `v-html`, unsanitized Markdown, unsafe iframe `sandbox` |
| `file` / `path` | `FileWorkspaceAuditor` | Python, TS/JS | File read/write tools missing canonical workspace containment (`is_relative_to`, `commonpath`) |
| `secret` / `leak` | `CredentialLeakAuditor` | Python, TS/JS | Hardcoded provider keys (OpenAI, Anthropic, AWS, HF, GitHub) & `os.environ` / `process.env` context dumps |
| `loop` / `dos` | `RunawayAgentAuditor` | Python | Unbounded Agent loops & `StateGraph` compilations missing `max_iterations`, `max_execution_time`, or `recursion_limit` |
| `auth` / `rbac` | `AgentAuthAuditor` | Python, TS/JS | Sensitive Agent/workflow API routes missing auth dependencies/middleware (FastAPI, Flask, Express, Next.js) |
| `rce` / `deser` / `ssti` / `zmq` | `RCEAuditor` | Python, TS/JS | `torch.load` without `weights_only=True`, `pickle`/`dill`/`cloudpickle`/`joblib`/`numpy.load(allow_pickle=True)`/`yaml.load`, wildcard ZMQ & `recv_pyobj()`, unsandboxed SSTI (`jinja2`/`mako`/`ejs`/`nunjucks`/`pug`/`handlebars`), non-`@tool` `eval`/`exec`/`importlib` |
| `parity` / `gap` / `baseline` | `ParityGapDetector` | Monorepo | Cross-package defensive discrepancies (e.g., `dompurify` missing in sister UI package) & daemon CORS/auth gaps |


```bash
# Full-spectrum scan across all 12 auditor modules
agentradar scan ./my_agent_project/

# Run targeted auditor modules (e.g. only XSS, workspace file ops, and parity gaps)
agentradar scan ./my_agent_project/ -m xss,file,parity

# Scan the currently active Python virtual environment
agentradar scan --env

# Force offline AST-only mode (skip LLM API calls)
agentradar scan ./my_agent_project/ --skip-llm

# Filter by minimum severity and cap AI/RAG deep-audit calls
agentradar scan ./my_agent_project/ --min-severity HIGH --ai-limit 10

# Export Attack Chain Hypothesis Dossier / Audit Prompt Pack for downstream agents (e.g. Claude Code)
agentradar scan ./my_agent_project/ --export-audit-pack audit_pack.md

# Include findings marked FALSE_POSITIVE/HARDENED in the exported pack
agentradar scan ./my_agent_project/ -e audit_pack.md --include-false-positives

# Exclude example/fixture paths (also reads .agentradarignore in target root)
agentradar scan ./my_agent_project/ --exclude "examples/*,fixtures/*"

# Export lightweight Attack Surface Topology JSON (Mermaid graph is also embedded in audit_pack.md)
agentradar scan ./my_agent_project/ --export-topology topology.json

# Output JSON or SARIF v2.1.0 for CI/CD & GitHub Code Scanning
agentradar scan ./my_agent_project/ --format json
agentradar scan ./my_agent_project/ --format sarif > results.sarif

# Incremental PR scan mode: only report findings introduced in changed lines
agentradar scan ./my_agent_project/ --diff origin/main...HEAD --format sarif > pr.sarif
agentradar scan ./my_agent_project/ --diff HEAD~1
agentradar scan ./my_agent_project/ --diff staged

# Run custom user-defined YAML rules (see config/custom_rules.example.yaml)
agentradar scan ./my_agent_project/ --rules config/custom_rules.example.yaml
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
- `scan_project(project_path, scan_env, enable_reachability, min_severity, modules)`: Scans across all 12 modular auditors (dependencies, tools, SSRF, sandbox, memory, XSS, file workspace, credential leaks, runaway loops, auth, RCE/deser/SSTI/ZMQ, and parity gaps).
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

Run the full automated test suite (169 tests covering collectors, filters, fusion, storage, all 12 auditors, TS/JS tree-sitter AST analyzer, custom rules, parity detector, topology builder, git diff scan, SARIF export, audit packer, and MCP):
```bash
pytest -v
```

---

## 🤝 Contributing

Contributions are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md) for adding new AI Agent frameworks, auditors, or custom YAML rules, and [CHANGELOG.md](CHANGELOG.md) for release notes.

## 📄 License

MIT License. See [LICENSE](LICENSE) for details.
