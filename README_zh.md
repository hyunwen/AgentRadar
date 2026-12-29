# AgentRadar：LLM Agents CVE 挖掘管道、安全扫描器与知识库

<p align="center">
  <a href="https://github.com/hyunwen/AgentRadar/actions/workflows/ci.yml"><img src="https://github.com/hyunwen/AgentRadar/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/python-3.10+-blue.svg" alt="Python 3.10+">
  <img src="https://img.shields.io/badge/license-MIT-green.svg" alt="MIT License">
  <img src="https://img.shields.io/badge/Agent%20CVEs-1%2C597-orange.svg" alt="1,597 Agent CVEs">
  <img src="https://img.shields.io/badge/auditors-12%20modules-purple.svg" alt="12 Auditors">
</p>

<p align="center">
  <b>专为大语言模型（LLM）Agent 漏洞（CVE）打造的自动化采集、过滤、分析与结构化知识库系统 —— 内置两层可达性安全扫描器与 Model Context Protocol (MCP) 服务。</b>
</p>

<p align="center">
  <a href="./README.md">English</a> | <b>简体中文</b>
</p>

---

## ⚡ 扫描效果与攻击面拓扑示例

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

## 🌟 核心特性与架构

AgentRadar 提供端到端的安全能力，用于发现、评估、归档和检索 LLM Agent 框架、多智能体协作生态、编排库及执行沙箱中的安全漏洞（CVE）：

1. **多源漏洞聚合**：从 **Google OSV (`osv.dev`)**、**GitHub Advisory Database (GHSA)** 和 **NVD 2.0 REST API** 拉取数据，自动去重、融合并建立别名关联。
2. **预置离线种子数据集**：内置 **1,576 条完整原始公告**（`data/seeds/osv_advisories.json`），覆盖 112+ Agent 包/生态组合，无需联网重爬即可快速离线冷启动。
3. **三层级联过滤体系**：
   - **Layer 1：生态包与仓库白名单**（覆盖 LangChain、AutoGen、CrewAI、Dify、Flowise、LlamaIndex、LiteLLM、vLLM、SGLang、Ollama、Claude Code、Windsurf、OpenCode、Hermes、OpenClaw 等）。
   - **Layer 2：关键词与 CWE 启发式规则**（匹配 Prompt Injection、Insecure Tool Call、Sandbox Escape；屏蔽 User-Agent、SNMP 等无关噪声）。
   - **Layer 3：LLM 语义研判与增强**（支持兼容 OpenAI 接口的模型或内置确定性启发式引擎，自动合成根因分析、攻击向量与修复建议）。
4. **模块化安全与可达性扫描器（`agentradar scan`）**：
   - **Tier 1（依赖清单检查）**：扫描 `requirements.txt`、`pyproject.toml`、`package.json` 或当前 Python 环境（`--env`），匹配已知 CVE 受影响版本区间。
   - **Tier 2（AST 可达性分析）**：静态解析项目源码（Python 与 TypeScript/JavaScript），检测受影响组件及危险汇聚点（`exec`、`eval`、`subprocess`、`os.system`、JSX `innerHTML` 等）是否被实际引入和调用。
   - **攻击链假说与 AI 审计任务包**：通过 `--export-audit-pack` 导出结构化档案，包含代码切片、基线反差线索、攻击链假说与下游自主 Agent（如 Claude Code）验证指令。
5. **Model Context Protocol (MCP) 服务（`agentradar mcp`）**：
   - 兼容 **Claude Desktop**、**Cursor**、**Windsurf** 及各类自主安全 Agent。
   - 支持 **Streamable HTTP**（`streamable-http`）、**Server-Sent Events**（`sse`）和 **stdio** 三种传输协议。
   - 暴露 6 个专业工具（Tools）、动态 `cve://` 资源（Resources）以及审计提示模板（Prompts）。
6. **双模知识库**：
   - **人类可读**：每条 CVE 对应标准化 7 段式 Markdown 知识卡片（`data/knowledge_base/**/*.md`，**1,597 张卡片，覆盖 27 个框架，2023–2026**）。
   - **机器可检索**：向量检索（**Qdrant** / **ChromaDB** / 本地回退索引）+ SQLite 关系型元数据存储（`data/cve.db`）。

---

## 🏗️ 架构图

```mermaid
flowchart TD
    subgraph DataSources["1. 多源数据采集层"]
        S1["Google OSV (osv.dev)"]
        S2["GitHub Advisory DB (GHSA)"]
        S3["NVD 2.0 REST API"]
        SEED["离线种子库 (~1,550+ 条原始公告)"]
    end

    subgraph Pipeline["2. 过滤、增强与去重层"]
        L1["Layer 1: 生态白名单 (112+ 包/生态)"]
        L2["Layer 2: 启发式规则与 CWE 映射"]
        L3["Layer 3: LLM 语义研判与根因合成"]
        FUSE["多源融合与别名关联"]
    end

    subgraph KnowledgeBase["3. 存储与知识库层"]
        SQL[("SQLite 数据库 (元数据与同步水位)")]
        MD["Markdown 卡片 (/data/knowledge_base/**/*.md)"]
        VEC[("Qdrant / ChromaDB / 本地向量索引")]
    end

    subgraph Applications["4. 下游应用与集成层"]
        SCAN["模块化安全扫描器 (agentradar scan)"]
        MCP["FastMCP 服务 (Streamable HTTP / SSE / stdio)"]
        CLI["CLI 工具 (sync, seed, query, stats, list, export)"]
        IDE["Cursor / Claude Desktop / Windsurf IDE 助手"]
        AUDIT["自主漏洞挖掘与审计 Agent"]
    end

    DataSources --> Pipeline
    Pipeline --> KnowledgeBase
    KnowledgeBase --> Applications
    MCP --> IDE
    SCAN --> AUDIT
```

---

## 📁 仓库结构

```text
AgentRadar/
├── config/
│   ├── packages.json              # Layer 1: Agent 生态包白名单
│   └── keywords.json              # Layer 2: 正向关键词与噪声排除规则
├── data/
│   ├── cve.db                     # SQLite 数据库（水位与 CVE 记录，运行 seed 后生成）
│   ├── seeds/
│   │   └── osv_advisories.json    # 预置离线 OSV 种子数据集（1,576 条）
│   ├── knowledge_base/            # 按框架与年份组织的 Markdown 知识卡片
│   │   ├── README.md              # 知识库全局统计概览
│   │   ├── langchain/
│   │   ├── open_webui/
│   │   ├── sglang/
│   │   ├── vllm/
│   │   └── ...
│   └── vector_store/              # Qdrant / ChromaDB / 本地回退向量索引
├── src/cvemining/
│   ├── cli.py                     # CLI 入口 (sync, seed, scan, mcp, query, stats)
│   ├── config.py                  # Pydantic Settings 配置管理
│   ├── collectors/                # 采集器 (OSV, GHSA, NVD 2.0)
│   ├── pipeline/                  # L1/L2 过滤、L3 LLM 研判、融合与进度运行器
│   ├── scanner/                   # 12 大模块化审计器、AST/TS 分析器、基线反差探测器与假说打包器
│   ├── mcp/                       # Model Context Protocol 服务 (tools, resources, prompts)
│   └── storage/                   # SQLite、Markdown 卡片渲染与向量存储
├── tests/                         # 自动化测试套件（169 个测试用例）
├── .env.example                   # 环境变量模板
├── pyproject.toml                 # 包元数据与依赖
├── README.md                      # 英文文档（默认）
└── README_zh.md                   # 中文文档
```

---

## 🚀 快速开始

### 1. 安装

```bash
# 克隆仓库
git clone https://github.com/hyunwen/AgentRadar.git
cd AgentRadar

# 以可编辑模式安装（TS/JS 默认使用正则回退）
pip install -e .

# 可选：启用 tree-sitter AST 引擎以增强 TS/TSX/JS 分析（未安装时自动回退正则）
pip install -e ".[ts]"
```

### 2. 环境配置

复制 `.env.example` 为 `.env`：

```bash
cp .env.example .env
```

按需配置 `.env`：
```env
# LLM 服务（兼容 OpenAI、DeepSeek、Qwen、Ollama 等）
OPENAI_API_KEY="sk-..."
OPENAI_BASE_URL="https://api.openai.com/v1"
LLM_MODEL="gpt-4o-mini"

# 向量数据库（推荐 Qdrant）
VECTOR_DB_TYPE="qdrant"
QDRANT_URL="http://localhost:6333"
QDRANT_COLLECTION_NAME="agent_radar_cves"

# 可选上游 API Token（提升请求限额）
GITHUB_TOKEN=""
NVD_API_KEY=""
```

> **提示**：即使不配置外部 API Key 或向量数据库，内置的确定性启发式引擎与本地向量索引也支持开箱即用的离线模式。

---

## 💻 CLI 使用说明

### 1. 初始化知识库（`seed`）
使用预置的离线 OSV 种子数据集（1,576 条公告）初始化本地 SQLite 数据库（`data/cve.db`）和向量索引。克隆仓库后请先执行一次，再使用 `query`、`stats` 或 `scan`：
```bash
# 启用 LLM 评估并写入 Qdrant 向量库
agentradar seed --backend qdrant

# 快速离线初始化（不消耗 LLM Token、不依赖外部向量库）
agentradar seed --skip-llm --skip-index
```

### 2. 增量同步 CVE（`sync`）
```bash
# 基于 SQLite 时间戳水位进行增量同步（仅拉取新增/更新条目）
agentradar sync --sources osv

# 从 OSV 全量同步（推荐：严格限定在白名单 Agent 包范围内）
agentradar sync --full --sources osv

# 按关键词或配置文件从 NVD 定向补全（强烈建议总是带上 --keyword 或 --from-config）
agentradar sync --sources nvd --keyword sglang
agentradar sync --full --sources nvd --from-config
```

> **注意**：在没有近期同步水位时直接对 NVD 运行无关键词同步，会拉取 1999 年起的大量无关历史 CVE，请务必搭配 `--keyword` 使用。

### 3. 模块化安全与可达性扫描（`scan`）
AgentRadar 采用可插拔的 **模块化多审计器架构**，同时支持 **Python (`.py`)** 和 **TypeScript / JavaScript (`.ts`, `.tsx`, `.js`, `.jsx`, `.mjs`)** 代码库，覆盖 **12 个独立安全维度**：

| 模块（`-m`） | 审计器 | 语言 | 检测内容 |
| :--- | :--- | :--- | :--- |
| `dependency` | `DependencyAuditor` | Python, TS/JS | 扫描依赖清单（`requirements.txt`、`pyproject.toml`、`package.json`）匹配 1,200+ 已知 CVE，并验证 AST 导入可达性 |
| `tool` | `InsecureToolAuditor` | Python, TS/JS | 自定义 `@tool` / `DynamicTool` 命令注入与危险调用（`os.system`、`subprocess(..., shell=True)`、`child_process.exec`、`eval`） |
| `ssrf` | `SSRFAuditor` | Python, TS/JS | 未校验 URL 的网络抓取（`requests`、`httpx`、`fetch`、`axios`、`got`）访问 RFC 1918 内网 / `169.254.169.254` 元数据 |
| `sandbox` | `SandboxAuditor` | Python, TS/JS | 裸机运行且缺少 Docker / gVisor / E2B 隔离的代码执行器（`PythonREPL`、`ShellTool`、Node `vm`/`vm2`） |
| `memory` | `MemoryStateAuditor` | Python, TS/JS | 会话/记忆不安全反序列化（`pickle.loads`、`node-serialize.unserialize`）与 SQL 拼接/模板字符串注入 |
| `xss` | `XSSAuditor` | Python, TS/JS, UI | `HTMLResponse`、`render_template_string`、Jinja2 `autoescape=False`、React `dangerouslySetInnerHTML`、SolidJS/JSX `innerHTML`、Svelte `{@html}`、Vue `v-html`、未净化 Markdown、危险 iframe `sandbox` |
| `file` / `path` | `FileWorkspaceAuditor` | Python, TS/JS | 缺少工作区边界规范化校验（`is_relative_to`、`commonpath`）的文件读写与路径穿越 |
| `secret` / `leak` | `CredentialLeakAuditor` | Python, TS/JS | 硬编码 API Key（OpenAI、Anthropic、AWS、HF、GitHub）及 `os.environ` / `process.env` 上下文泄露 |
| `loop` / `dos` | `RunawayAgentAuditor` | Python | 缺失 `max_iterations`、`max_execution_time` 或 `recursion_limit` 的无界循环与 `StateGraph` |
| `auth` / `rbac` | `AgentAuthAuditor` | Python, TS/JS | 缺失鉴权依赖或中间件的敏感 Agent/工作流 API 路由（FastAPI、Flask、Express、Next.js） |
| `rce` / `deser` / `ssti` / `zmq` | `RCEAuditor` | Python, TS/JS | `torch.load` 缺 `weights_only=True`、`pickle`/`dill`/`cloudpickle`/`joblib`/`numpy.load(allow_pickle=True)`/`yaml.load`、通配 ZMQ 与 `recv_pyobj()`、未沙箱化 SSTI（`jinja2`/`mako`/`ejs`/`nunjucks`/`pug`/`handlebars`）、非 `@tool` 动态 `eval`/`exec`/`importlib` |
| `parity` / `gap` / `baseline` | `ParityGapDetector` | Monorepo | 子包安全基线反差（如 `dompurify` 在相邻 UI 包缺失）及本地 Daemon 的 CORS/鉴权水位失衡 |

```bash
# 全谱系扫描（全部 12 个审计器）
agentradar scan ./my_agent_project/

# 指定模块扫描（例如仅运行 XSS、工作区文件和基线反差探测器）
agentradar scan ./my_agent_project/ -m xss,file,parity

# 扫描当前激活的 Python 虚拟环境
agentradar scan --env

# 离线纯静态扫描（跳过 LLM API 调用）
agentradar scan ./my_agent_project/ --skip-llm

# 按最低严重度过滤，并限制 AI/RAG 深度审计条数
agentradar scan ./my_agent_project/ --min-severity HIGH --ai-limit 10

# 导出攻击链假说档案 / Audit Prompt Pack 供下游 Agent（如 Claude Code）验证
agentradar scan ./my_agent_project/ --export-audit-pack audit_pack.md

# 在导出包中保留被 AI 标为 FALSE_POSITIVE/HARDENED 的条目
agentradar scan ./my_agent_project/ -e audit_pack.md --include-false-positives

# 排除示例/测试夹具路径（也会自动读取目标根目录下的 .agentradarignore）
agentradar scan ./my_agent_project/ --exclude "examples/*,fixtures/*"

# 导出轻量攻击面拓扑 JSON（audit_pack.md 中会自动内嵌 Mermaid 拓扑图）
agentradar scan ./my_agent_project/ --export-topology topology.json

# 输出 JSON 或 SARIF v2.1.0（便于 CI/CD 与 GitHub Code Scanning 集成）
agentradar scan ./my_agent_project/ --format json
agentradar scan ./my_agent_project/ --format sarif > results.sarif

# PR 增量扫描模式：仅报告相对指定 Git 引用新增/修改行上的发现
agentradar scan ./my_agent_project/ --diff origin/main...HEAD --format sarif > pr.sarif
agentradar scan ./my_agent_project/ --diff HEAD~1
agentradar scan ./my_agent_project/ --diff staged

# 运行自定义 YAML 规则（参考 config/custom_rules.example.yaml）
agentradar scan ./my_agent_project/ --rules config/custom_rules.example.yaml
```

### 4. 启动 Model Context Protocol (MCP) 服务（`mcp`）
将 AgentRadar 以 MCP 服务形式暴露给 AI IDE 与自主 Agent：
```bash
# 启动 SSE 服务
agentradar mcp --transport sse --port 8000

# 启动 Streamable HTTP 服务
agentradar mcp --transport streamable-http --port 8000

# 启动标准 stdio 服务（适用于 IDE 配置文件）
agentradar mcp --transport stdio
```

#### 接入 Cursor 或 Claude Desktop
在 `.cursor/mcp.json` 或 `claude_desktop_config.json` 中添加：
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

### 5. 语义向量检索（`query`）
使用自然语言检索知识库：
```bash
agentradar query "prompt injection in math chain execution"
agentradar query "Docker sandbox bypass" --framework autogen
agentradar query "arbitrary code execution in flowise"
```

### 6. 查看统计与导出
```bash
# 查看按框架、类别与严重度聚合的统计概览
agentradar stats

# 按条件筛选 CVE 列表
agentradar list --framework LangChain --severity CRITICAL

# 导出全部聚合 CVE 为 JSON 或 CSV
agentradar export --format json -o data/llm_agent_cves.json
agentradar export --format csv -o data/llm_agent_cves.csv
```

---

## 🛠️ MCP Tools、Resources 与 Prompts 参考

接入 MCP 后，AgentRadar 提供以下能力：

### Tools
- `search_cve(query, framework, limit)`：基于语义向量搜索 1,000+ Agent CVE。
- `get_cve_details(cve_id)`：获取 7 段式根因、攻击向量与修复建议。
- `scan_project(project_path, scan_env, enable_reachability, min_severity, modules)`：运行全部 12 个模块化审计器。
- `audit_code_snippet(code, target_package)`：内存内 AST 检测危险汇聚点（`exec`、`eval`、`popen`）与 Agent 反模式。
- `check_package_version(package_name, installed_version)`：快速 SemVer 漏洞版本比对。
- `get_kb_stats()`：获取全局漏洞统计与当前向量后端信息。

### Resources
- `cve://{cve_id}`：直接将动态 Markdown 知识卡片读入 LLM 上下文。
- `cve://stats`：实时知识库统计概览表。

### Prompts
- `audit_agent_tool`：用于评估自定义 Agent 工具定义安全性的预置审计模板。
- `variant_analysis`：将目标代码与已知 CVE 模式对比以进行变种漏洞挖掘的预置模板。

---

## 🧪 测试

运行完整自动化测试套件（共 169 个测试用例，覆盖采集器、过滤器、融合去重、存储、12 大审计器、TS/JS tree-sitter AST 分析器、自定义规则、基线反差探测、攻击面拓扑、增量 diff 扫描、SARIF 导出、假说打包器及 MCP）：
```bash
pytest -v
```

---

## 🤝 参与贡献

欢迎提交 PR —— 请参阅 [CONTRIBUTING.md](CONTRIBUTING.md)（5 分钟新增框架、审计器或自定义 YAML 规则）以及 [CHANGELOG.md](CHANGELOG.md)。

## 📄 开源协议

MIT License，详情见 [LICENSE](LICENSE)。
