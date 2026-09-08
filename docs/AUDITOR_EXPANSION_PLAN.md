# AgentRadar 核心安全审计器扩展路线图与设计规范 (4 大高危架构维度)

> **版本**：v1.0  
> **创建日期**：2026-09-08  
> **状态**：已规划 / 待排期开发 (Planned)  
> **目标**：将 AgentRadar 现有的 6 大安全审计器矩阵扩展为 **10 大全谱系 AI Agent 架构级安全审计器**。

---

## 总体审计矩阵架构

```
[AgentRadar 10 大全谱系安全审计矩阵]
  ├── 现行已上线模块 (6 个):
  │     ├── 1. dependency : 依赖项 CVE 漏洞与源码 AST 可达性分析
  │     ├── 2. tool       : Agent 自定义工具动态命令注入 (os.system / subprocess / eval)
  │     ├── 3. ssrf       : Agent HTTP 检索无限制外发与云元数据渗透 (169.254.169.254)
  │     ├── 4. sandbox    : 裸机代码执行与沙箱逃逸 (PythonREPL / Node.js vm)
  │     ├── 5. memory     : 记忆与状态反序列化及 SQL 模板注入 (pickle / node-serialize)
  │     └── 6. xss        : Agent UI 与输出渲染 XSS ({@html} / dangerouslySetInnerHTML / iframe)
  │
  └── 规划扩展模块 (4 个):
        ├── 7. file   : FileWorkspaceAuditor   (OWASP ASI-03 / CWE-22) —— 优先级最高
        ├── 8. secret : CredentialLeakAuditor  (OWASP ASI-07 / CWE-200, 522)
        ├── 9. loop   : RunawayAgentAuditor    (OWASP ASI-09 / CWE-400)
        └── 10. auth  : AgentAuthAuditor       (OWASP ASI-08 / CWE-862, 863)
```

---

## 1. FileWorkspaceAuditor（模块代码：`file` / 别名：`path`）—— 优先级最高

### 1.1 风险定位与背景
- **OWASP 分类**：OWASP ASI-03 (Improper System Prompt Handling / Arbitrary File Ops)
- **CWE 映射**：CWE-22 (Improper Limitation of a Pathname to a Restricted Directory / Path Traversal)
- **风险危害**：当 AI Agent 拥有本地读写能力时，若工具未施加严格的工作区沙箱校验，攻击者通过提示词注入（Prompt Injection）传递包含 `../../` 的恶意路径，可实现读取 `/etc/shadow`、覆写启动脚本或写入 SSH authorized_keys 实现宿主机 RCE。

### 1.2 典型历史案例（源自 AgentRadar 知识库）
- **LangChain Path Traversal (`CVE-2024-7774`)**：LangChain 内置文件加载器未规范化入参，导致跨目录读取敏感系统文件。
- **Semantic Kernel Arbitrary File Write (`CVE-2026-25592`)**：.NET SDK 在函数调用处理文件保存时缺少根目录限制。
- **AutoGPT Workspace Path Traversal (`CVE-2023-41054`)**：AutoGPT 工作区路径规范化校验被编码字符与相对路径穿透。
- **Flowise Arbitrary File Write via WriteFileTool (`CVE-2025-61913`)**：Flowise 允许 Agent 通过自定义参数在任意目录落盘文件。

### 1.3 核心检测重点与规则
1. **文件读写危险汇聚点 (Sinks)**：
   - **Python**：
     - 写/删操作（`CRITICAL`）：`open(..., 'w'/'a'/'wb'/'w+')`、`Path.write_text()`、`Path.write_bytes()`、`os.remove()`、`os.unlink()`、`os.rmdir()`、`shutil.rmtree()`、`shutil.copyfile()`、`shutil.move()`。
     - 读操作（`HIGH`）：`open(...)`、`Path.read_text()`、`Path.read_bytes()`、`Path.open()`、`flask.send_file()`、`FileResponse()`。
   - **TypeScript / JavaScript**：
     - 写/删操作（`CRITICAL`）：`fs.writeFile`、`fs.writeFileSync`、`fs.promises.writeFile`、`fs.unlink`、`fs.rm`、`fs.rmdir`、`fs.createWriteStream`。
     - 读操作（`HIGH`）：`fs.readFile`、`fs.readFileSync`、`fs.promises.readFile`、`fs.createReadStream`。
2. **上下文范围**：
   - 包含 `@tool`、`@Tool` 装饰器函数。
   - 继承自 `BaseTool` / `StructuredTool` 的类方法。
   - 函数或参数中包含 `path`、`file`、`filename`、`filepath`、`dest`、`workspace` 的操作函数。
3. **沙箱校验防误报规则 (Guards)**：
   - 检查是否调用 `Path.resolve().is_relative_to(WORKSPACE_DIR)`。
   - 检查是否调用 `os.path.commonpath([resolved_path, workspace]) == workspace`。
   - 检查是否调用 `abspath().startswith(workspace)`。
   - 检查是否使用白名单或安全校验函数：`validate_path`、`is_safe_path`、`secure_filename`。

---

## 2. CredentialLeakAuditor（模块代码：`secret` / 别名：`leak`）—— 知识库占比 12.1%

### 2.1 风险定位与背景
- **OWASP 分类**：OWASP ASI-07 (Sensitive Information Disclosure)
- **CWE 映射**：CWE-200 (Exposure of Sensitive Information to an Unauthorized Actor), CWE-522 (Insufficiently Protected Credentials)
- **风险危害**：Agent 开发者在测试或编写自定义 Tool 时常将高权限 API Key 直接写死，或编写 Debug 工具直接将 `os.environ` 字典回传给 Agent。LLM 在受到间接提示注入时极易将整个环境变量暴露给终端用户。

### 2.2 典型历史案例（源自 AgentRadar 知识库）
- **LiteLLM Proxy API Key Disclosure (`CVE-2024-52308`)**：配置未脱敏直接在调试及错误接口中倾倒管理密钥。
- **Flowise Sensitive Config / Credential Leak (`CVE-2026-41266`)**：流编排导出的 JSON 中未经哈希或混淆明文包含节点密码与凭据。

### 2.3 核心检测重点与规则
1. **大模型 Provider 密钥与云凭据高置信度正则扫描**：
   - OpenAI Key: `sk-(?:proj-)?[a-zA-Z0-9_-]{32,}`
   - Anthropic Key: `sk-ant-[a-zA-Z0-9_-]{32,}`
   - Hugging Face Token: `hf_[a-zA-Z0-9]{34,}`
   - AWS Access Key: `AKIA[0-9A-Z]{16}`
   - GitHub Token: `gh[pousr]_[a-zA-Z0-9]{36,}`
   - 通用高熵密钥赋值：`(?:api_key|secret_key|llm_token|openai_key)\s*=\s*['"][a-zA-Z0-9_\-]{20,}['"]`
2. **Agent 工具环境反模式 (Debug Dump Anti-Pattern)**：
   - 检测 `@tool` 或视图函数中直接执行 `return os.environ`、`return dict(os.environ)` 或 `return process.env`。
   - 检测将包含明文密码的数据库连接 URI (`postgres://user:pass@host...`) 直接回传给 LLM 上下文。

---

## 3. RunawayAgentAuditor（模块代码：`loop` / 别名：`dos`）—— Agent 架构专属缺陷

### 3.1 风险定位与背景
- **OWASP 分类**：OWASP ASI-09 (Uncontrolled Resource Consumption / Infinite Execution Loops)
- **CWE 映射**：CWE-400 (Uncontrolled Resource Consumption)
- **风险危害**：自主型 Agent（Autonomous Agent）在缺乏严格步长限制（`max_iterations`）时，极易因模糊的目标、幻觉或恶意对抗性输入陷入自我推理死循环，导致数小时内耗尽成千上万 Token，造成服务瘫痪（Denial of Service）与账单爆炸。

### 3.2 典型历史案例（源自 AgentRadar 知识库）
- **Open WebUI ReDoS DoS (`CVE-2026-59220`)**：输入处理正则表达式在特定长文本下触发指数级回溯，阻塞主服务线程。
- **AutoGPT / BabyAGI 任务爆炸**：无终止条件的递归任务生成导致主机 CPU 与网络带宽被全部占满。

### 3.3 核心检测重点与规则
1. **LangChain / LlamaIndex 编排引擎步长缺失**：
   - 检测 `AgentExecutor.from_agent_and_tools(...)` 或 `AgentExecutor(...)` 调用时，是否**缺少** `max_iterations` 或 `max_execution_time` 参数（或显式设置为 `None`）。
   - 检测 `create_react_agent(...)` 初始化时未配置最大终止步长。
2. **LangGraph 无界图执行**：
   - 检测 `StateGraph.compile()` 时是否缺失 `recursion_limit` 参数声明。
3. **工具互调循环风险 (Circular Tool Invocation)**：
   - 检测同一 Agent 绑定的工具集合中，工具 A 内部重新构建并触发工具 B，且未传递递归深度（`depth`）计数器的反模式。

---

## 4. AgentAuthAuditor（模块代码：`auth` / 别名：`rbac`）—— 知识库占比 13.0%

### 4.1 风险定位与背景
- **OWASP 分类**：OWASP ASI-08 (Missing Authentication & Authorization in Agent Endpoints)
- **CWE 映射**：CWE-862 (Missing Authorization), CWE-863 (Incorrect Authorization)
- **风险危害**：Agent 平台（如 Flowise, Dify, FastGPT 等）在暴露 Webhook、工作流运行端点（`/api/v1/chatflows`, `/agent/run`）或工具注册接口时，若遗漏了身份认证依赖或权限校验拦截器，未授权访客即可随意执行 Agent 工作流甚至上传恶意工具代码。

### 4.2 典型历史案例（源自 AgentRadar 知识库）
- **Flowise Auth Bypass (`CVE-2024-8181`)**：API 路由未正确挂载全局身份认证中间件，攻击者可绕过登录直接调用内部工具。
- **Dify Insecure Permissions & Unauthenticated Workflow Run (`CVE-2025-63387`)**：特定版本的公共 API 路由缺少工作空间维度的鉴权与租户隔离。

### 4.3 核心检测重点与规则
1. **敏感 Agent API 路由识别**：
   - 路径命中规则：
     - 工作流与 Agent 执行端点：`/api/v1/chatflows`, `/agent/execute`, `/api/tools`, `/prompt/run`, `/workflow/start`
     - 工具与环境配置端点：`/api/v1/workspaces`, `/tools/custom`, `/settings/keys`
2. **鉴权依赖与中间件缺失检测**：
   - **FastAPI / Starlette**：
     - 检查路由装饰器（`@app.post(...)`, `@router.get(...)`）函数的入参中是否缺少带有 `Depends(get_current_user)`、`Depends(verify_api_key)` 或 `Security(...)` 的依赖声明。
   - **Flask**：
     - 检查处理敏感 Agent 路由的视图函数是否缺失 `@login_required`、`@jwt_required` 等认证装饰器。
   - **Express / Node.js**：
     - 检查路由挂载链中（如 `router.post('/execute', ...)`）是否缺失 `authenticate`、`verifyToken` 中间件。

---

## 5. 后续开发实施路线与测试验证

### 5.1 模块接入清单与实施文件
| 模块名 | 核心实现文件 | TS 分析器拓展 | 关联测试文件 |
| :--- | :--- | :--- | :--- |
| **`FileWorkspaceAuditor`** | `src/cvemining/scanner/auditors/file_workspace_auditor.py` | `TSCodeAnalyzer.audit_file_workspace()` | `tests/test_file_workspace_auditor.py` |
| **`CredentialLeakAuditor`** | `src/cvemining/scanner/auditors/credential_leak_auditor.py` | `TSCodeAnalyzer.audit_credentials()` | `tests/test_credential_leak_auditor.py` |
| **`RunawayAgentAuditor`** | `src/cvemining/scanner/auditors/runaway_agent_auditor.py` | — | `tests/test_runaway_agent_auditor.py` |
| **`AgentAuthAuditor`** | `src/cvemining/scanner/auditors/agent_auth_auditor.py` | `TSCodeAnalyzer.audit_agent_auth()` | `tests/test_agent_auth_auditor.py` |

### 5.2 统一注册与 CLI 升级
- 在 [`src/cvemining/scanner/auditors/__init__.py`](file:///d:/llm/repo/cvemining/src/cvemining/scanner/auditors/__init__.py) 中注册：
  ```python
  AUDITOR_REGISTRY = {
      "dependency": DependencyAuditor,
      "tool": InsecureToolAuditor,
      "ssrf": SSRFAuditor,
      "sandbox": SandboxAuditor,
      "memory": MemoryStateAuditor,
      "xss": XSSAuditor,
      "file": FileWorkspaceAuditor,
      "path": FileWorkspaceAuditor,
      "secret": CredentialLeakAuditor,
      "leak": CredentialLeakAuditor,
      "loop": RunawayAgentAuditor,
      "dos": RunawayAgentAuditor,
      "auth": AgentAuthAuditor,
      "rbac": AgentAuthAuditor,
  }
  ```
- 更新 `scanner.py` 中的 `auditor_labels` 映射。
- 更新 `cli.py` 的 `--modules` 命令行选项帮助与描述，全面支持十大多维审计器按需组合。

---

## 6. Audit Prompt Pack 误报过滤与信噪比优化设计 (False Positive Handling)

### 6.1 现状机制与问题痛点
- **现状实现**：在 [`ScanReport.export_audit_packs()`](file:///d:/llm/repo/cvemining/src/cvemining/scanner/scanner.py) 中，依赖项仅判断 `reachability.is_reachable`，代码审计项仅判断 `severity in ("CRITICAL", "HIGH")`。
- **问题分析**：
  - 即使 Tier 3 AI 审计已高置信度判定某漏洞为 `FALSE_POSITIVE`（误报）或 `HARDENED`（已加固），当前仍会被打包导出到 `audit_pack.md`。
  - Audit Prompt Pack 的核心目的是作为任务 Prompt 喂给下游的**自主安全 Agent（如 Auto-Pentest / Code Fix Agent）**或安全团队进行深度漏洞利用尝试与代码修复。包含已裁定的误报会导致下游 Agent 进行无谓的重复分析，浪费大量 LLM Token 与审计时间。

### 6.2 目标实施方案

#### 方案规则设计：
1. **默认高信噪比导出 (Smart Filtering)**：
   - 默认仅打包 `llm_verdict` 为 `VULNERABLE` 或尚未进行 AI 审计（`llm_verdict is None`，如开启 `--skip-llm`）的真实漏洞与可达依赖。
   - 自动剔除已被 AI 判定为 `FALSE_POSITIVE` 或 `HARDENED` 的项。
   ```python
   # 导出逻辑优化：
   for m in self.vulnerable_matches:
       if m.reachability and m.reachability.is_reachable:
           if not include_false_positives and m.llm_verdict in ("FALSE_POSITIVE", "HARDENED"):
               continue
           packs.append(...)

   for f in self.findings:
       if f.auditor_name != "DependencyAuditor" and f.severity.upper() in ("CRITICAL", "HIGH"):
           if not include_false_positives and f.llm_verdict in ("FALSE_POSITIVE", "HARDENED"):
               continue
           packs.append(...)
   ```

2. **支持人工复核开关 (`--include-false-positives`)**：
   - CLI 增加 `--include-false-positives` 选项。
   - 当安全分析师需要专门复核 AI 的裁决时，可带上此参数强制导出全量项。

3. **Markdown 抬头注入 AI 裁决与 RAG 前例**：
   - 在生成的 Markdown Prompt 中显式呈现 `AI Verdict: 🔴 VULNERABLE` 或 `AI Verdict: 🟢 FALSE_POSITIVE` 及其推理假设 `llm_analysis`，当下游 Agent 接手时可直接基于已有结论做更高级的判定。
