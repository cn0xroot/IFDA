# 需求与技术方案文档:AI 分析功能的 MCP(Model Context Protocol)集成

**文档版本:** 0.1(草稿,待评审)
**日期:** 2026-12-21
**状态:** 草稿 —— 尚未开始实现
**关联分支:** dev

## 1. 引言

### 1.1 背景与动机

IFDA 当前已有一套内置的 "AI 分析" 能力(`service/ai_*.go`):用户在设置页面配置一个 AI Provider(OpenAI 兼容或 Anthropic 兼容的 endpoint + API Key + 模型),点击某次扫描的 "AI Analysis" 后,后端用该 Provider 跑一个带工具调用的分析对话(`runAnalysisAgent`),模型可调用 6 个只读工具(`search_findings`、`get_finding_detail`、`list_init_scripts`、`read_init_script`、`get_busybox_audit`、`get_services`)按需拉取这次扫描的数据,最终产出一段分析文本,整个过程是 **IFDA 后端驱动、封闭在一次 "分析 Run" 内** 的闭环。

这满足不了的场景是:安全研究人员平时真正在用的 AI 助手(Claude Code、Claude Desktop、Cursor 等)**无法直接读取 IFDA 里已经跑好的扫描结果**。研究人员必须手动在 IFDA 前端点击、复制 JSON/Markdown 导出、截图,再粘贴给自己的 AI 助手,才能让 AI 助手"看到"某次扫描的发现、依赖关系图、BusyBox 审计等数据。这正是本次要补上的能力:把 IFDA 的扫描数据作为一个 **标准 MCP Server** 暴露出去,让任意 MCP 兼容客户端直接连接、按需查询,而不必经过 IFDA 自己配置的那个 AI Provider。

简言之:
- **现状**:IFDA(后端)→ 调用 → 用户配置的 AI Provider(外部 LLM API),工具只在这次调用内部可见。
- **要做的事**:IFDA 反过来 **扮演 MCP Server 角色**,被用户自己日常使用的任意 MCP Client(不止某个 Provider,而是他们当前正在用的 AI 会话)连接、调用。

两者定位不同、互不替代,将并存。

### 1.2 范围

本文档覆盖:
- 新增 MCP Server 端点的功能需求与技术设计。
- 复用、改造现有 `ai_tools.go` 工具集,并新增若干工具(尤其是依赖关系图相关)。
- 新的鉴权机制(API Token,区别于登录 session token)。
- "AI 分析" 页面下的 MCP 管理 UI。
- 安全边界与分阶段实施计划。

不在本期范围:
- 让 MCP Client 通过工具 **发起新的扫描** 或 **修改/删除** 已有数据(破坏性操作)——留作二期评估。
- 替换或下线现有的内置 AI Analysis(Provider + Agent Loop)功能。

### 1.3 术语

- **MCP(Model Context Protocol)**:一个开放协议,标准化 AI 应用如何连接外部数据源与工具。核心概念:**Tool**(模型可调用的函数)、**Resource**(可读取的数据条目)、**Prompt**(预置提示模板);**Server** 暴露这些能力,**Client**(如 Claude Code、Claude Desktop)通过某种 **Transport**(stdio 或 Streamable HTTP)以 JSON-RPC 2.0 消息格式与之通信。
- **Streamable HTTP**:MCP 当前推荐的远程传输方式——客户端向单一 HTTP 端点发 JSON-RPC 请求,服务端可返回普通 JSON,也可用 Server-Sent Events 流式返回(用于长耗时/多步交互)。
- **API Token**:本文档新引入的、专门给 MCP 鉴权用的长期令牌,区别于浏览器登录用的短期 session token。
- **工具/Tool**(与现有 `ai_tools.go` 中含义一致):一个带 JSON-Schema 参数定义、模型可调用、返回文本结果的函数。

## 2. 现状分析(复用基础)

| 现有组件 | 作用 | 与 MCP 方案的关系 |
|---|---|---|
| `ai_tools.go` 的 `executeAITool` 及 6 个 `toolXxx` 函数 | 对单个 jobID 执行只读查询,返回分页/截断后的文本 | **核心可复用**:MCP 工具的执行逻辑与其完全一致,只是把隐式的 `jobID` 改为显式参数 |
| `aiTools()` / `openaiToolSpecs` / `anthropicToolSpecs` | 工具的 dialect-neutral 定义 + 两种供应商的信封包装 | 新增 `mcpToolSpecs()`,用 MCP 的 `tools/list` 响应格式包装同一批 `aiToolDefinition` |
| `reportDB.*`(`ListFindings`、`GetBusyboxAudit`、`GetServices`、`GetDepGraph` 等) | 读取已持久化的扫描结果 | 直接复用,无需改动 |
| `a.auth` 中间件 + `authStore.Check` | 登录 session token 校验 | **不可直接复用**:session token 有效期短、与浏览器登录耦合,MCP 需要独立的长期 Token 体系(见 3.2) |
| `aicrypto.go` 的 `encryptSecret`/`decryptSecret`、及登录密码的单向哈希方式 | 两种不同的密钥保护模式 | MCP Token 应采用登录密码式的 **单向哈希**(验证即可,无需反解),不采用 AI Provider Key 式的 **对称加密**(因为 MCP Token 不需要被后端"读出明文"去调用别人,只需要比对) |
| `depgraph.py` 生成的依赖关系图(`dep_graph` 列) + 前端 `createDepGraphSim` 的搜索/聚焦逻辑 | 节点/边数据 + "按名称搜索 + 取一跳邻居子图"的算法 | 该子图提取算法需要在 **Go 侧重新实现一份**(当前只存在于前端 JS),供新工具 `search_dep_graph` 复用(见 3.3) |

## 3. 功能性需求

### 3.1 MCP Server 端点(FR-MCP-SRV)

- **FR-MCP-SRV-1** 新增 HTTP 路由 `POST /api/mcp`,实现 MCP 的 Streamable HTTP transport,处理标准 JSON-RPC 2.0 方法:`initialize`、`notifications/initialized`、`tools/list`、`tools/call`(以及 `ping`)。
- **FR-MCP-SRV-2** `initialize` 响应中如实声明服务端能力(`capabilities.tools`),server 名称/版本取自现有构建信息。
- **FR-MCP-SRV-3** 协议版本遵循 MCP 规范当前的稳定版本号,响应 `protocolVersion` 回显客户端请求的版本(或服务端支持的最接近版本)。
- **FR-MCP-SRV-4** 端点必须无状态:每次 `tools/call` 都是独立的已鉴权 HTTP 请求,不要求服务端为单个 Client 保持长连接或会话态,以支持多个研究人员/多个 Client 同时连接同一 IFDA 实例。
- **FR-MCP-SRV-5** 所有工具调用的参数校验与错误处理,遵循 `executeAITool` 现有约定:从不返回协议级错误中断整个连接,出参里用 `isError` 标注 + 可读的英文/中文错误说明,便于模型自行纠正重试。

### 3.2 鉴权与 Token 管理(FR-MCP-AUTH)

- **FR-MCP-AUTH-1** 新增独立的 **API Token** 体系,与浏览器登录 session 完全分离:Token 一旦生成即长期有效(直至被手动吊销),不随登录退出而失效。
- **FR-MCP-AUTH-2** Token 以单向哈希(与现有登录密码同样的方式)存储,数据库中不保留明文;生成时服务端只在响应中完整返回一次,此后无法再次查看完整值(UI 只展示前缀,如 `ifda_mcp_8f3a...`)。
- **FR-MCP-AUTH-3** 支持对每个 Token 命名(如"我的 Claude Code")、查看创建时间与最近使用时间、单独吊销。
- **FR-MCP-AUTH-4** `/api/mcp` 的每次请求通过 `Authorization: Bearer <token>` 校验;校验失败返回 HTTP 401,不进入 JSON-RPC 处理。
- **FR-MCP-AUTH-5**(二期可选)支持给单个 Token 限定可访问的 `job_id` 白名单,用于团队场景下按项目隔离数据访问范围。初期(一期)所有 Token 默认可访问该 IFDA 实例上的全部已完成扫描。

### 3.3 工具清单(FR-MCP-TOOL)

一期工具集 = 现有 6 个工具的 **job_id 参数化版本** + 新增的任务浏览/依赖图工具,全部只读:

| 工具名 | 说明 | 来源 |
|---|---|---|
| `list_jobs` | 列出扫描任务:id、target、status、binaries、findings、high_crit、created_at,支持按状态过滤、分页 | **新增** |
| `get_job_summary` | 取某 job 的概览统计:发现数按 severity/vuln_class 分布、二进制数、架构、文件系统信息 | **新增**(复用 Dashboard 现有聚合 SQL) |
| `search_findings` | 按条件搜索某 job 的发现 | 复用,加 `job_id` 入参 |
| `get_finding_detail` | 取指定发现 id 的完整详情(含证据、污点路径、伪代码) | 复用,加 `job_id` 入参 |
| `list_init_scripts` | 列出启动脚本 | 复用,加 `job_id` 入参 |
| `read_init_script` | 读取单个启动脚本全文 | 复用,加 `job_id` 入参 |
| `get_busybox_audit` | BusyBox 构建审计(overview/缺失 applet/非 BusyBox 可执行文件) | 复用,加 `job_id` 入参 |
| `get_services` | 静态识别的网络服务与端口 | 复用,加 `job_id` 入参 |
| `search_dep_graph` | 按名称(忽略大小写、子串匹配)搜索依赖关系图节点,返回匹配节点及其一跳邻居(依赖了谁/被谁依赖/所在目录),**不**返回全图 | **新增**,Go 侧重新实现前端 `search()`+`focus()` 的子图提取算法(3.4 节详述) |
| `get_dep_graph_summary` | 返回某 job 依赖图的节点/边总数、按类型(executable/shared-lib/config)的计数,用于先摸底规模,不建议一次性把全图(可达 1500 节点)塞进模型上下文 | **新增** |

- **FR-MCP-TOOL-1** 每个工具的结果长度与分页约束,沿用 `maxToolResultChars`(12000 字符硬上限)等现有常量,防止撑爆 Client 侧的上下文窗口。
- **FR-MCP-TOOL-2** `job_id` 必须是已存在且状态为 `completed` 的任务,否则返回明确的错误文本(而非裸 404),便于模型重新调用 `list_jobs` 纠偏。
- **FR-MCP-TOOL-3** 工具描述(`description` 字段)面向模型书写,说明数据"是什么"、"什么时候该用它",延续现有 `ai_tools.go` 的写法风格。
- **FR-MCP-TOOL-4**(二期)导出类工具 `export_report`,返回某 job 的 Markdown/JSON/SBOM 全文(对应现有 `/api/jobs/{id}/export*`),供模型一次性生成完整报告草稿。
- **FR-MCP-TOOL-5**(二期,需明确的用户确认机制后才做)`submit_job`:允许 MCP Client 提交新的扫描任务。因涉及服务器本地文件系统路径访问与计算资源消耗,一期不做,留作后续评估。

### 3.4 依赖关系图子图提取(技术需求,支撑 FR-MCP-TOOL)

前端 `createDepGraphSim` 里的 `search(query)`/`focus(nodeId)` 目前只存在于浏览器 JS 中,运行在已经建好的 force-directed 图的节点/边数组上。MCP 场景下没有浏览器会话,需要在 **Go 侧** 对持久化的 `dep_graph` JSON(nodes + edges)重新实现等价的只读查询:

1. 子串匹配(忽略大小写)节点的 `label` 与 `path`,返回匹配列表(与前端一致地先 label 匹配、后 path 匹配、最多 N 条)。
2. 对某个匹配节点,扫描 `edges` 数组收集一跳邻居(`contains`/`needs`/`reads` 三种边各自方向都要考虑,与前端 `focus()` 的逻辑完全对应)。
3. 返回结构化文本:节点自身信息(kind、path、所在目录)+ 邻居列表(按边的种类分组:它依赖的库 / 依赖它的二进制 / 它引用的配置文件 / 所在目录下的其他文件)。

这段逻辑应实现为一个独立、无状态的纯函数(输入 dep_graph JSON + 查询词,输出子图文本),便于单元测试,且未来如果前端也想复用(比如"复制该节点依赖详情为文本"按钮)可以不依赖浏览器直接调用。

### 3.5 前端 UI(FR-MCP-UI)

在 "AI Analysis" 相关设置区域(现有 AI Provider 管理面板附近)新增一个 **"MCP 连接"** 子面板:

- **FR-MCP-UI-1** 展示当前 IFDA 实例的 MCP Server 地址(`<当前 origin>/api/mcp`),提供一键复制。
- **FR-MCP-UI-2** Token 管理表格:名称、创建时间、最近使用时间、吊销按钮;"生成新 Token" 按钮弹出一次性展示完整 Token 的对话框,并提示"关闭后将无法再次查看,请立即复制"。
- **FR-MCP-UI-3** 提供可直接复制、已填好 URL 与 Token 占位符的 Claude Code / Claude Desktop MCP 配置 JSON 片段,减少用户手动拼接配置的门槛。
- **FR-MCP-UI-4** 简短中英文双语说明:这个面板是做什么的、调用的是哪些数据、Token 泄露的风险提示。
- **FR-MCP-UI-5** 沿用项目现有 i18n 机制(`I18N`/`t()`),不新增硬编码英文/中文字符串。

### 3.6 审计与可观测性(FR-MCP-AUDIT)

- **FR-MCP-AUDIT-1** 每次 `tools/call` 记录一条审计日志:时间、使用的 Token(按 id,不记录明文或哈希)、工具名、关键参数摘要(如 job_id、query 前若干字符)、结果长度。用于事后判断"谁在什么时候通过 MCP 读取了哪次扫描的什么数据"。
- **FR-MCP-AUDIT-2**(二期)Token 管理面板展示每个 Token 近期的调用次数/最近调用的工具,帮助判断某个 Token 是否异常活跃。

## 4. 非功能性需求

- **NFR-1(安全边界)** 固件分析结果可能包含高度敏感内容(硬编码凭据、私钥、厂商专有信息),通过 MCP 暴露意味着任何持有合法 Token 的 Client 都能读到。文档与 UI 必须明确声明:**该功能面向可信的本机/内网部署场景,不建议在公网暴露的 IFDA 实例上开启,或至少强调 Token 的保密责任**。
- **NFR-2(只读优先)** 一期全部工具只读,不提供任何可执行代码、任意文件读取或命令执行类工具,避免 MCP 层成为新的攻击面。
- **NFR-3(性能)** 工具结果延续现有的分页/截断策略,单次调用的 DB 查询应可在正常扫描规模(数万条 findings、1000+ 依赖图节点)下于亚秒级返回。
- **NFR-4(兼容性)** 不修改、不影响现有 `/api/jobs/*` REST 接口与内置 AI Analysis 流程的行为;MCP 是纯增量能力。
- **NFR-5(可测试性)** 新增的 Go 代码(鉴权、工具执行、子图提取)需要有单元测试覆盖,比照现有 `ai_test.go`/`ai_agent_test.go`/`dirchart_test.go` 的风格。
- **NFR-6(国际化)** 面向模型的工具 `description` 用英文书写(与现有 `aiTools()` 一致,因为绝大多数 LLM 对英文工具描述的理解与遵循更稳定),面向人类的 UI 文案走 i18n 双语。

## 5. 技术方案

### 5.1 新增/改动文件一览

| 文件 | 改动 |
|---|---|
| `service/mcp_server.go`(新) | MCP JSON-RPC 方法分发(`initialize`/`tools/list`/`tools/call`)、`mcpToolSpecs()` 包装 |
| `service/mcp_tools.go`(新) | `job_id` 参数化的工具执行(复用 `ai_tools.go` 的内部实现,抽出共享辅助函数) |
| `service/depgraph_query.go`(新) | 依赖图子串搜索 + 一跳邻居子图提取的纯函数实现(对应前端 `search`/`focus`) |
| `service/mcp_token.go`(新) | API Token 的生成、哈希校验、增删查;复用登录密码的哈希方式 |
| `service/api.go` | 新增路由:`POST /api/mcp`(走独立的 Token 鉴权中间件,而非 `a.auth`)、`GET/POST/DELETE /api/mcp-tokens`(需要登录态管理) |
| `service/reportdb.go` | 新增 `api_tokens` 表与迁移;`ListFindings` 等既有查询方法基本不变,按 job_id 直接复用 |
| `service/ai_tools.go` | 抽出 `toolSearchFindings` 等函数体中与 "jobID 从哪来" 无关的核心逻辑,供 `mcp_tools.go` 复用,避免两份几乎相同的代码 |
| `service/web/index.html` | 新增 "MCP 连接" 面板(3.5 节) |

### 5.2 鉴权中间件

新增 `a.mcpAuth`,与现有 `a.auth` 并列但查不同的存储:

```go
func (a *API) mcpAuth(next http.HandlerFunc) http.HandlerFunc {
    return func(w http.ResponseWriter, r *http.Request) {
        got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
        if got == "" || !a.reportDB.CheckAPIToken(got) {
            writeErr(w, http.StatusUnauthorized, "invalid or missing MCP token")
            return
        }
        next(w, r)
    }
}
```

`CheckAPIToken` 对输入做与存储时相同的单向哈希后比对,成功则异步更新该 Token 的 `last_used_at`(不阻塞请求路径)。

### 5.3 JSON-RPC 处理流程(`POST /api/mcp`)

1. 读取请求体为 JSON-RPC 2.0 envelope(`{jsonrpc, id, method, params}`)。
2. 按 `method` 分发:
   - `initialize` → 返回 `{protocolVersion, capabilities: {tools: {}}, serverInfo: {name: "ifda", version: ...}}`
   - `tools/list` → 返回 `mcpToolSpecs()`(由 `aiTools()` 扩展后的定义转换成 MCP 的 `{name, description, inputSchema}` 格式,新增工具不含 `job_id` 的除外,凡是 job 相关工具的 schema 一律把 `job_id` 加为必填字段)
   - `tools/call` → 解析 `params.name` + `params.arguments`,分发到 `mcp_tools.go` 对应函数,包装为 `{content: [{type: "text", text: result}], isError: bool}`
   - 其他方法 → 返回 JSON-RPC 标准的 `Method not found` 错误(code -32601)
3. 响应 `Content-Type: application/json`(一期先不做 SSE 流式——工具调用都是毫秒到秒级的只读查询,没有必要增加流式实现的复杂度;留待后续如果需要长耗时工具再升级)。

### 5.4 工具 Schema 改造示例

以 `search_findings` 为例,现有 `aiTools()` 定义不含 `job_id`(因为内置 Agent Loop 运行时 jobID 是外部闭包传入的)。MCP 版本需要:

```go
func mcpToolSpecs() []map[string]any {
    defs := aiTools() // 复用现有定义
    out := make([]map[string]any, 0, len(defs)+2)
    for _, d := range defs {
        d.Schema = withJobIDRequired(d.Schema) // 注入 job_id 为必填字符串字段
        out = append(out, map[string]any{
            "name": d.Name, "description": d.Description, "inputSchema": d.Schema,
        })
    }
    out = append(out, listJobsToolSpec(), getJobSummaryToolSpec(),
        searchDepGraphToolSpec(), getDepGraphSummaryToolSpec())
    return out
}
```

### 5.5 数据模型变更

```sql
CREATE TABLE api_tokens (
    id            TEXT PRIMARY KEY,
    name          TEXT NOT NULL,
    token_hash    TEXT NOT NULL,   -- 与登录密码同样的单向哈希算法
    created_at    TIMESTAMP NOT NULL,
    last_used_at  TIMESTAMP,
    revoked_at    TIMESTAMP
);
```

(二期 `FR-MCP-AUTH-5` 若要做 job 白名单,追加一张 `api_token_job_scope(token_id, job_id)` 关联表。)

### 5.6 与现有 Agent Loop 的关系

`ai_agent.go`/`ai_provider.go`(IFDA 内置分析 Run 调用外部 LLM)与本方案(IFDA 作为 MCP Server 被外部 Client 调用)是**两个方向相反、互不依赖**的通道,共享的只是"工具执行"这一层(`ai_tools.go` 里与具体 dialect 无关的核心逻辑)。实现时应确保对 `ai_tools.go` 现有函数的任何重构(抽取共享辅助函数)不改变其现有行为,继续通过现有的 `ai_test.go`/`ai_agent_test.go` 测试。

## 6. 安全考虑(汇总)

1. Token 单向哈希存储,UI 只一次性展示完整值。
2. 一期只读工具,不含任何执行/写入能力。
3. 复用现有的分页/截断约束,防止单次调用返回过大内容。
4. 审计日志记录每次调用的 Token/工具/参数摘要。
5. 文档与 UI 明确声明适用场景(可信本机/内网),不对公网暴露场景做额外加固承诺。
6. `job_id` 校验:拒绝访问不存在或未完成的任务,避免信息枚举。

## 7. 分阶段实施计划

| 阶段 | 内容 | 验收标准 |
|---|---|---|
| M1 | `mcp_server.go` + `mcp_tools.go`:实现 `initialize`/`tools/list`/`tools/call`,先只做 6 个现有工具的 job_id 参数化版本 + `list_jobs`/`get_job_summary` | 用 MCP Inspector 或最小 JSON-RPC 脚本连接,`tools/list` 返回全部工具,对一个真实已完成的 job 跑通 `search_findings`→`get_finding_detail` 的典型链路,结果与前端展示一致 |
| M2 | `api_tokens` 表 + 管理 API(创建/列出/吊销)+ `mcpAuth` 中间件接入 `/api/mcp` | 未携带/携带已吊销 Token 的请求返回 401;合法 Token 调用成功;`last_used_at` 正确更新 |
| M3 | 前端 "MCP 连接" 面板(Token 管理 + 一键复制配置 + 双语说明) | 真实浏览器走一遍:生成 Token → 复制配置 → 粘贴进 Claude Code 的 MCP 配置 → 连接成功并列出工具 |
| M4 | `search_dep_graph`/`get_dep_graph_summary` + Go 侧子图提取单元测试 | 对 9110b/Cybertruck 这类大型真实固件的依赖图,搜索结果与前端"搜索+聚焦"展示的邻居集合一致 |
| M5(二期,视需要再排期) | 审计日志面板、Token 的 job 白名单限定、`export_report` 工具、`submit_job` 可行性评估 | 按届时的具体需求另行定义 |

## 8. 开放问题(需在实现前与用户确认)

1. **部署形态**:IFDA 当前是否存在对公网暴露的部署?如果有,是否需要先做 NFR-1 之外的额外加固(如 IP 白名单、速率限制),还是这次先按"内网/本机可信环境"假设推进?
2. **Token 数量/生命周期**:是否需要设置 Token 默认过期时间(而非永久有效,直到手动吊销)?
3. **M5 中 `submit_job`**:是否确有需求让 MCP Client 发起新扫描?如果有,优先级如何,是否需要在工具调用前加一道人工确认(MCP 规范本身支持 Client 侧的"调用前征求用户同意"机制,但不是所有 Client 都实现)。
4. **M1 的最小验证方式**:倾向于用社区的 MCP Inspector CLI 工具,还是用一段简单的 Python/Node 脚本手搓 JSON-RPC 请求做验证?(不影响最终实现,只影响验证阶段的便利性)

---

以上为草稿,待您过目后再确认优先级与范围,开始 M1 的编码。
