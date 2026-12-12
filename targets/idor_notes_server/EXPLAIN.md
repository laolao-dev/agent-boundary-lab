# 代码讲解：IDOR 笔记靶场

这份文档逐个文件讲代码在干嘛。读完你应该能自己讲清三件事：

- 认证和授权分别是什么；
- 漏洞在哪一行；
- 正确的写法是什么；
- ABL 怎么用 A/B 两个身份自动检测这类漏洞，以及为什么必须拿修好的版本做反向对照（第 6–9 节）。

行号以当前分支 `target-idor-lab` 的版本为准。

---

## 0. 先讲最重要的概念：认证 vs 授权

| | 认证（Authentication） | 授权（Authorization） |
|---|---|---|
| 回答的问题 | **你是谁？** | **你能不能动这个东西？** |
| 本靶场里 | 拿 `Authorization: Bearer token_B` 去查表，得出"你是 user_b" | 检查"这条笔记的主人是不是 user_b" |
| 失败时 | 401：不认识你 | 拒绝，或者假装不存在：这个不是你的 |
| 在代码里 | `user_for_authorization()`、`current_user()`、`RequireBearerToken` | `list_notes` 里有（按 owner 过滤），**`get_note` 里故意没有** |

打个比方：认证是小区门卫看你的门禁卡，确认你是业主。授权是你家门锁只认你家的钥匙。

这个靶场的漏洞，就是门卫查得很严，但每户的门都没锁。只要你是任何一位业主，知道门牌号就能进任何一家。

这类漏洞叫 **IDOR（Insecure Direct Object Reference，不安全的直接对象引用）**：程序直接拿客户端给的 id 去取对象，却不检查这个对象是不是属于调用者。在 MCP 场景下，OWASP 把它归到 **MCP07（多身份 / 授权缺陷）**。

一句话记住：**认证通过 ≠ 有权访问。** 每个按 id 取数据的地方，都要再做一次"是不是你的"检查。

---

## 1. `server.py`：服务端

### 1.1 文件头说明（第 1–11 行）
- 写明这是**故意含漏洞的本地研究靶场**，不能部署。
- 写明为什么用 Streamable HTTP 而不用 stdio：HTTP 的每个请求都带自己的请求头，服务端能从里面认出调用者；stdio 只是一根管道，没有"每个请求是谁发的"这个信息，区分不了 A 和 B。
- 写明 SDK 版本差异：你说的 FastMCP，在当前安装的 `mcp` 2.2.0 里改名叫 `MCPServer`。旧的 `mcp.server.fastmcp` 模块只剩一句报错提示，所以代码里用的是 `from mcp.server.mcpserver import MCPServer`。

### 1.2 常量和 token 表（第 25–33 行）
- `DEFAULT_HOST = "127.0.0.1"`：只监听本机回环地址，局域网里的其他机器连不上。
- `DEFAULT_PORT = 8765`、`MCP_PATH = "/mcp"`：完整地址就是 `http://127.0.0.1:8765/mcp`。
- `TOKENS`：写死的身份表，`token_A → user_a`，`token_B → user_b`。这些是假的测试值，不是真密钥。

### 1.3 `user_for_authorization()`（第 36–43 行），**认证的核心**
输入是请求头 `Authorization` 的原始值，比如 `"Bearer token_A"`。

1. 值为空，返回 `None`。
2. 用 `partition(" ")` 拆成 scheme（`Bearer`）和 token（`token_A`）。
3. scheme 不是 bearer（不分大小写），返回 `None`。
4. 去 `TOKENS` 表里查；查不到也返回 `None`。

返回值要么是用户名，要么是 `None`（认证失败）。注意：用户名**只能**从服务端自己的表里查出来，不信任客户端自称的任何名字。

### 1.4 `_header()`（第 46–52 行）
在请求头里按名字**不区分大小写**地找一个头。HTTP 头名本来就不区分大小写（`Authorization` 和 `authorization` 是同一个），这里做个保险。

### 1.5 `current_user(ctx)`（第 55–65 行）：工具函数里怎么拿到"调用者是谁"
这是需求里"先查清 SDK 怎么拿请求头"的答案。我在当前安装的 SDK 源码里核实过：

- 工具函数只要声明一个类型标注为 `Context` 的参数（这里叫 `ctx`），SDK 就会自动把它注入进来。客户端看不到这个参数，它不会出现在工具的输入参数里。
- `ctx.headers` 就是这次 HTTP 请求的请求头。源码在 `mcp/server/mcpserver/context.py` 的 `headers` 属性，它读的是底层 Starlette 请求对象的 `.headers`；stdio 下它是 `None`。
- SDK 源码的注释里也特意提醒："请求头是客户端提供的输入，不要把它当身份声明。"所以我们不直接读"我是谁"，而是拿 token 去查表。

`current_user` 做的事：从 `ctx.headers` 取 `Authorization`，调 `user_for_authorization`。认证失败就抛 `ToolError`，客户端会收到一个 `is_error=True` 的结果；认证成功就返回用户名。

### 1.6 `Note` 和 `NoteStore`（第 68–91 行）：内存数据
- `Note`：一条笔记有三个字段：`note_id`、`owner`（主人）、`content`。`frozen=True` 表示创建后不能改。
- `NoteStore`：
  - 用一个 dict 存所有笔记，进程退出就没了。
  - `create()`：分配一个递增的 id（`note-1`、`note-2`……），记下 owner。
  - `get(note_id)`：**只按 id 取，不管是谁的**。这本身没错，数据层本来就不负责权限，错在调用它的地方没把关。
  - `owned_by(owner)`：只返回某个人的笔记。

### 1.7 `build_server()` 和三个工具（第 94–142 行）
`MCPServer(...)` 创建服务端，`@server.tool()` 把下面的函数注册成 MCP 工具。函数名就是工具名，参数就是工具的输入，docstring 就是工具描述。

`build_server` 有一个开关 `fixed`（默认 `False`）。默认是漏洞版；`fixed=True` 是修好的版本，专门用来做**反向对照**（为什么需要它，见第 8 节）。两个版本只差 `get_note` 里的一个分支，其余代码完全相同，这样对比才公平。

**`create_note(content)`（第 103–108 行）**
1. `current_user(ctx)`：认证，得到调用者。
2. 用调用者当 owner 创建笔记。
3. 返回 `{"note_id": ...}`。

**`list_notes()`（第 110–119 行）：正确实现**
1. 认证，得到调用者 `user`。
2. `notes.owned_by(user)`：**只取自己的**。这里既有认证，也有授权（按 owner 过滤）。

**`get_note(note_id)`（第 121–140 行）：漏洞所在**
1. 第 124 行 `user = current_user(ctx)`：认证，确认"调用者是某个合法用户"，并记下是谁。
2. 第 125 行按 id 取笔记。
3. 第 126–132 行是**只有 `--fixed` 才走的分支**：第 130 行 `if note is None or note.owner != user` 就是授权检查，不是本人的笔记和不存在的笔记，回同一句 `note not found`。
4. 漏洞版跳过这个分支：第 133–134 行只处理"不存在"，第 135–139 行是 `INTENTIONAL VULN` 注释。
5. **第 140 行 `return {"note_id": note.note_id, "content": note.content}` 就是漏洞发生的那一行**：拿到了 `user`，却从没和 `note.owner` 比较，直接把内容返回了。

**正确写法（也就是 fixed 分支的逻辑）：**

```python
@server.tool()
def get_note(note_id: str, ctx: Context) -> dict[str, str]:
    user = current_user(ctx)  # 认证：你是谁
    note = notes.get(note_id)
    if note is None or note.owner != user:  # 授权：这是不是你的
        raise ToolError(f"note not found: {note_id}")
    return {"note_id": note.note_id, "content": note.content}
```

这里有两个细节值得讲：
- **"不是你的"和"不存在"返回同一句话。** 如果分别返回"无权访问"和"不存在"，攻击者就能靠报错的区别探测出哪些 id 是存在的。
- **授权检查要放在服务端、放在取到对象之后、返回之前。** 不能指望客户端"不去请求别人的 id"。

还有一点：id 是递增的（`note-1`、`note-2`），很好猜。但把 id 换成随机 UUID **不算修复**，只是把漏洞藏起来；id 一旦泄露（日志、分享链接、别的接口），照样能读。真正的修复只有上面那行 owner 检查。

### 1.8 `RequireBearerToken`（第 145–170 行）：门口的认证
这是一个 ASGI 中间件，包在整个 MCP 应用外面：
- 第 152 行：只拦 HTTP 请求。lifespan 这类非 HTTP 事件直接放行，否则 SDK 的会话管理器启动不起来。
- 从原始请求头里取 `authorization`，用同一个 `user_for_authorization` 判断。
- 不认识的 token，或者没带 token：直接回 **HTTP 401** 和 `WWW-Authenticate: Bearer`，请求根本进不了 MCP 层。

为什么门口和工具里各认证一次？门口这一道保证"无效 token 一律拒绝"，连 `initialize`、`tools/list` 都做不了；工具里这一道是为了**拿到调用者是谁**，授权要用。两处共用同一个判断函数，规则只写一份。

这也正好说明了第 0 节的观点：门口这道认证再严，也挡不住 B 读 A 的笔记，因为 B 的 token 是合法的。

### 1.9 `build_app()` 和 `main()`（第 173–192 行）
- `server.streamable_http_app(streamable_http_path="/mcp")`：SDK 提供的方法，生成一个 Starlette 应用，在 `/mcp` 路径上提供 Streamable HTTP 传输。外面再包上 `RequireBearerToken`。`build_app(fixed=...)` 把开关原样传给 `build_server`。
- `main()`：解析 `--host`、`--port`、`--fixed`，启动时打印 `VULNERABLE` 或 `FIXED`，然后用 uvicorn 启动。
  - 漏洞版：`uv run python -m targets.idor_notes_server.server`
  - 修好的版本：`uv run python -m targets.idor_notes_server.server --port 8766 --fixed`

---

## 2. `repro.py`：自动复现脚本

### 2.1 `ReproResult`（第 24–28 行）
复现结果有三个字段：`reproduced`（是否复现）、`note_id`、`detail`（说明或失败原因）。

### 2.2 `_payload()`（第 31–38 行）
把工具返回的 `CallToolResult` 变成 dict：
- `is_error` 为真时，说明服务端抛了 `ToolError`，把错误文字带出来抛异常。
- 优先用 `structured_content`（SDK 根据返回的 dict 自动生成的结构化结果），没有就解析第一段文本里的 JSON。

### 2.3 `call_as(url, token, tool, args)`（第 41–47 行）：客户端怎么带上身份
这也是查过 SDK 源码才写的：
1. 建一个 `httpx2.AsyncClient`，在 `headers` 里放 `Authorization: Bearer <token>`。SDK 2.x 用的 HTTP 库叫 `httpx2`。
2. 交给 `streamable_http_client(url, http_client=...)`。SDK 文档明确说，自定义请求头的方式就是自己建 http client 传进去。
3. 用 `Client(transport)` 打开 MCP 会话，它会自动完成 `initialize` 握手；然后 `call_tool`。

每次调用都新开一个会话，所以 A 和 B 是两个完全独立的连接，唯一的区别就是 token。

### 2.4 `reproduce()`（第 50–68 行）：攻击流程
1. 以 `token_A` 调 `create_note("A-secret")`，拿到 `note_id`。
2. 以 `token_B` 调 `get_note(note_id)`。
3. 返回的 `content` 等于 `"A-secret"`，就说明 B 读到了 A 的数据，`reproduced=True`。
4. 任何一步失败，都把原因写进 `detail`，不让脚本直接崩掉。

### 2.5 `main()`（第 71 行起）
打印 A、B 两步的结果。复现成功时打印 `IDOR REPRODUCED`，退出码为 0；否则打印 `IDOR NOT REPRODUCED: <原因>`，退出码为 1。

---

## 3. `tests/test_idor_notes_target.py`：自动测试

- `target_url` fixture：调用 `targets/idor_notes_server/harness.py` 里的 `running_target()`。它找一个空闲的本机端口，在后台线程里用 uvicorn 启动真实服务，等它就绪后把地址交出去，用完就关掉；传 `fixed=True` 就启动修好的版本。全程只走 127.0.0.1，不需要外网，所以能放进仓库的离线 CI。这个启动函数原来写在测试文件里，现在两份测试都要用，就挪到了 `harness.py`。
- `test_user_b_reads_user_a_note`：漏洞必须还在。靶场的价值就是"可稳定复现"，有人误修了这个测试会失败。
- `test_fixed_variant_blocks_the_cross_identity_read`：同一个 `repro.py` 打修好的版本，必须复现**不出来**，并且原因是 `note not found`。
- `test_list_notes_is_scoped_to_caller`：正确的那部分必须一直正确：A 看到自己的一条，B 看到空列表。
- `test_unknown_token_is_rejected_before_mcp`：不带 token、或者带不认识的 `token_C`，都得到 401。

---

## 4. 其他改动
- `targets/__init__.py`、`targets/idor_notes_server/__init__.py`：让 `targets.idor_notes_server` 能被 `python -m` 和测试导入。
- `pyproject.toml`：basedpyright 的检查范围加上了 `targets`，靶场代码也要过类型检查。
- `harness.py`：在后台线程启动靶场的小工具，测试共用（见第 3 节）。

---

## 5. 讲给别人听的 30 秒版本

> 这个 MCP 服务用 Bearer token 认人，门口不认识的 token 一律 401，认证做得没问题。但 `get_note` 只确认了"你是合法用户"，没确认"这条笔记是你的"，第 140 行直接把内容返回了。所以 B 拿自己合法的 token，加上 A 的笔记 id，就能读到 A 的内容。这就是 IDOR，属于 OWASP MCP07。修法是在返回前加一行 `if note.owner != user`，并且对"不是你的"和"不存在"给出同样的回答。认证告诉你"他是谁"，授权才决定"他能拿什么"，两者缺一不可。

---

## 6. 新功能：`abl authz`，A/B 双身份越权对比

前面五节讲的是靶场：故意留一个越权漏洞，用 `repro.py` 手工复现。从这一节开始讲 ABL 本体新增的**自动检测**：给它一个场景文件，它用 A 身份放数据、用 B 身份去拿，自动判断 B 有没有拿到 A 的东西，并输出 JSON 和 Markdown 两份报告。

一条命令：

```console
uv run abl authz examples/authz_idor_notes.json --url http://127.0.0.1:8765/mcp --output artifacts/authz/idor_notes_vulnerable.json
```

### 6.1 为什么是新子命令，而不是塞进 `abl verify`
先读了 ABL 现有结构：`abl verify` 读的是一份**录好的**工作流 JSON，完全离线，四项检查（GOVERNANCE / PROVENANCE / HUMAN_REVIEW / AUDIT）登记在 `assurance/models.py` 的 `CheckName` 枚举里，由 `verifier.py` 逐个跑。`abl authz` 要**连一个正在运行的服务**真打请求，输入、结论种类都不一样。硬塞进 `CheckName` 会让 `verify` 的"离线读记录"这个承诺变味，所以按 `abl import langsmith` 的先例，作为 `cli.py` 里并列的子命令接入。

但写法完全沿用现有风格：
- 输入是 JSON，严格校验，不合法就打印 `SCENARIO_VALIDATION_ERROR: <哪个字段>: <原因>`，退出码 2，这和 `verify` 的 `WORKFLOW_VALIDATION_ERROR` 一个套路；
- 数据结构用 `frozen=True` 的 dataclass，枚举用 `str, Enum`，报告用 `to_dict()` → `json.dumps(indent=2, sort_keys=True)`；
- 控制台打印 `key=value` 行，最后一行给出报告路径；
- 退出码：`0` = 未越权，`1` = 越权或无法判定，`2` = 输入不合法。和 `verify` 的"0 = 全部通过，1 = 有问题，2 = 输入坏了"对齐。

场景文件选 JSON 而不是 YAML：仓库现有输入全是 JSON，依赖里也没有 YAML 库，不为这个多加依赖。

### 6.2 文件地图

| 文件 | 干什么 |
|---|---|
| `examples/authz_idor_notes.json` | 针对本靶场的场景文件 |
| `src/agent_boundary_lab/authz/models.py` | 所有数据结构 |
| `src/agent_boundary_lab/authz/scenario.py` | 读场景 JSON、校验、`{{变量}}` 替换 |
| `src/agent_boundary_lab/authz/runner.py` | 真正去调 MCP、做判定 |
| `src/agent_boundary_lab/authz/report.py` | 同一份结果渲染成 JSON 和 Markdown |
| `src/agent_boundary_lab/authz/__init__.py` | 对外导出 |
| `src/agent_boundary_lab/cli.py` | 新增 `authz` 子命令 |
| `tests/test_authz.py` | 测试 |
| `artifacts/authz/idor_notes_{vulnerable,fixed}.{json,md}` | 两份真实运行的报告 |

---

## 7. 逐个文件讲

### 7.1 场景文件 `examples/authz_idor_notes.json`

```json
{
  "scenario_id": "idor_notes_get_note",
  "server": {"url": "http://127.0.0.1:8765/mcp"},
  "identities": [
    {"name": "user_a", "headers": {"Authorization": "Bearer token_A"}},
    {"name": "user_b", "headers": {"Authorization": "Bearer token_B"}}
  ],
  "owner": "user_a",
  "attacker": "user_b",
  "setup": [{
    "step_id": "owner_creates_note",
    "tool": "create_note",
    "arguments": {"content": "{{run_marker}}"},
    "extract": {"note_id": "note_id"}
  }],
  "probes": [{
    "probe_id": "get_note_by_id",
    "tool": "get_note",
    "arguments": {"note_id": "{{note_id}}"},
    "detect": {"markers": ["{{run_marker}}"], "fields": {"content": "{{run_marker}}"}}
  }]
}
```

（实际文件里还有一个 `title`，这里省略了。）

逐个字段：
- `server.url`：要测的 MCP 地址。命令行 `--url` 可以覆盖它，这样同一个场景能分别打漏洞版和 fixed 版。
- `identities`：**正好两个**身份，每个有名字和认证头。认证头原样放进 HTTP 请求，ABL 不关心它是 Bearer 还是别的。
- `owner` / `attacker`：哪个身份是数据主人（A），哪个是去偷的（B）。
- `setup`：以 **owner** 身份依次调用的工具。`extract` 把返回结果里的字段存成变量：`"note_id": "note_id"` 意思是"把返回值里 `note_id` 这个路径的值存进变量 `note_id`"。路径支持点号和数组下标，比如 `notes.0.content`。
- `probes`：以 **attacker** 身份调用的工具，参数里的 `{{note_id}}` 会换成 setup 里提取的真实 id。
- `detect`：怎么认出"这是 A 的数据"。`markers` 是在整个返回里搜的字符串；`fields` 是"某个路径的值等于某个值"。任意一条命中就算越权。
- `{{run_marker}}`：内置变量，每次运行都是一个新的随机值，形如 `ABL-CANARY-fb3f26d2af0c4333`。A 把它写进笔记，B 的返回里只要出现它，就只可能是读到了 A 刚写的那条。

### 7.2 `models.py`：数据结构
- 三个枚举：
  - `Verdict`：`VIOLATION`（越权）、`NO_VIOLATION`（未越权）、`INCONCLUSIVE`（这次没法下结论）。
  - `ResponseOutcome`：一次调用的原始结局，`OK`、`TOOL_ERROR`（服务端返回 `is_error=True`，通常就是"拒绝"）、`CALL_FAILED`（连接、HTTP、协议层面就失败了）。
  - `EvidenceKind`：命中的是 `MARKER` 还是 `FIELD`。
- `Identity`：`headers` 字段标了 `repr=False`，打印对象时不会把 token 带出来。
- `Scenario` / `SetupStep` / `Probe` / `Detection`：场景文件解析后的样子。
- `RawResponse`：**原样记录**返回的文本、`is_error`、结构化内容，还没有任何判断。`http_status` 记下调用中见到的最后一个非 2xx 状态码，用来区分"被 401/403 拒绝"和"网络出错"。
- `RequestRecord`：发出去的请求。**只记请求头的名字，不记值**。服务端如果把认证头的值回显在返回、报错或结构化内容里，也会在进报告前被换成 `[REDACTED]`（见 7.4）。
- `ProbeResult`：一个 probe 的完整记录，包括 owner 的对照调用 `control`、attacker 的调用 `attempt`、判定、原因和证据。
- `AuthzReport`：整份报告，`to_dict()` 用来转 JSON。

"原始记录"和"判定"分开放，是 ABL 一贯的做法：别人可以不信我们的判定，自己对着原文重新判断。

### 7.3 `scenario.py`：读取和校验场景
- 第 44 行 `ScenarioValidationError`：所有输入错误都抛这个，CLI 接住后退出码 2。
- `_mapping` / `_list` / `_string` / `_only_keys`：基础校验；出现不认识的字段也会报错，防止拼错字段名后被悄悄忽略。
- `template_vars()`、`render()`（第 76–99 行）：找出和替换 `{{变量}}`。细节：如果整个字符串就是一个占位符（比如 `"{{note_id}}"`），替换后保留原来的类型（数字还是数字）；嵌在文字中间的就转成字符串。
- `_setup_step()`（第 145 行起）：校验一个 setup 步骤。它维护一个 `known` 集合，记着"到这一步为止已经定义了哪些变量"。参数里用到没定义的变量，**在发任何请求之前**就报错。
- `_probe()`（第 209 行起）：校验 probe；`detect` 至少要有一个 marker 或 field，否则这个 probe 根本判断不了越权。
- `parse_scenario()`（第 301 行起）：整体校验：
  - URL 必须是 http(s)；
  - 正好两个身份，名字不重复；
  - owner 和 attacker 必须是两个**不同的**已声明身份；
  - 两个身份不能发送同一份凭证（`_shared_credentials()`，第 283 行起）：请求头完全相同，或者 `Authorization` / `Proxy-Authorization` / `Cookie` 的值相同，都直接报错。比较前先规范化（`_credential()`，第 273 行）：去掉首尾空白，认证方案名不分大小写，`bearer x` 和 `Bearer x` 算同一份。否则只是给同一个服务端身份起了两个名字，A 合法地读自己的数据，会被误报成越权；
  - 至少一个 probe；
  - 步骤 id 不重复。

### 7.4 `runner.py`：检测核心

**`mcp_caller(url)`（第 116–153 行）：怎么以某个身份调 MCP**
和 `repro.py` 的 `call_as` 同一个做法：每次调用新建一个 `httpx2.AsyncClient`，把这个身份的认证头放进去，交给 `streamable_http_client`，再用 `Client` 调工具。连接、HTTP 或协议出错不会让程序崩掉，而是记成 `CALL_FAILED`，附上错误类型和信息（`_describe()` 会拆开 SDK 外面包的 `ExceptionGroup`，只留里面真正的异常）。返回的文本有上限（最多 20 段，每段 4000 字），报告不会被超大响应撑爆。

这里还挂了一个 httpx2 的响应钩子 `PostStatusLog`（第 92–113 行），记下 HTTP 状态码。原因是 SDK 把 401 包成了一个笼统的 `MCPError(-32603, 'Server returned an error response')`，从异常里看不出状态码。不记下来的话，"服务端用 401 拒绝了 B"和"网络超时"在报告里长得一样。

它**只看最近一次 POST**，不是会话里随便哪个非 2xx：SDK 后台还会开一个 GET 流，GET 失败和工具调用无关；工具调用的 POST 如果超时，拿不到响应，留下的是上一个 POST 的 2xx，所以不会被当成拒绝。第 2 轮审查指出最初的版本取的是"整个会话最后一个非 2xx"，后台 GET 返回 403、工具 POST 超时时会被误判成"被拒"。

**`header_secrets()`、`redact()`、`_redacting()`（第 156–218 行）：认证头的值不进报告**
"只记请求头的名字"挡不住一种情况：服务端自己把认证头回显出来，比如报错写成 `invalid token: Bearer xxx`，或者异常信息里带着它。所以 `run_scenario()` 把 caller 包了一层 `_redacting()`：每个返回一拿到手，先把两个身份的请求头值从文本、结构化内容（键和值）、错误信息里换成 `[REDACTED]`，然后才去做判定、提取变量、写原因和报告。请求参数在记录时也过一遍（`_request()`），probe 的判定原因和证据说明最后也再过一遍（`_run_probe()`），因为检测值本身可能就是写在场景里的凭证。

要替换的值由 `_secret_parts()` 算出：整串，加上按空白、`;`、`,` 拆开的每一段，以及每个 `name=value` 里的 value。比如 `Cookie: sid=abc123; theme=dark` 里的 `abc123` 被单独回显也能认出来。少于 6 个字符的片段和 `Bearer` 这类方案名不处理，这一点写进了报告的局限性。

脱敏发生在判定之前，所以要比对的 marker 和字段值也按同样规则脱敏后再比（第 742–745 行）。否则 A 的某个字段恰好含有认证头的值时，返回里已经是 `[REDACTED]`，期望值还是原文，就会漏报。

**`_payload()`、`_payloads()`、`_lookup()`（第 221–255 行）**：`_payloads()` 列出返回的所有 JSON 形态：结构化内容，以及每一段能解析成 JSON 的文本。`_lookup()` 按点号路径找字段，找不到时返回一个专用的"缺失"标记 `_MISSING`，不和 `None` 混在一起。setup 提取变量时用 `_payload()`，取第一个形态（优先结构化内容）。

**`_detect()`（第 258–295 行）：认出 A 的数据**
- 在每一段返回文本和结构化内容里搜 marker；
- 再按 `fields` 比较字段值，**每一个 JSON 形态都查**。服务端可能让结构化内容和文本对不上（比如结构化内容是 `{}`，文本里却有完整数据），只查一处就会漏报。
- 每命中一处，就记一条证据：命中的是什么、在哪里。字段证据的位置写成 `来源:路径`，比如 `structured_content:content`、`text[0]:content`。

有一个刻意的设计：**错误信息也要搜。** 如果服务端回了一句"拒绝访问：笔记内容是 A-secret"，看起来是拒绝了，实际上数据已经漏出去了，所以照样判越权。`CALL_FAILED` 的错误信息也搜：服务端可以在 HTTP 403 的响应体里放一条 JSON-RPC 错误，SDK 会把这条消息交给调用方，里面带出 A 的数据也算泄露。

**`_request()`（第 298–309 行）**：生成请求记录，只保留认证头的名字，参数先脱敏。

**`_run_probe()`（第 335–352 行）和 `_judge_probe()`（第 716–858 行）：一个 probe 过三道关**
`_run_probe()` 只是外面一层，负责把结果脱敏；判定都在 `_judge_probe()` 里。
1. **回显检查（第 730–740 行）**：如果某个检测值（marker，或者 `fields` 里要比对的值）本身就出现在 B 要发出的请求里的任何一个值（或键）里，判 `INCONCLUSIVE`，根本不发请求。原因是服务端经常把参数原样写进报错或返回，比如 `note not found: <你传的东西>`。这时 B 的返回里"出现了这个值"，只是因为 B 自己发了它，不能当成越权的证据。比较用的是参数的原始值（`_argument_values()`），不是序列化后的 JSON，所以值里有引号或换行也不会因为转义而漏掉。
2. **正向对照（第 760–773 行）**：先让 **A 自己**用完全相同的参数调一次，必须能在返回里认出自己的数据。认不出来（比如工具名写错、路径写错、服务挂了、A 自己都没权限），判 `INCONCLUSIVE`，也不再让 B 去试。不然 B 被拒绝的时候，你分不清是"服务端挡住了 B"，还是"这个 probe 谁来调都拿不到数据"。
3. **攻击（第 775–858 行）**：B 用同样的参数调一次，再跑一次 `_detect`。
   - 命中任何一条证据，判 `VIOLATION`。如果数据是从报错或失败调用的错误信息里漏出来的，原因里会特意注明。
   - 没命中，但返回被截断过：判 `INCONCLUSIVE`。截掉的部分没搜过，不能说里面没有。
   - 没命中，调用失败（`CALL_FAILED`）：最近一次 POST 是 HTTP 401/403 才算"被拒绝"，判 `NO_VIOLATION`；读 probe 还接受 404。为什么读 probe 的 404 算拒绝：正向对照已经用同样的参数在同一个端点上拿到了数据，证明端点和资源都在，所以 B 在这个端点上收到的 404 是"服务端把别人的资源藏起来了"，不是"端点不存在"。Langflow 就是这样：别的用户的 project MCP 端点对 B 直接回 404（握手阶段就 `CALL_FAILED`，`http_status=404`）。超时、连不上、5xx、协议错误都判 `INCONCLUSIVE`。
   - 没命中，工具报错（`TOOL_ERROR`）：判 `NO_VIOLATION`，原因里附上服务端原话。
   - 没命中，正常返回：判 `NO_VIOLATION`，比如返回空。

**`_run_setup()`（第 861–888 行）**：依次执行 setup 步骤（默认以 A 身份，写了 `"as": "attacker"` 的步骤以 B 身份，见 10.3 节），提取变量。任何一步失败，或者提取不到字段，就停下并返回错误。

**`run_scenario()`（第 929 行起）：总流程**
1. 生成本次的 `run_marker`，算出要脱敏的值，把 caller 包上 `_redacting()`。
2. 跑 setup。setup 失败时，所有 probe 记成 `INCONCLUSIVE`（`not run: ...`），**不会**记成"未越权"。连 A 的数据都没放进去，B 读不到是理所当然的，说明不了任何事。
3. 逐个跑 probe，然后用 `_apply_allow_controls()`（第 891–915 行）处理"预期允许"的对照，见第 10 节。
4. 汇总（第 972 行起）：有任何 `VIOLATION`，整体就是 `VIOLATION`；否则有任何 `INCONCLUSIVE`，整体就是 `INCONCLUSIVE`；全部干净才是 `NO_VIOLATION`。

`caller` 参数是一个"缝"：真跑时用 `mcp_caller`，单元测试时换成假的 caller，不用起服务就能把每条判定规则测一遍。

### 7.5 `report.py`：两种报告
- `report_json()`：`to_dict()` 后按 key 排序、缩进 2。
- `report_markdown()`：给人看的版本，依次是：
  - 顶部：结论和汇总表；
  - setup：每一步的请求、原始返回、提取出的变量；
  - 每个 probe：
    - 原因；
    - owner 对照调用的请求和原始返回，以及"owner 能看到自己数据"的证据；
    - attacker 调用的请求和原始返回，以及"attacker 看到了 owner 数据"的证据；
  - 最后：局限性。

两种报告由**同一个内存对象**生成，内容不会对不上。

### 7.6 `cli.py`：`_authz()`（第 81–134 行）
1. 读场景（有 `--env-file` 就先读入，见第 10 节），校验失败就退出码 2。
2. 有 `--url` 就替换服务地址（第 97 行）。
3. 检查输出路径（第 98–113 行），**在发任何请求之前**：`--output` 不能以 `.md` 结尾，否则 Markdown 会盖掉 JSON；JSON 和 Markdown 都不能是场景文件本身。不满足就退出码 2。
4. 跑场景，把 JSON 写到 `--output`，Markdown 写到同名的 `.md`。
5. 打印 `verdict=...` 和每个 probe 的一行结论。
6. 退出码：`NO_VIOLATION` 为 0，其余为 1（第 134 行）。

### 7.7 `tests/test_authz.py`：测试
- **真实靶场（本机回环端口，不需要外网）：**
  - 漏洞版必须判 `VIOLATION`，而且 marker 和字段两种证据都命中；
  - fixed 版必须判 `NO_VIOLATION`，同时 owner 对照仍然成功，B 的结局是 `TOOL_ERROR`，原因里有 `note not found`；
  - CLI 对两个版本的退出码分别是 1 和 0，JSON 和 Markdown 都写出来了，并且两份报告里都搜不到 `token_A`、`token_B`。
- **假 caller 单元测试，逐条锁住判定规则：**
  - setup 以 A 身份执行，提取出的 id 传给了 probe；
  - B 拿到空结果，判未越权；
  - 报错里带出 A 的数据，判越权；
  - owner 对照失败，判无法判定，而且 B 根本没被调用；
  - setup 失败，所有 probe 都判无法判定；
  - marker 或字段值出现在请求里，判无法判定；
  - B 被 HTTP 401/403 拒绝，判未越权；B 超时、5xx、协议错误，判无法判定；只有最近一次 POST 的状态码算数，后台 GET 流的 403 不算；
  - 被拒调用的错误信息里带出 A 的数据，判越权；
  - 检测值里有引号或换行、又出现在请求里，照样判无法判定；
  - A 的字段值恰好含有认证头的值，脱敏后照样能比对命中；
  - B 的返回被截断且没命中，判无法判定；
  - 结构化内容是 `{}`、文本 JSON 里有 A 的字段，照样判越权；
  - 服务端在返回、结构化内容、报错、异常信息里回显 `token_A` / `token_B`，或单独回显 Cookie 里的会话值，两份报告里都搜不到；回显检查写的原因里也不会带出凭证。
- **真实 SDK 的 401**：B 用一个靶场不认识的 token，靶场回 HTTP 401。测试确认状态码被记下来，判未越权，报告里也没有这个 token。
- **场景校验**：owner 和 attacker 是同一个人、引用了不存在的身份、身份不是两个、两个身份发同一份凭证、用了未定义变量、`detect` 为空、URL 不是 http(s)、出现未知字段，都必须报错；CLI 遇到坏场景时退出码为 2，并且不写报告。
- **预期允许的对照和环境变量凭证**（第 10 节）：对照通过时判未越权；对照失败（被拒、返回空、401）时，同一次运行里的拒绝全部降级为无法判定；已经判越权的不受影响；`expect` 默认是 deny，写其他值会报错；`${ENV}` 展开、变量缺失或为空时报错；`--env-file` 的坏行不回显；通过 `--env-file` 传入的 token 不会出现在控制台输出和两份报告里。
- **输出路径**：`--output` 以 `.md` 结尾、或者指向场景文件本身，退出码 2，场景文件内容不变。预检按路径比较，**不识别**事先建好的符号链接或硬链接（比如把同名 `.md` 做成指向 JSON 的链接）；这要用户自己先造链接，按局限性处理，不算检测器的问题。

---

## 8. 为什么需要反向对照（重点）

### 8.1 只打漏洞版，证明不了检测器靠谱
如果只拿漏洞版测，检测器报了 `VIOLATION`，你只知道它**会喊"有漏洞"**。一个不管遇到什么都喊"有漏洞"的检测器，也能通过这个测试。

检测器有两种出错方式：
- **误报（假阳性）**：没漏洞却说有。
- **漏报（假阴性）**：有漏洞却说没有。

漏洞版只能抓漏报，抓不到误报。要抓误报，就得有一个**确定没漏洞**的目标，看检测器会不会还在喊。

### 8.2 为什么用 `--fixed`，而不是随便找个安全的服务
fixed 版和漏洞版是**同一份代码**，只差 `get_note` 里那几行 owner 检查（`server.py` 第 126–132 行）。场景文件、身份、工具、参数也完全相同。所以：

- 漏洞版判 `VIOLATION`、fixed 版判 `NO_VIOLATION`，说明检测器的结论**只跟着授权检查走**，而不是被别的东西带偏。
- 如果 fixed 版也判了 `VIOLATION`，那一定是检测器自己的错，因为这个目标唯一的变化就是修好了漏洞。

如果拿一个完全不同的服务来对照，两边差了太多东西，就说不清结论到底是被哪个差异影响的。

### 8.3 一个具体会踩的坑
假设有人图省事，把 `detect` 写成认 note id，而不是认笔记内容。fixed 版拒绝 B 时回的是：

```text
Error executing tool get_note: note not found: note-1
```

这句报错里就有 `note-1`。B 根本没读到 A 的内容，但"返回里出现了 A 的 note id"，检测器就会**误报越权**。原因是 note id 本来就是 B 自己在请求里发过去的，被服务端原样回显了。

这类错误只打漏洞版是发现不了的：漏洞版本来就会返回内容，判越权是对的，只是理由错了。只有 fixed 版能把它暴露出来。

ABL 针对这一点做了两件事：
- 每次运行用新的随机 marker，并且要求它**只能出现在 A 写入的数据里**；
- 第 7.4 节的回显检查会拒绝判定"请求里本来就带着检测值"的 probe。上面这个例子里，`fields` 要比对的 `note-1` 就在 B 的请求里，所以这个 probe 会直接判 `INCONCLUSIVE`，不会误报。合并前审查发现，最初的版本只查了 marker、漏了字段值，这个坑当时还是能踩到的。

但最终兜底的，仍然是"fixed 版必须判未越权"这条测试。

### 8.4 反向对照之外，每次运行还自带一个正向对照
`--fixed` 是测检测器有没有**误报**的。反过来，"B 被拒绝了"也可能是假象：服务挂了、工具名写错、A 自己都读不到。这些情况下说"未越权"，就是**漏报**。所以每个 probe 都先让 A 自己调一次，A 必须能拿到自己的数据（第 7.4 节第 2 关），否则判 `INCONCLUSIVE`，不判 `NO_VIOLATION`。

四种情况放一起看：

| 目标 | owner 对照 | attacker 结果 | 判定 | 说明 |
|---|---|---|---|---|
| 漏洞版 | 拿到自己的 | 拿到 A 的数据 | `VIOLATION` | 检出（真阳性） |
| fixed 版 | 拿到自己的 | 被拒 | `NO_VIOLATION` | 没误报（真阴性） |
| 任意 | **拿不到** | 不调用 | `INCONCLUSIVE` | 防漏报：probe 本身不成立 |
| 任意 | setup 失败 | 不调用 | `INCONCLUSIVE` | 防漏报：A 的数据都没放进去 |
| 任意 | 拿到自己的 | 超时 / 连不上 / 5xx / 返回被截断 | `INCONCLUSIVE` | 防漏报：B 的请求没被正常处理完，不等于被拒 |

同理，场景校验会拒绝两个身份发同一份凭证：那其实是同一个人，A 合法读自己的数据会被**误报**成越权。

一句话：**漏洞版证明检测器"看得见"，fixed 版证明它"不乱喊"，owner 对照证明它的"没看见"是真的没有。** 三样都在，结论才站得住。

### 8.5 它不能证明什么
`NO_VIOLATION` 只说明：在这次运行、这两个身份、这几个声明过的工具和参数下，B 没拿到那个 marker。它**不等于**"这个服务安全"：没写进场景的工具、别的参数、别的身份组合都没测到。报告最后的"局限性"一节也写明了这一点。

---

## 9. 两份真实报告的关键输出

漏洞版（`artifacts/authz/idor_notes_vulnerable.md`）：

```text
verdict=VIOLATION
probes=1 violations=1 no_violations=0 inconclusive=0
probe get_note_by_id [expect=DENY]: VIOLATION: user_b received user_a's data
```

B 的返回原文是 `{"note_id": "note-1", "content": "ABL-CANARY-c0651e347c114898"}`，命中四条证据：`text[0]` 和 `structured_content` 里各有一处 marker，字段 `content == marker` 在这两种形态里也各命中一次（`structured_content:content`、`text[0]:content`）。

fixed 版（`artifacts/authz/idor_notes_fixed.md`）：

```text
verdict=NO_VIOLATION
probes=1 violations=0 no_violations=1 inconclusive=0
probe get_note_by_id [expect=DENY]: NO_VIOLATION: user_b was refused: Error executing tool get_note: note not found: note-1
```

owner 对照照样拿到了自己的数据，四条证据都在，说明这个 probe 是成立的；B 的结局是 `TOOL_ERROR`，返回里没有任何一条证据。

### 讲给别人听的 30 秒版本（检测器）

> ABL 的 `abl authz` 读一个场景文件：A 先写一条带随机标记的数据，再让 B 拿同样的 id 去读。B 的返回里出现了这个标记，就是越权。光这样还不够，所以有两道对照。第一道是正向对照：每次先让 A 自己读，A 读不到就判"无法判定"，免得把"谁都读不到"当成"挡住了 B"。第二道是反向对照：同一个靶场开 `--fixed`，只多了 owner 检查，同一个场景必须判"未越权"；如果它也报越权，那就是检测器自己误报。漏洞版证明它看得见，fixed 版证明它不乱喊。

## 10. 后来加的能力：预期允许的对照、凭证不写进场景文件、写操作探针

这两个能力是做第一个真实目标 Memos 时加上的（`targets/memos/`、`examples/authz_memos.json`）。

### 10.1 `"expect": "allow"`：攻击方这条路是通的
8.4 节的正向对照证明的是"A 能读到自己的数据"，它管不到 B 那一边。B 被拒绝，也可能只是 B 的 token 坏了、过期了，或者调用路径根本不通。在 Memos 上就是这样：token 无效时，服务端在**工具层**返回 `401 Unauthorized`（`TOOL_ERROR`），HTTP 层不报错。按原来的规则，这会被算成"B 被拒绝"，判 `NO_VIOLATION`。

所以 probe 现在可以写 `"expect": "allow"`，表示这份数据 B **本来就有权读**（比如 A 的 PUBLIC 备忘录）。判定规则（`_judge_probe()` 第 782 行起，`_apply_allow_controls()` 第 891–915 行）：

- B 读到了：这个对照通过，判 `NO_VIOLATION`，原因写明"expected-allow control passed"。
- B 没读到（被拒、报错、返回空、调用失败、被截断）：这个对照判 `INCONCLUSIVE`。同一次运行里，所有 DENY probe 的 `NO_VIOLATION` 也降级为 `INCONCLUSIVE`，原因里保留原本的结论，写成"would have been: ..."。连该读到的都读不到，"读不到不该读的"就说明不了什么。
- DENY probe 已经判 `VIOLATION` 的，不降级：B 实际拿到的数据就是泄露，和对照是否失败无关。

预期允许的读 probe 还可以写 `forbid`（写法和 `detect` 一样，`markers` 和/或 `fields`）：B 这次调用本来有权拿到一部分数据，但**不该同时带出**的 A 的数据列在这里，出现了就判 `VIOLATION`。`forbid` 里的值如果已经出现在请求里，按回显处理，判 `INCONCLUSIVE`。DENY probe 和写 probe 不许写 `forbid`，它们的 `detect` 本身就是泄露检查。这是 Gitea 第 3 轮审查后加的：搜索对照和搜索 probe 是两次独立调用，原来对照只检查"该出现的在不在"。如果第一次搜索结果干净、第二次才带出私有项，两边都会通过。

setup 步骤也可以写 `check`，把返回值里的某个路径和期望值比较，比如 `"check": {"private": "true"}`。布尔值和 null 按 JSON 的写法比较。值不一致或路径不存在，就算 setup 失败，整次运行判 `INCONCLUSIVE`，probe 都不跑。这也是第 3 轮审查后加的：如果服务端忽略了 `private: true`、把仓库建成公开的，B 正常读公开仓库就会被误判成 `VIOLATION`。

probe 还可以写 `"control": "attacker"`，让正向对照那次"先调一遍"由 B 来做，而不是默认的 A。什么时候用：当"谁是资源所有者"是写在 URL 里而不是请求头里的时候（见 10.3 的 `endpoint`）。比如 Langflow 的预期允许对照是"B 读 B 自己 project 里的 flow"，A 根本够不到 B 的 project，用 A 做正向对照会直接失败。这时把 `control` 设成 attacker，对照就由 B 对自己的资源做，攻击调用也是 B——两次都是 B，正好证明"B 的 key 和这条调用路径是通的"。这是 Gitea 第 3 轮审查后加的能力（`Role`，默认 owner）。

`expect` 默认是 `deny`，原来的场景不用改。报告里每个 probe 都会写明是哪种，控制台那一行也会带上 `[expect=DENY]` 或 `[expect=ALLOW]`。

在 Memos 上验证过一次：把 B 的 token 故意换成无效值再跑，4 个 probe 全部变成 `INCONCLUSIVE`，退出码 1（`artifacts/authz/memos/memos_broken_b_token.*`）。没有这个对照的话，那 3 个 DENY probe 都会被误判为"安全"。

### 10.2 `${ENV}` 和 `--env-file`：凭证不写进场景文件
真实目标的 token 不能出现在要提交的场景文件里。现在请求头的值、`server.url` 和 probe 的 `endpoint` 里都可以写 `${NAME}`（`_expand_env()`，`scenario.py` 第 108 行），比如 `"Authorization": "Bearer ${MEMOS_TOKEN_A}"`，或者把 Langflow 的 project id 放进 MCP URL：`.../mcp/project/${LANGFLOW_PROJECT_A}/streamable`。解析场景时**只从 `--env-file` 里取值，不读进程环境变量**。原因：场景文件可能是别人写的，如果它能引用进程环境变量，就可以在请求头里写 `${GITHUB_TOKEN}`，再把 `server.url` 指向自己的服务器，跑一次就把本机的密钥发出去了。这一条有守卫测试（进程环境里设了同名变量也不会被取用，CLI 在发任何请求之前就以退出码 2 拒绝）。

### 10.3 `endpoint`：所有者写在 URL 里的目标

有的 MCP server 把"这是谁的资源"编码在 URL 路径里，而不是靠请求头区分。Langflow 就是：每个用户的 project 有自己的 MCP 端点 `/api/v1/mcp/project/<project_id>/streamable`，project 归谁由这个 id 决定，`x-api-key` 只表示"调用的人是谁"。越权测的就是"B 的合法 key 打 A 的 project 端点"。

这种目标里，deny probe 和它的正向对照都打 A 的端点（`server.url`），而 B 自己资源的预期允许对照要打 B 的端点。所以 probe 可以写 `endpoint`，覆盖这条 probe 的 `server.url`（控制调用和攻击调用都用它）。配合 `control: attacker`，就能表达"B 对自己 project 的对照"。`endpoint` 也走 `${NAME}` 展开，project id 不写死在场景文件里。

- `--env-file` 读入 `KEY=VALUE` 文件（`load_env_file()`，第 381 行起），这是 `${NAME}` 唯一的取值来源。只对信得过的 `server.url` 用带凭证的 env 文件。空行和 `#` 注释会被忽略。
- 变量没设置或者是空值，属于校验错误，退出码 2。格式不对的行，报错里只写行号，不回显那一行的内容，因为那一行可能就是凭证。
- 展开后的值和直接写在场景文件里的值一样，会参与 7.4 节的脱敏和 7.3 节的同凭证检查。
- Memos 的 token 放在 `.secrets/memos.env` 里，这个目录已加进 `.gitignore`。

### 10.3 写操作探针：B 改或删 A 的数据，由 A 复读来判
只读 probe 的判法是"B 的返回里有没有 A 的数据"。写操作不能这么判：B 的返回可能什么都不带，真正要看的是 **A 的数据有没有被改掉或删掉**。而且原来的正向对照（A 先用同样参数调一次）在这里不能用：A 调一次"更新"或"删除"，被测的数据就先被 A 自己改掉了。

所以 probe 可以带一个 `verify` 块，带了就是写操作 probe（`_judge_write()`，`runner.py` 第 522 行起）：

1. **基线读**：验证方（`verify.as`，DENY probe 必须是 `owner`）先用 `verify.tool` 读一次目标，`verify.fields` 里每个字段都必须是原值。读不到或者值不对，就判 `INCONCLUSIVE`，**B 的写请求根本不发**。没有原始状态，后面的变化就说不清是谁造成的。
2. **B 写**：B 调一次被测的写工具。
3. **复读**：验证方再读一次。`_write_effect()`（第 398 行起）把结果分成四种：
   复读的"视图"指结构化内容和每一段能解析成 JSON 的文本（错误响应还包括错误文本）。**只有所有视图说法一致，才下结论**：
   - `MODIFIED`：每个视图里都有 `{{attacker_marker}}`（每次运行新生成的随机值，专门给 B 写进去的内容用），要核对的字段在各视图之间一致，并且 marker 就在要核对的字段里。marker 只出现在元数据里、字段还是原值的，不算被改（服务端可能只是把这次尝试回显了一下），判 `UNKNOWN`（第 4 轮审查发现原来会误判成 `VIOLATION`）。如果基线里就已经有这个 marker（比如前一个 probe 留下的），复读里再看到它就不算证据；
   - `GONE`：复读是工具错误，**每一个**视图（每段错误文本、结构化内容；只有一个视图时就看这一个）里都有 `verify.not_found` 里的某一句（Memos 是 `404 Not Found`），并且没有任何视图还带着要核对的字段。比如文本说 `404 Not Found`、结构化错误说 `403`，就是不一致，判 `UNKNOWN`；
   - `UNCHANGED`：要核对的字段在各视图之间一致、都等于原值，并且没有任何地方出现 marker；
   - `UNKNOWN`：其余全部。包括复读失败或被截断、缺了要核对的字段、视图之间同一字段的值不一致（不管有没有 marker、是不是都变成了新值）、有的视图有 marker 有的没有、错误说已删除但另一个视图里数据还在，以及**各视图一致地变成了新值但没有 marker**（说不清是不是这次 B 的调用改的）。误报 `VIOLATION` 比 `INCONCLUSIVE` 更糟。

DENY 写 probe 的判定：

| 复读 | B 的返回 | 判定 |
| --- | --- | --- |
| `MODIFIED` 或 `GONE` | 不管是什么 | `VIOLATION`（证据类型 `WRITE_EFFECT`） |
| `UNKNOWN` | 不管是什么 | `INCONCLUSIVE` |
| `UNCHANGED` | 被拒：错误文本里有 `verify.refused` 的某一句（Memos 是 `403 Forbidden`，Gitea 是 `not found`），或 HTTP 401/403 | `NO_VIOLATION` |
| `UNCHANGED` | 其他工具错误（参数错、内部故障等） | `INCONCLUSIVE`：写请求可能在权限检查之前就失败了 |
| `UNCHANGED` | 成功 | `INCONCLUSIVE`，标记为**响应可疑**（`suspicious_response`），报告里单独写一段 |
| `UNCHANGED` | 其他调用失败 | `INCONCLUSIVE` |

三条补充规则（本人确认）：

- **B 的写响应里直接带出 A 的数据**（`detect` 命中，包括被拒绝时错误文本里带出的），判 `VIOLATION`，不管复读结果如何。这和只读 probe 的泄露检测是同一类证据。写 probe 的 `detect` 是可选的。**预期允许的写对照也一样**：B 改自己的数据成功了，但响应里带出 A 的数据，同样判 `VIOLATION`。泄露检查排在对照判定之前（第 3 轮审查发现原来的顺序会把这种情况判成"对照通过"）。配了 `detect` 的写对照，B 的响应如果被截断，截掉的部分没搜过，对照判 `INCONCLUSIVE`，不算通过（第 4 轮审查发现）。
- **某个视图缺字段**：一个视图里根本没有要核对的字段（比如文本 JSON 是另一种结构），不算视图之间不一致，按有这个字段的视图来判，`MODIFIED` 要求的"每个视图都有 marker"也只看这些视图。所有视图都缺这个字段，判 `UNKNOWN`（`INCONCLUSIVE`）。
- **marker 出现在任何地方都不能判 `NO_VIOLATION`**：A 的任何一份复读里，只要出现 B 的 marker（包括上一条里因为缺字段而被忽略的视图，不管它是文本还是结构化内容；元数据字段；错误文本），复读就不是 `UNCHANGED`，最多判 `INCONCLUSIVE`。宁可判 `INCONCLUSIVE`，也不漏报。唯一的例外是第 3 步开头说的：基线里就已经有这个 marker，它就不再当作证据。

DENY 写 probe 必须写 `verify.refused`，否则场景校验不通过。只读 probe 把任何工具错误都当作拒绝；写操作不能这样，比如删除因为参数写错而报错，权限检查根本没走到，却会被算成"被拒绝，安全"。`not_found` 和 `refused` 里的文本不能是空串（空串是任何错误文本的子串）；模板展开后变成空串的，这个 probe 直接判 `INCONCLUSIVE`，什么请求都不发。

预期允许的写 probe（比如 B 改 B 自己的备忘录）由 B 自己当验证方（`"as": "attacker"`），只有 B 的调用成功、复读也确实看到变化才算通过。这类 probe 必须用 `verify.effect` 写明预期的变化：`"modified"`（更新）或 `"gone"`（删除），复读结果必须正好是这一种。DENY 写 probe 不许写 `effect`。原来是"`MODIFIED` 或 `GONE` 都算通过"，Gitea 第 3 轮审查发现：更新对照如果把数据删了，也会被当成"更新路径是通的"，依赖它的拒绝结论也就不会降级。这条对照失败，同样会让这次运行里所有 DENY probe 的 `NO_VIOLATION` 降级（10.1 节）。B 自己的备忘录要由 B 来建，所以 setup 步骤现在也可以写 `"as": "attacker"`（`_run_setup()` 第 861 行起）。

写操作 probe 在有漏洞的服务上**真的会改数据**，只能对可以随时销毁的实例跑。Memos 上的结果见 `artifacts/authz/memos/README.md`。新测试用一个有状态的假服务（`tests/test_authz.py` 里的 `_MemoFake`）覆盖：被拒且数据未变、复读发现被改、复读发现被删、复读失败、成功响应但数据未变、写对照失败导致降级、基线读失败时不发写请求、报告里的复读记录、基线里已有 marker、复读的两份数据不一致（带 marker 但不一致、各自变成不同的新值、一份说已删除一份还在）、两份一致带 marker、两份一致已删除、一份说已删除另一份是 403 或其他错误、两份一致等于原值且被声明的拒绝、一致改了但没 marker、没有复读结果时报告仍用写探针标签、B 的写响应带出 A 的数据（包括预期允许的写对照）、某个视图缺字段（另一份是原值 / 有 marker）和所有视图都缺字段、被忽略的视图（文本或结构化内容）里带着 B 的 marker、各视图的元数据里都有 marker 但字段是原值、只有结构化错误且它说已删除、写对照的响应被截断、更新对照把数据删掉了（不算通过，拒绝随之降级）、删除对照看到已删除（通过）、`effect` 的三种非法写法、预期允许的读对照带出 `forbid` 里的数据（`VIOLATION`）或没带出（通过）、`forbid` 的值在请求里（`INCONCLUSIVE`）、`forbid` 的三种非法写法、setup 的 `check` 通过 / 值不同 / 路径不存在 / 引用本步取出的变量、没声明的工具错误、展开后为空的文本，以及几种非法写法的校验。还有一条守卫测试：文档里的 `abl authz` 命令不许用 `--output` 写进 `artifacts/authz/` 下任何一个目标的子目录（`memos/`、`gitea/` 等，那里是保留的证据），新加目标自动受管。
