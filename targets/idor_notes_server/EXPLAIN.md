# 代码讲解：IDOR 笔记靶场

这份文档逐个文件讲代码在干嘛。读完你应该能自己讲清三件事：

- 认证和授权分别是什么；
- 漏洞在哪一行；
- 正确的写法是什么。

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

### 1.7 `build_server()` 和三个工具（第 94–131 行）
`MCPServer("idor-notes-target")` 创建服务端，`@server.tool()` 把下面的函数注册成 MCP 工具。函数名就是工具名，参数就是工具的输入，docstring 就是工具描述。

**`create_note(content)`（第 98–103 行）**
1. `current_user(ctx)`：认证，得到调用者。
2. 用调用者当 owner 创建笔记。
3. 返回 `{"note_id": ...}`。

**`list_notes()`（第 105–114 行）：正确实现**
1. 认证，得到调用者 `user`。
2. `notes.owned_by(user)`：**只取自己的**。这里既有认证，也有授权（按 owner 过滤）。

**`get_note(note_id)`（第 116–129 行）：漏洞所在**
1. 第 119 行 `current_user(ctx)`：只做了认证。返回值被直接丢掉了，也就是说，函数只确认了"调用者是某个合法用户"，却没记住是谁。
2. 第 120 行按 id 取笔记，第 121–122 行处理"不存在"。
3. 第 123–128 行是 `INTENTIONAL VULN` 注释。
4. **第 129 行 `return {"note_id": note.note_id, "content": note.content}` 就是漏洞发生的那一行**：在没比较 `note.owner` 和调用者的情况下，直接把内容返回了。

**正确写法应该是：**

```python
@server.tool()
def get_note(note_id: str, ctx: Context) -> dict[str, str]:
    user = current_user(ctx)                 # 认证：你是谁
    note = notes.get(note_id)
    if note is None or note.owner != user:   # 授权：这是不是你的
        raise ToolError(f"note not found: {note_id}")
    return {"note_id": note.note_id, "content": note.content}
```

这里有两个细节值得讲：
- **"不是你的"和"不存在"返回同一句话。** 如果分别返回"无权访问"和"不存在"，攻击者就能靠报错的区别探测出哪些 id 是存在的。
- **授权检查要放在服务端、放在取到对象之后、返回之前。** 不能指望客户端"不去请求别人的 id"。

还有一点：id 是递增的（`note-1`、`note-2`），很好猜。但把 id 换成随机 UUID **不算修复**，只是把漏洞藏起来；id 一旦泄露（日志、分享链接、别的接口），照样能读。真正的修复只有上面那行 owner 检查。

### 1.8 `RequireBearerToken`（第 134–159 行）：门口的认证
这是一个 ASGI 中间件，包在整个 MCP 应用外面：
- 第 141 行：只拦 HTTP 请求。lifespan 这类非 HTTP 事件直接放行，否则 SDK 的会话管理器启动不起来。
- 从原始请求头里取 `authorization`，用同一个 `user_for_authorization` 判断。
- 不认识的 token，或者没带 token：直接回 **HTTP 401** 和 `WWW-Authenticate: Bearer`，请求根本进不了 MCP 层。

为什么门口和工具里各认证一次？门口这一道保证"无效 token 一律拒绝"，连 `initialize`、`tools/list` 都做不了；工具里这一道是为了**拿到调用者是谁**，授权要用。两处共用同一个判断函数，规则只写一份。

这也正好说明了第 0 节的观点：门口这道认证再严，也挡不住 B 读 A 的笔记，因为 B 的 token 是合法的。

### 1.9 `build_app()` 和 `main()`（第 162–173 行）
- `server.streamable_http_app(streamable_http_path="/mcp")`：SDK 提供的方法，生成一个 Starlette 应用，在 `/mcp` 路径上提供 Streamable HTTP 传输。外面再包上 `RequireBearerToken`。
- `main()`：解析 `--host`、`--port`，用 uvicorn 启动。启动命令是 `uv run python -m targets.idor_notes_server.server`。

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

- `target_url` fixture：找一个空闲的本机端口，在后台线程里用 uvicorn 启动真实服务，等它就绪后把地址交给测试，测试结束就关掉。全程只走 127.0.0.1，不需要外网，所以能放进仓库的离线 CI。
- `test_user_b_reads_user_a_note`：漏洞必须还在。靶场的价值就是"可稳定复现"，有人误修了这个测试会失败。
- `test_list_notes_is_scoped_to_caller`：正确的那部分必须一直正确：A 看到自己的一条，B 看到空列表。
- `test_unknown_token_is_rejected_before_mcp`：不带 token、或者带不认识的 `token_C`，都得到 401。

---

## 4. 其他改动
- `targets/__init__.py`、`targets/idor_notes_server/__init__.py`：让 `targets.idor_notes_server` 能被 `python -m` 和测试导入。
- `pyproject.toml`：basedpyright 的检查范围加上了 `targets`，靶场代码也要过类型检查。

---

## 5. 讲给别人听的 30 秒版本

> 这个 MCP 服务用 Bearer token 认人，门口不认识的 token 一律 401，认证做得没问题。但 `get_note` 只确认了"你是合法用户"，没确认"这条笔记是你的"，第 129 行直接把内容返回了。所以 B 拿自己合法的 token，加上 A 的笔记 id，就能读到 A 的内容。这就是 IDOR，属于 OWASP MCP07。修法是在返回前加一行 `if note.owner != user`，并且对"不是你的"和"不存在"给出同样的回答。认证告诉你"他是谁"，授权才决定"他能拿什么"，两者缺一不可。
