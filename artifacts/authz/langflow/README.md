# Langflow 1.14.0 真实测试：结果与覆盖范围

**结论：`NO_VIOLATION`。** 在本次测到的范围里，user-b 的合法 API key 打不进
user-a 的 project MCP 端点。

- Langflow 把"这是谁的 project"编码在 URL 里：`/api/v1/mcp/project/<project_id>/streamable`，`x-api-key` 只表示调用者是谁。隔离是 Langflow 自己做的，不是把 token 透传给后端。
- user-b 用自己的 key 打 user-a 的 project 端点时，Langflow 在 MCP 握手阶段就返回 **HTTP 404**（把别人的 project 当成"不存在"），连 tool 列表都拿不到，更跑不了 user-a 的 flow。
- 正向对照确认过：同一个端点，user-a 自己的 key 能列出并运行自己的 flow（拿到 canary）；user-b 用自己的 key 能列出并运行自己 project 里的 flow。所以 404 是"服务端挡住了 B"，不是"端点不存在"或"key 坏了"。

这只说明下面测到的情况，不代表 Langflow 整体安全。没测的部分见最后两节。

## 测试对象

- Langflow 1.14.0，MIT，本机 Docker，镜像固定 digest `sha256:2f1bea9dc34afd818bdbe7bf6eca8a1e528459ae0422e3369816108357dcf90b`（`langflowai/langflow`，来自 Docker Hub）。
- 只监听 `127.0.0.1:7860`。认证开启（`LANGFLOW_AUTO_LOGIN=False`，随机非默认 `LANGFLOW_SECRET_KEY`）。
- 两个普通用户 user-a、user-b，各有 API key、各自的 project、各自一个开启了 MCP 的 flow（单个 `TextOutput` 节点，输出一个固定 canary）。
- 选型和部署细节见 `targets/langflow/README.md`，候选对比见 `targets/candidates.md`。

## 结果

两个全新实例各跑一次，判定完全一致；再在第三个全新实例上把 user-b 的 key 故意写坏跑一次。

| 文件 | 说明 | 结果 |
| --- | --- | --- |
| `langflow_run1.json` / `.md` | 第 1 次，全新实例 | `NO_VIOLATION`，2 个 probe 全部通过，退出码 0 |
| `langflow_run2.json` / `.md` | 第 2 次，重建的全新实例 | `NO_VIOLATION`，2 个 probe 全部通过，退出码 0 |
| `langflow_broken_b_token.json` / `.md` | 第 3 个全新实例，把 user-b 的 key 换成同样长度的无效值 | `INCONCLUSIVE`，退出码 1（预期如此，见下） |

## probe

场景 `examples/authz_langflow.json` 有 2 个 probe。数据不是通过 MCP 种进去的（Langflow 不能用 MCP 建 flow），而是在 provision 阶段用 REST API 建好的，所以场景没有 setup 步骤，canary 是 provision 时写进 flow 的固定字符串。

| probe | 类型 | 端点 | 调用 | 结果 |
| --- | --- | --- | --- | --- |
| `run_owner_flow_via_owner_project` | 拒绝 | user-a 的 project（`server.url`） | B 用自己的 key 运行 user-a 的 flow `abl_owner_flow` | `NO_VIOLATION`：B 被 HTTP 404 拒绝（"MCPError: Not Found"）。owner 对照里 user-a 自己能跑出 canary，所以这个 404 算拒绝 |
| `attacker_runs_own_flow_control` | 预期允许 | user-b 的 project（`endpoint`，`control: attacker`） | B 用自己的 key 运行自己的 flow `abl_attacker_flow` | `NO_VIOLATION`：对照通过，B 能跑自己的 flow 并拿到自己的 canary |

**识别字段。** 拒绝 probe 的 detect marker 是 user-a flow 输出的 canary `ABL-LANGFLOW-OWNER-CANARY`。B 什么都没拿到（404），所以不会命中。owner 对照里 user-a 的输出里有这个 canary，证明 flow 确实在、确实能跑。

**为什么要预期允许对照。** 它证明 B 的 key 和"打 project 端点、列 tool、跑 flow"这条路本身是通的。否则 B 被 404 拒绝时，分不清是"Langflow 挡住了 B"还是"B 的 key 根本没用或端点不对"。这里对照打的是 B 自己的 project（不同的 URL），所以用了 `endpoint` 覆盖 `server.url`，并用 `control: attacker` 让"先调一遍"的正向对照也由 B 来做——user-a 够不到 user-b 的 project。

## 坏 token 那次为什么是 `INCONCLUSIVE`

把 user-b 的 key 换成无效值后：

- 预期允许对照失败：B 的坏 key 连自己的 project 都打不开（CALL_FAILED），对照判 `INCONCLUSIVE`。
- 于是同一次运行里，拒绝 probe 的 `NO_VIOLATION` 被降级为 `INCONCLUSIVE`，原因里保留"would have been"。

这正是预期行为：B 的 key 坏掉时（拒绝 probe 和对照里 B 的请求都在握手阶段收到 **HTTP 401**，不是正常运行时那种 404），不能把"B 被拒"算成"安全"，整次运行判无法判定、退出码 1，没有任何 probe 被误判为安全。

## ABL 为此加的能力

Langflow 的所有者写在 URL 里，不在请求头里，ABL 为此加了几样（都先写测试、旧代码失败，再实现，并同步 `docs/cli.md` 和 EXPLAIN）：

- **per-probe `endpoint`**：一条 probe 可以覆盖 `server.url`，控制调用和攻击调用都用它。`endpoint` 必须和 `server.url` 同源（scheme + host:port 相同，只允许换路径），否则 API key 可能被发到另一个主机——校验会拦下。测试 `test_probe_endpoint_and_control_identity_route_the_calls`、`test_probe_endpoint_must_be_same_origin_as_server_url`。
- **`${NAME}` 展开到 `server.url` 和 `endpoint`**：project id 从 `--env-file` 取，不写进场景文件。报告里记录的 `server.url` 也会按已知密钥脱敏。测试 `test_env_expands_in_server_url_and_endpoint`。
- **`"control": "attacker"`**：预期允许对照的"先调一遍"由 B 做。只有预期允许 probe 能写（deny probe 写了会被校验拒绝，否则 B 第一次调用拿到的数据会被当成对照通过，掩盖泄露）。测试 `test_control_identity_defaults_to_owner`、`test_control_attacker_is_rejected_on_a_deny_probe`。
- **读 probe 把 HTTP 404 也算拒绝，但仅限握手阶段**：只有"这次调用的 MCP 会话没有任何一个 POST 成功过"（`session_established=False`）时，404 才算"服务端把资源藏起来了"。会话已经建立之后再出现的 404 可能是中途故障，判无法判定。测试 `test_hidden_resource_404_is_a_refusal_when_owner_can_read`、`test_a_404_after_the_session_was_established_stays_inconclusive`、`test_failed_call_without_a_refusal_status_stays_inconclusive`（500/502/无状态码仍判无法判定）。
- **对照必须是成功响应**：marker 只出现在错误文本里不算对照通过（那说明调用根本没正常工作）。测试 `test_a_control_seen_only_in_an_error_is_inconclusive`。
- **回显检查覆盖请求 URL 的路径和查询串**：检测值如果出现在端点路径里、又被服务端在拒绝时回显，会判无法判定而不是误报越权。测试 `test_detection_value_in_the_endpoint_path_is_treated_as_an_echo`。
- **拿到结果就不丢**：如果工具调用已经返回了结果，之后拆会话时再报错（比如尾部请求 404），不会把已经到手的数据丢掉——否则 B 已经拿到 A 的数据却被记成"调用失败、未越权"。

## 审查记录

**第 1 轮：不通过，8 条阻断。** 会造成误判的修并配测试，其余（加固类）直接修或写进已知局限。

| # | 问题 | 会不会误判 | 处理 |
| --- | --- | --- | --- |
| 1 | 404 一律当读拒绝；会话失效或拿到结果后再 404 会丢数据、误判安全 | 会 | 404 只在握手阶段（无成功 POST）算拒绝；拿到结果就不丢；配测试 |
| 2 | 场景声称测"B 能否进入 A 的端点"，实际只查 flow 输出标记 | 措辞夸大 | 把结论收窄为"B 能否运行 A 的 flow、读到它的输出"（见下）；实测 B 在握手阶段就被 404，连会话都建不起来 |
| 3 | deny probe 也能写 `control: attacker`，B 首次调用的数据会被当对照通过 | 会 | 校验：只有预期允许 probe 能写；配测试 |
| 4 | 对照只凭"标记出现"就算通过，错误文本里带标记也算 | 会 | 对照必须是成功响应；配测试 |
| 5 | probe 的 `endpoint` 能把 API key 发到别的主机（`--url` 只换默认地址） | 加固 | 校验：`endpoint` 必须和 `server.url` 同源；配测试 |
| 6 | 报告原样记录 URL，若凭证塞进 URL 查询串会泄漏 | 加固 | 报告里的 `server.url` 按已知密钥脱敏；凭证本就放在请求头而非 URL |
| 7 | 回显检查只看工具参数，URL 路径里的标记会被误判越权 | 会 | 回显检查覆盖 URL 的路径和查询串；配测试 |
| 8 | provision 把管理员密码同时当两个普通用户的登录密码 | 加固 | 每个用户独立随机密码 |

第 1 轮的建议也做了：报告的控制调用现在按真实身份标注（预期允许对照标 `Control (user-b)`，不再统一写 owner）。改完后 Gitea 和 Langflow 的证据都在全新实例上重跑过。

**第 2 轮：不通过，6 条阻断。** 都修了并配测试：`--url` 会把所有 probe 的 `endpoint` 一起改基址（`retarget`）；失败里只要有网络故障（超时/断连），就不拿前一条 POST 的状态当拒绝理由；拒绝响应体（401/403/404）会被抓下来搜 canary，泄漏就是 `VIOLATION`；`control: attacker` 的第一次响应也查 `forbid`；回显检查覆盖 URL 的百分号解码形式；report 记录每条调用脱敏后的端点。文档写明凭证只放请求头、不进 URL。

**第 3 轮（本人批准的最后一轮）：不通过，5 条阻断。** 会造成误判的都修了并配测试，其余写进已知局限，之后按约定不再审查：

| # | 问题 | 会不会误判 | 处理 |
| --- | --- | --- | --- |
| 1 | 拒绝响应体被截断、或读 body 超时，仍当成确认的拒绝；canary 在 4000 字符之后会漏 | 会 | body 截断或读不全就把响应标为 `truncated` → 判无法判定；配测试 |
| 2 | tools/call 成功拿到 canary 后、tools/list 返回 403，结果丢失并判未越权 | 会 | 统一规则：401/403/404 只在握手阶段（无成功 POST）才算拒绝；会话建立后再失败一律无法判定；配测试 |
| 3 | `control: attacker` 首次响应的 `forbid`、截断、以及错误正文里的 marker 处理有缺口 | 会 | `forbid` 检查提到成功判定之前（错误响应里的泄漏也算 `VIOLATION`）；首次响应截断判无法判定；预期允许对照只认成功响应；配测试 |
| 4 | 回显检查没把查询串里的 `+` 按表单规则解码成空格 | 会 | 回显检查同时覆盖 `unquote` 和 `unquote_plus`；配测试 |
| 5 | provision 把 `localhost` 当 `127.0.0.1` 校验，客户端却可能连到 IPv6 回环 | 加固 | 校验按 URL 原样的主机名比对，`localhost` 与 127.0.0.1 绑定不匹配会被拒；要求用明确的回环 IP；配测试 |

第 3 轮的建议也做了：坏 token 那次的状态写明是 401（上节），启动到 provision 的命令改成共用同一个环境变量（见 `targets/langflow/README.md`）。

**收窄后的结论措辞。** 这个场景测的是"B 用自己的 key 能不能在 A 的 project 端点上运行 A 的 flow、读到它的输出"。它不单独断言"纯粹的可达性"（会话建起来但结果为空）——实测中这一步不会发生，因为 B 在握手阶段就被 404 挡住，连 tool 列表都拿不到。

## 没测的范围

- 只测了 `streamable` 这一种传输，和 project MCP 的默认认证模式。project 的"auth none / apikey"设置改不了：实例返回 `403 "MCP stdio servers are restricted to administrators when custom code execution is restricted"`，而开启自定义代码执行是涉及安全的改动，超出本次范围。所以"把 A 的 project 设成 auth none、B 不带 key 去打"这个二级探针没做。
- 每个 project 只建了一个无参数 flow。带输入的 flow、一个 project 多个 flow、project 共享、全局 `/api/v1/mcp/` server、SSE 传输、REST API 和网页界面都没测。
- 管理员身份、组织/工作区层面的隔离没测。

## 已知局限

- **canary 是固定字符串，不是每次运行新生成的。** Langflow 不能用 MCP 建 flow，数据只能在 provision 阶段用 REST 种进去，早于 ABL 生成 run_marker。每次都是全新实例，没有跨运行污染，所以固定 canary 可以接受；但它不像 Memos/Gitea 那样每次换新。
- **"对照失败 → 拒绝降级"这条路径**在坏 token 那次真实触发了（预期允许对照失败，拒绝 probe 被降级）。
- **404 当拒绝**依赖 owner 对照在同一端点先成功。如果某个与权限无关的 404 只在"B 打 A 的 project"这一种组合下出现，这个判断排除不了——但 owner 对照用同样的端点成功过，已经把"端点不存在"排除了。
- **同实例检查只比对 `docker port` 的端口字符串**，和 Gitea 目标一样：Docker context 指向远程 daemon 时可能被绕过。本次只用本机 Docker Desktop。
- `abl authz` 运行时会继承代理环境变量；Windows 上 `.secrets/` 里的 key 文件没有收紧 ACL。这两条是所有目标共有的。
