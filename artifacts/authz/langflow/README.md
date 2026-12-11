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

这正是预期行为：B 的 key 坏掉时，"B 被 404 拒绝"不能算成"安全"，整次运行判无法判定、退出码 1，没有任何 probe 被误判为安全。

## ABL 为此加的能力

Langflow 的所有者写在 URL 里，不在请求头里，ABL 为此加了三样（都先写测试、旧代码失败，再实现，并同步 `docs/cli.md` 和 EXPLAIN）：

- **per-probe `endpoint`**：一条 probe 可以覆盖 `server.url`，控制调用和攻击调用都用它。测试 `test_probe_endpoint_and_control_identity_route_the_calls`。
- **`${NAME}` 展开到 `server.url` 和 `endpoint`**：project id 从 `--env-file` 取，不写进场景文件。测试 `test_env_expands_in_server_url_and_endpoint`。
- **`"control": "attacker"`**：预期允许对照的"先调一遍"由 B 做。测试同上，以及 `test_control_identity_defaults_to_owner`。
- **读 probe 把 HTTP 404 也算拒绝**（owner 对照已在同端点拿到数据，说明资源在，404 是"藏起来了"）。测试 `test_hidden_resource_404_is_a_refusal_when_owner_can_read`、`test_failed_call_without_a_refusal_status_stays_inconclusive`（500/502/无状态码仍判无法判定）。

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
