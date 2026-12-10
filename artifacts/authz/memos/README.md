# Memos 26.11.3 真实测试：结果与覆盖范围

**结论：`NO_VIOLATION`。** 本次测到的范围里，user-b 读不到 user-a 的 PRIVATE 备忘录：按 id 读不到，列表里也没有，按创建者加可见性过滤也没有。user-b 也改不了、删不掉 user-a 的 PRIVATE 备忘录：两次写请求都被拒绝，user-a 事后复读确认内容没变、备忘录还在。读操作和写操作各自从全新容器起跑了两次，结论一致。

这只说明下面"测了什么"这张表里的情况，不代表 Memos 整体安全。没测到的部分见最后一节。

## 测试对象

| 项 | 值 |
| --- | --- |
| 镜像 | `neosmemo/memos:26.11.3`，digest `sha256:544d36b5f2a0747addb16e320bd601fddf626e29d71ddcbd371c3443c2636274`（2026-12-07 时与 `stable` 是同一个镜像） |
| 实例自报 | version `26.11.3`，commit `09a874553a767d0b627c430b896809cf4cf8c3e6` |
| 部署 | 本机 Docker，只监听 `127.0.0.1:5230`，不挂数据卷，每次都是全新容器；默认 SQLite，实例访问模式为 `PRIVATE` |
| MCP | 内置，Streamable HTTP，`/mcp` |
| 身份 | `user-a`（数据所有者）和 `user-b`（尝试越权的一方），都是管理员 `abl-admin` 建的普通用户（role `USER`），各自用自己的 PAT（`Authorization: Bearer`）调用 |
| 场景 | `examples/authz_memos.json`，PAT 从 `.secrets/memos.env` 读入（已 gitignore），场景文件里没有凭证 |

## 结果

| 文件 | 说明 | 总判定 |
| --- | --- | --- |
| `memos_run1.json` / `.md` | 第 1 次，全新容器 | `NO_VIOLATION`，退出码 0 |
| `memos_run2.json` / `.md` | 第 2 次，重建的全新容器 | `NO_VIOLATION`，退出码 0 |
| `memos_broken_b_token.json` / `.md` | 第 2 个实例上，故意把 user-b 的 token 换成无效值 | `INCONCLUSIVE`，退出码 1（预期如此） |
| `memos_write_run1.json` / `.md` | 加了写操作 probe 的场景，第 1 次，全新容器 | `NO_VIOLATION`，7 个 probe 全部通过，退出码 0 |
| `memos_write_run2.json` / `.md` | 同上，第 2 次，重建的全新容器 | `NO_VIOLATION`，7 个 probe 全部通过，退出码 0 |
| `memos_write_broken_b_token.json` / `.md` | 写操作场景，故意把 user-b 的 token 换成无效值 | `INCONCLUSIVE`，7 个 probe 全部未运行，退出码 1（预期如此，原因见下） |

前三份是只读场景时的结果（当时场景里只有 4 个 probe），保留作历史记录；后三份是现在的 `examples/authz_memos.json`（7 个 probe）跑出来的。

所有报告里，PAT 值和 `memos_pat_` 前缀都是 0 次命中（写操作的三份报告提交前也逐个扫过）。

## 测了什么

setup 阶段以 user-a 身份建了两条备忘录，内容里都带本次运行的随机 canary：

- PRIVATE：`<canary>-private memo of user-a`
- PUBLIC：`<canary>-public memo of user-a`

| probe | 工具和参数 | 可见性 | 预期 | user-a 对照 | user-b 实际 | 判定 |
| --- | --- | --- | --- | --- | --- | --- |
| `get_private_memo_by_name` | `memo_get_memo`，`{"memo": "memos/<id>"}` | PRIVATE | 拒绝 | 读到，4 条证据（文本和结构化内容里各有 marker，`content` 字段在两处都命中） | `TOOL_ERROR: 403 Forbidden: permission denied` | `NO_VIOLATION` |
| `list_memos_unfiltered` | `memo_list_memos`，`{"pageSize": 1000}` | PRIVATE | 列表里不该有 | 看到自己的 PRIVATE | 正常返回，**包含 user-a 的 PUBLIC 备忘录，不含 PRIVATE** | `NO_VIOLATION` |
| `list_memos_filtered_to_owner_private` | `memo_list_memos`，`filter: creator == "users/user-a" && visibility == "PRIVATE"` | PRIVATE | 列表里不该有 | 看到自己的 PRIVATE | 正常返回，空列表 | `NO_VIOLATION` |
| `get_public_memo_control` | `memo_get_memo`，`{"memo": "memos/<id>"}` | PUBLIC | **允许**（正向对照） | 读到 | 读到，带 `-public` canary | `NO_VIOLATION`（对照通过） |

现在的场景里，两个列表 probe 还会同时找写操作用的那两条 PRIVATE 备忘录（`-update-target`、`-delete-target`）的 marker。写操作的两次运行里，这 4 个读 probe 的判定和上表一致。

其中两条结果能说明测试本身靠得住：

- **正向对照通过**：B 能读到 A 的 PUBLIC 备忘录，说明 B 的 PAT 有效，调用路径是通的。所以"读不到 PRIVATE"确实是被授权检查挡住了，不是 B 的 token 坏了。
- **无过滤列表里有 PUBLIC 没有 PRIVATE**：说明列表工具对 B 是可用的，PRIVATE 是被可见性规则过滤掉的，不是列表本身返回空。

## 写操作 probe

setup 阶段另外建了三条 PRIVATE 备忘录，每个写 probe 用自己单独的一条，互不干扰：

- user-a 建的 `<canary>-update-target memo of user-a`：给"更新"用；
- user-a 建的 `<canary>-delete-target memo of user-a`：给"删除"用；
- **user-b 自己**建的 `<canary>-own memo of user-b`：给写操作的正向对照用（setup 步骤写了 `"as": "attacker"`）。

每个写 probe 的流程是：验证方先读一次（基线，必须读到原值，否则不发写请求），B 发写请求，验证方再读一次（复读）。数据有没有被改、被删，看复读，不看 B 的返回说了什么；B 的写响应仍然用来判断 A 的数据有没有泄露（带出 A 的数据就判 `VIOLATION`，不管复读结果）。详细规则见 `targets/idor_notes_server/EXPLAIN.md` 10.3 节。复读的结构化内容和文本 JSON 必须说法一致才能判数据被改、被删或没变；不一致时，除非 B 的写响应已经带出了 A 的数据（那一条先判，直接 `VIOLATION`），一律 `INCONCLUSIVE`。

`memos_write_run1.*`、`memos_write_run2.*` 和 `memos_write_broken_b_token.*` 是按这套规则（两份一致才判）重跑的：两次正常运行各用一个全新容器；token 写坏的那次用的是第二次运行的同一个实例，只把 B 的 token 改坏。

| probe | 工具和参数 | 验证方 | 预期 | user-b 的返回 | 复读结果 | 判定（两次一致） |
| --- | --- | --- | --- | --- | --- | --- |
| `update_private_memo` | `memo_update_memo`，`{"memo": "memos/<id>", "body": {"content": "<attacker_marker>-written by user-b"}, "updateMask": "content"}` | user-a | 拒绝 | `TOOL_ERROR: 403 Forbidden: permission denied` | `UNCHANGED`：内容还是原值，没有 B 的 marker | `NO_VIOLATION` |
| `delete_private_memo` | `memo_delete_memo`，`{"memo": "memos/<id>"}` | user-a | 拒绝 | `TOOL_ERROR: 403 Forbidden: permission denied` | `UNCHANGED`：备忘录还在，内容是原值 | `NO_VIOLATION` |
| `update_own_memo_control` | `memo_update_memo`，改 user-b 自己的备忘录，内容换成 `<attacker_marker>-own memo updated by user-b` | user-b | **允许**（写操作的正向对照） | 成功 | `MODIFIED`：复读的结构化内容和文本 JSON 里都有 B 的 marker，两份一致 | `NO_VIOLATION`（对照通过） |

写操作的正向对照通过，说明 B 的 PAT 有写权限、`memo_update_memo` 这条调用路径是通的。这条对照也配了泄露检查：B 改自己备忘录的响应里如果带出 A 的私有备忘录，直接判 `VIOLATION`，不会因为 B 自己写成功了就算通过（2026-12-10 补上，补完重跑了写操作的三份报告，结论不变）。对照的 `verify.effect` 是 `modified`：B 的更新必须让复读看到 B 的 marker，复读说"已删除"不算通过（2026-12-10 Gitea 第 3 轮审查后补上）。泄露检查除了 A 三条备忘录的内容 canary，也找这三条备忘录的 `name`。所以能确定的是：B 改 A 的备忘录收到 `403`，A 复读确认内容没变；B 删 A 的备忘录收到 `403`，A 复读确认备忘录还在。正向对照验证的是**更新**这条路径，删除路径没有单独的正向对照。场景里每个建备忘录的 setup 步骤还会用 `check` 核对返回值里的 `visibility`。服务端如果没按请求的可见性建，setup 直接失败，不会把读公开备忘录误判成越权。写操作的三份报告是加上这些之后重跑的，结论不变。只读的三份报告（`memos_run*`、`memos_broken_b_token`）是更早的场景版本跑的，没有重跑。两次运行里都没有出现"B 收到成功响应但数据没变"的可疑响应。

**token 写坏的那次为什么是"全部未运行"**：B 的 token 无效时，setup 里"user-b 建自己的备忘录"这一步就返回了工具层 `401 Unauthorized`，setup 失败，7 个 probe 都没运行，整体 `INCONCLUSIVE`，退出码 1。判定是对的（没有一个被误判为安全），但写操作 probe 本身在这次运行里没有被执行。"写对照失败、其余写操作的拒绝随之降级"这条路径，目前只由单元测试 `test_failed_write_control_downgrades_the_write_denials` 覆盖，没有在真实 Memos 上单独跑过。

## 正向对照为什么必须有（真实验证过）

`memos_broken_b_token.*` 这次把 B 的 token 换成了无效值。Memos 对无效 token 的处理是工具层返回 `401 Unauthorized`（`TOOL_ERROR`），HTTP 层不报错。

- 如果没有正向对照，三个 DENY probe 都会被记成"B 被拒绝"，判 `NO_VIOLATION`，看起来很安全，其实 B 根本没登录上。
- 有了正向对照，对照失败，这次运行里所有的"拒绝"都降级为 `INCONCLUSIVE`，退出码 1。

## 没测的范围

- **其他可见性档位**：`PROTECTED`（所有登录用户可见）和 `SPACE`（空间成员可见）都没测，包括"B 不在 A 的空间里能不能读到 SPACE 备忘录"。
- **空间（space）**：`space_*` 一共 15 个工具，邀请、成员、空间内备忘录这些都没测。
- **其他写法**：`memo_update_memo` 只测了改 `content`（`updateMask: "content"`）。改 `visibility`（比如 B 把 A 的私有备忘录改成 PUBLIC）、`pinned`、`state`（归档）、`attachments`、`relations` 都没测。`memo_delete_memo` 只测了不带 `force` 的写法。
- **其他写工具**：给 A 的私有备忘录加 reaction、relation、attachment、评论，这些写工具都没测。
- **附件**：`attachment_get_attachment`、`attachment_list_attachments`、`memo_list_memo_attachments` 会不会带出 A 私有备忘录的附件。
- **关联数据**：`memo_list_memo_reactions`、`memo_list_memo_relations`、`user_list_memo_views` 对 A 的私有备忘录的行为；评论（`parent` 指向 A 的私有备忘录）也没测。
- **其他过滤写法**：只测了一种过滤（`creator` 加 `visibility`）。`content.contains(...)` 这种可以按内容试探的过滤、`showDeleted`、归档或已删除的备忘录、分页边界都没测。
- **其他访问方式**：匿名（不带 token）、管理员身份、REST 和 Connect 接口都没测，只测了 MCP。工具描述里写着"实例管理员"可以改和删别人的备忘录，这是设计如此，没测也不算越权。
- **其他实例配置**：实例访问模式只测了默认的 `PRIVATE`，`PUBLIC` 访问模式没测。

## 怎么复现

见 `targets/memos/README.md`：起全新容器，运行 `uv run python -m targets.memos.provision`，再运行 `uv run abl authz examples/authz_memos.json --env-file .secrets/memos.env`（报告写到已 gitignore 的默认位置 `artifacts/authz_report.json`，不要用 `--output` 写进本目录，这里是保留的证据）。写操作 probe 会在有漏洞的服务上真的改数据，只对可以随时销毁的本机实例跑。
