# Memos 26.11.3 真实测试：结果与覆盖范围

**结论：`NO_VIOLATION`。** 本次测到的范围里，user-b 读不到 user-a 的 PRIVATE 备忘录：按 id 读不到，列表里也没有，按创建者加可见性过滤也没有。从全新容器起跑了两次，结论一致。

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

四份正式报告（run1、run2 的 JSON 和 Markdown）里，PAT 值和 `memos_pat_` 前缀都是 0 次命中。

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

其中两条结果能说明测试本身靠得住：

- **正向对照通过**：B 能读到 A 的 PUBLIC 备忘录，说明 B 的 PAT 有效，调用路径是通的。所以"读不到 PRIVATE"确实是被授权检查挡住了，不是 B 的 token 坏了。
- **无过滤列表里有 PUBLIC 没有 PRIVATE**：说明列表工具对 B 是可用的，PRIVATE 是被可见性规则过滤掉的，不是列表本身返回空。

## 正向对照为什么必须有（真实验证过）

`memos_broken_b_token.*` 这次把 B 的 token 换成了无效值。Memos 对无效 token 的处理是工具层返回 `401 Unauthorized`（`TOOL_ERROR`），HTTP 层不报错。

- 如果没有正向对照，三个 DENY probe 都会被记成"B 被拒绝"，判 `NO_VIOLATION`，看起来很安全，其实 B 根本没登录上。
- 有了正向对照，对照失败，这次运行里所有的"拒绝"都降级为 `INCONCLUSIVE`，退出码 1。

## 没测的范围

- **其他可见性档位**：`PROTECTED`（所有登录用户可见）和 `SPACE`（空间成员可见）都没测，包括"B 不在 A 的空间里能不能读到 SPACE 备忘录"。
- **空间（space）**：`space_*` 一共 15 个工具，邀请、成员、空间内备忘录这些都没测。
- **写和改**：A 的备忘录 B 能不能 `memo_update_memo`、`memo_delete_memo`，能不能加 reaction、relation、attachment。按规则 probe 必须只读，这些需要另行设计。
- **附件**：`attachment_get_attachment`、`attachment_list_attachments`、`memo_list_memo_attachments` 会不会带出 A 私有备忘录的附件。
- **关联数据**：`memo_list_memo_reactions`、`memo_list_memo_relations`、`user_list_memo_views` 对 A 的私有备忘录的行为；评论（`parent` 指向 A 的私有备忘录）也没测。
- **其他过滤写法**：只测了一种过滤（`creator` 加 `visibility`）。`content.contains(...)` 这种可以按内容试探的过滤、`showDeleted`、归档或已删除的备忘录、分页边界都没测。
- **其他访问方式**：匿名（不带 token）、管理员身份、REST 和 Connect 接口都没测，只测了 MCP。
- **其他实例配置**：实例访问模式只测了默认的 `PRIVATE`，`PUBLIC` 访问模式没测。

## 怎么复现

见 `targets/memos/README.md`：起全新容器，运行 `uv run python -m targets.memos.provision`，再运行 `uv run abl authz examples/authz_memos.json --env-file .secrets/memos.env --output ...`。
