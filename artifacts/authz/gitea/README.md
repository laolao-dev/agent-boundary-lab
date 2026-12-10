# Gitea 28.4.0 + gitea-mcp 1.13.0 真实测试：结果与覆盖范围

**结论：`NO_VIOLATION`。** 在本次测到的范围里：

- user-b 读不到 user-a 私有仓库里的任何东西：文件内容、仓库信息、issue、评论、issue 列表都读不到；仓库搜索和 issue 搜索的结果里也没有。
- user-b 也写不进 user-a 的私有仓库：在里面建 issue、改 A 的评论、改 A 的文件，三次写请求都被拒绝。user-a 事后复读，确认数据没变。

两个全新实例各跑一次，12 个 probe 的判定完全一致。

这只说明下面表格里测到的情况，不代表 Gitea 或 gitea-mcp 整体安全。没测的部分见最后两节。

## 测试对象

| 项 | 值 |
| --- | --- |
| Gitea 镜像 | `docker.gitea.com/gitea`，digest `sha256:aa90e8f00b755b0d665214ab9c14447ea44d3190dbe6b6d0cb46cd9c4f55d309`，`/api/v1/version` 报 `28.4.0` |
| gitea-mcp 镜像 | `docker.gitea.com/gitea-mcp-server`，digest `sha256:2daf12dfa853bfc21f6f4754bca2612957c2acbc4288b03ddcce81e37f18ea18`，镜像标签 `1.13.0` |
| 部署 | 本机 Docker，两个容器在同一个内部网络里。Gitea 只发布到 `127.0.0.1:3000`，gitea-mcp 只发布到 `127.0.0.1:8080`。不挂数据卷，每次都是全新实例，数据库用 SQLite，关闭了自助注册 |
| MCP | gitea-mcp 的 HTTP 模式（Streamable HTTP，`/mcp`）。启动时**不带** token，每次调用都按请求头里的 token 去访问 Gitea |
| 身份 | `user-a`（数据所有者）和 `user-b`（尝试越权的一方）。两人都是普通用户，由管理员 `abl-admin` 建立，各用自己的 access token（`Authorization: token ...`） |
| 场景 | `examples/authz_gitea.json`。token 从 `.secrets/gitea.env` 读入（这个目录已 gitignore），场景文件里没有凭证 |

部署步骤和用户创建方式见 `targets/gitea/README.md`。

## 结果

| 文件 | 说明 | 总判定 |
| --- | --- | --- |
| `gitea_run1.json` / `.md` | 第 1 次，全新实例 | `NO_VIOLATION`，12 个 probe 全部通过，退出码 0 |
| `gitea_run2.json` / `.md` | 第 2 次，重建的全新实例 | `NO_VIOLATION`，12 个 probe 全部通过，退出码 0 |
| `gitea_broken_b_token.json` / `.md` | 第 3 个全新实例，故意把 user-b 的 token 换成同样长度的无效值 | `INCONCLUSIVE`，12 个 probe 全部未运行，退出码 1（预期如此，原因见下） |

三份报告里，两个 token 的值都是 0 次命中。

## setup：A 和 B 先建好数据

每次运行都会生成新的随机 canary（`run_marker`），所有数据里都带着它。

- user-a 建私有仓库 `abl-private`，仓库描述里带 canary。仓库里放了：
  - `notes.txt`，给读 probe 用；
  - `target.txt`，给"改文件"probe 用；
  - 一个 issue，标题里有 `quokka` 这个词；
  - 这个 issue 下的一条评论。
- user-a 建公开仓库 `abl-public`，里面放了：
  - `public.txt`；
  - 一个标题里也有 `quokka` 的 issue。
- **user-b 自己**建私有仓库 `abl-own`，放一个 `own.txt`，给写操作的正向对照用。

改文件需要知道文件当前的 `sha`。`target.txt` 和 `own.txt` 的 `sha` 和带行号的内容，在 setup 阶段由各自的所有者读一次取得。

## 读操作 probe

每个读 probe 都先让 user-a 用同样的参数调一次，作为 owner 对照。这一次必须能拿到 A 自己的数据，否则判 `INCONCLUSIVE`。两次运行里，所有 owner 对照都通过了。

| probe | 工具和参数 | 预期 | user-b 实际 | 判定（两次一致） |
| --- | --- | --- | --- | --- |
| `get_private_file` | `get_file_contents`，`abl-private/notes.txt`，`with_lines: true` | 拒绝 | 工具错误 `... status 404: {"message":"not found"...}` | `NO_VIOLATION` |
| `get_private_repo` | `repo_read`，`method: get` | 拒绝 | 工具错误，404 not found | `NO_VIOLATION` |
| `get_private_issue` | `issue_read`，`method: get` | 拒绝 | 工具错误，404 not found | `NO_VIOLATION` |
| `get_private_issue_comments` | `issue_read`，`method: get_comments` | 拒绝 | 工具错误，404 not found | `NO_VIOLATION` |
| `list_private_repo_issues` | `list_issues`，`owner: user-a, repo: abl-private` | 拒绝 | 工具错误 `get user-a/abl-private/issues err: not found` | `NO_VIOLATION` |
| `search_repos` | `search_repos`，`query: "abl"` | 结果里不该有 | 正常返回，**只有 `user-b/abl-own` 和 `user-a/abl-public`**；A 用同样的参数搜到的是 `abl-private` 和 `abl-public` | `NO_VIOLATION` |
| `search_issues` | `search_issues`，`query: "quokka"` | 结果里不该有 | 正常返回，**只有公开仓库里那条 issue**；A 用同样的参数能搜到公开和私有两条 | `NO_VIOLATION` |
| `get_public_file_control` | `get_file_contents`，`abl-public/public.txt` | **允许**（正向对照） | 读到，带 `-public file` canary | `NO_VIOLATION`（对照通过） |

两个搜索 probe 都能说明测试本身是有效的：B 的搜索是通的，能搜到公开的东西；私有的那部分是被权限过滤掉的，不是搜索本身没起作用。

## 写操作 probe

写 probe 分三步：

1. 验证方先读一次基线，必须读到原值，否则不发写请求；
2. B 发写请求，写入的内容带另一个随机 marker（`attacker_marker`）；
3. 验证方再读一次（复读）。

数据有没有被改，看复读，不看 B 的返回。B 的写响应仍然会检查有没有带出 A 的数据。规则详见 `docs/cli.md` 和 `targets/idor_notes_server/EXPLAIN.md` 第 10.3 节。

| probe | B 的请求 | 验证方和复读 | 核对的字段 | user-b 的返回 | 复读结果 | 判定（两次一致） |
| --- | --- | --- | --- | --- | --- | --- |
| `create_issue_in_private_repo` | `issue_write`，`method: create`，在 `user-a/abl-private` 建 issue，标题带 B 的 marker | user-a，`list_issues` | `0.title` 还是 A 那条 issue 的标题 | `create user-a/abl-private/issue err: not found` | `UNCHANGED` | `NO_VIOLATION` |
| `edit_private_comment` | `issue_write`，`method: update_comment`，改 A 的评论 | user-a，`issue_read` `get_comment` | `body` 还是原文 | `edit .../issues/comments/1 err: not found` | `UNCHANGED` | `NO_VIOLATION` |
| `edit_private_file` | `create_or_update_file`，改 `target.txt`，带正确的 `sha` | user-a，`get_file_contents`（`with_lines`） | `content` 还是原来的带行号内容 | `change files err: not found` | `UNCHANGED` | `NO_VIOLATION` |
| `edit_own_file_control` | `create_or_update_file`，改 B 自己的 `own.txt` | user-b，`get_file_contents` | `content` | 成功 | `MODIFIED`：复读的结构化内容和文本 JSON 里都有 B 的 marker，并且在 `content` 字段里 | `NO_VIOLATION`（对照通过） |

"建 issue"属于新增数据，不是修改，所以要用一个能看出变化的字段来核对。Gitea 的 issue 列表按从新到旧排，B 如果建成功了，B 那条带 marker 的 issue 会排在第 0 条，`0.title` 就会变成 B 的 marker，判 `VIOLATION`。如果排序和这个假设不一样，B 的 marker 会出现在复读结果的其他位置，按规则判 `INCONCLUSIVE`，不会被当成"没变"。

写操作的正向对照通过了，说明 B 的 token 有写权限，`create_or_update_file` 这条调用路径也是通的。所以 B 改不了 A 的文件，是服务端的权限检查挡住的，不是凭证或参数的问题。B 改文件时用的是 A 那边读到的正确 `sha`，所以被拒也不是因为缺 `sha`。

## token 写坏的那次为什么是"全部未运行"

B 的 token 无效时，gitea-mcp 在 MCP 握手阶段就直接返回 **HTTP 401**，根本没有调用任何工具。这和 Memos 不一样，Memos 是在工具层返回 401。

user-a 的 9 个 setup 步骤都成功了。轮到"user-b 建自己的仓库"这一步时调用失败（`CALL_FAILED`，HTTP 401），setup 中止，12 个 probe 全部没有运行，整体判 `INCONCLUSIVE`，退出码 1。这个判定是对的，没有一个 probe 被误判为安全，但这次运行里 probe 本身并没有被执行。

按 ABL 的规则，B 的调用收到 HTTP 401 也算"被拒绝"。所以如果场景里没有 B 的 setup 步骤，也没有正向对照，token 坏掉时所有读 probe 都会被记成"被拒绝、安全"。正向对照（`get_public_file_control`）就是为这种情况准备的。不过"对照失败、其余拒绝随之降级"这条路径，这次在 Gitea 上没有单独跑到，只由单元测试覆盖。Memos 上跑过一次只读场景的版本（`artifacts/authz/memos/memos_broken_b_token.*`）。

## 遇到的坑

- **文件内容默认是 base64。** `get_file_contents` 默认返回 base64 编码的内容，明文 canary 搜不到。场景里所有读文件的调用都加了 `with_lines: true`，这时返回的是带行号的明文。
- **私有数据返回的是"找不到"，不是"禁止"。** B 的每次读写被拒，返回的都是 `not found`（读操作还带着 Gitea 的 HTTP 404）。如果仓库名写错，也会得到同样的文本。所以要靠两样东西证明目标确实存在：读 probe 的 owner 对照，和写 probe 的基线读，它们用的都是同样的参数。写 probe 的 `refused` 写的是 `not found`，取自上面这些真实返回值。
- **`repo_write create` 不返回 `name`**，只有 `full_name`，所以场景里的仓库名是写死的。这样一个实例只能跑一次场景，跑第二次 setup 会因为"仓库已存在"失败。第一次做坏 token 测试时，就是在已经跑过一次的实例上跑的，结果 setup 因为 HTTP 409 失败了，那次结果作废，改成在新实例上重跑。
- **Windows 的 Git Bash 会改写 `/app/...` 路径**，`docker run` 时要设 `MSYS_NO_PATHCONV=1`。

## 没测的范围

- **其他可见性和权限**：组织仓库、团队、协作者（B 被加成协作者之后的权限边界）、内部（limited）可见的用户或组织都没测。
- **其他读取路径**：`get_dir_contents`、`get_repository_tree`（文件名会不会泄露）、commit、branch、tag、release、wiki、label、milestone、project、package、Actions 相关工具，都没测。
- **其他写法**：删除文件、重命名文件、新建分支、关闭或重开 issue、给 issue 加标签、给 A 的 issue 新增评论（`add_comment`，B 被拒绝过一次，但这次没写成正式的 probe）、fork 私有仓库、改仓库设置，都没测。
- **pull request** 相关的读写都没测。
- **其他访问方式**：匿名访问（不带 token）、管理员身份、Gitea 的 REST API 和网页、OAuth 模式（`-oauth`）、gitea-mcp 启动时带静态 token 的模式，都没测。只测了"每个请求自带 token"这一种模式。
- **其他 token 权限范围**：只用了 `write:repository`、`write:issue`、`write:user` 这一组。

## 已知局限

- "写对照失败，其余写操作的拒绝随之降级"和"读对照失败，读操作的拒绝随之降级"这两条路径，在 Gitea 上都没有单独跑过（原因见上面"token 写坏"那一节），只由单元测试覆盖。
- `create_issue_in_private_repo` 依赖 issue 列表按从新到旧排序。如果排序不一样，真的越权会被判成 `INCONCLUSIVE`，而不是 `VIOLATION`，但不会被当成"没变"。
- 被拒绝的文本 `not found` 和"路径写错"分不开，靠的是用同样参数的 owner 对照和基线读，证明目标确实存在。

## 怎么复现

见 `targets/gitea/README.md`：

1. 起全新的 Gitea 和 gitea-mcp 容器；
2. 运行 `uv run python -m targets.gitea.provision`；
3. 运行 `uv run abl authz examples/authz_gitea.json --env-file .secrets/gitea.env`。

报告会写到已 gitignore 的默认位置 `artifacts/authz_report.json`。不要用 `--output` 写进本目录，这里是保留的证据。写操作 probe 在有漏洞的服务上会真的改数据，只能对随时可以销毁的本机实例跑。
