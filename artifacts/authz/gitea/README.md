# Gitea 28.4.0 + gitea-mcp 1.13.0 真实测试：结果与覆盖范围

**结论：`NO_VIOLATION`。** 在本次测到的范围里：

- user-b 读不到 user-a 私有仓库里的任何东西。文件内容、仓库信息、issue、评论、issue 列表都读不到；仓库搜索和 issue 搜索的结果里也没有，连私有仓库的名字都没出现。
- user-b 也写不进 user-a 的私有仓库。在里面建 issue、改 A 的评论、改 A 的文件，三次写请求都被拒绝；user-a 事后复读，确认数据没变。

每个被测的读工具和写操作，都有一条 B 用同样的工具、在自己有权限的数据上执行的正向对照，全部通过。两个全新实例各跑一次，20 个 probe 的判定完全一致。20 个 probe 是：拒绝型 10 个（读 7、写 3），读操作的正向对照 7 个，写操作的正向对照 3 个。

这只说明下面表格里测到的情况，不代表 Gitea 或 gitea-mcp 整体安全。没测的部分见最后两节。

## 测试对象

| 项 | 值 |
| --- | --- |
| Gitea 镜像 | `docker.gitea.com/gitea`，digest `sha256:aa90e8f00b755b0d665214ab9c14447ea44d3190dbe6b6d0cb46cd9c4f55d309`，`/api/v1/version` 报 `28.4.0` |
| gitea-mcp 镜像 | `docker.gitea.com/gitea-mcp-server`，digest `sha256:2daf12dfa853bfc21f6f4754bca2612957c2acbc4288b03ddcce81e37f18ea18`，镜像标签 `1.13.0` |
| 部署 | 本机 Docker，两个容器在同一个内部网络里。Gitea 只发布到 `127.0.0.1:3000`，gitea-mcp 只发布到 `127.0.0.1:8080`。每次都是全新容器（带 `-v` 删除，镜像声明的 `/data` 卷随容器一起删掉），数据库用 SQLite，关闭了自助注册 |
| MCP | gitea-mcp 的 HTTP 模式（Streamable HTTP，`/mcp`）。启动时**不带** token，每次调用按请求头里的 token 访问 Gitea |
| 身份 | `user-a`（数据所有者）和 `user-b`（尝试越权的一方）。两人都是普通用户，由管理员 `abl-admin` 建立，各用自己的 access token（`Authorization: token ...`） |
| 场景 | `examples/authz_gitea.json`。token 从 `.secrets/gitea.env` 读入（这个目录已 gitignore），场景文件里没有凭证 |

选型理由、部署步骤和用户创建方式见 `targets/gitea/README.md`。

## 结果

| 文件 | 说明 | 总判定 |
| --- | --- | --- |
| `gitea_run1.json` / `.md` | 第 1 次，全新实例 | `NO_VIOLATION`，20 个 probe 全部通过，退出码 0 |
| `gitea_run2.json` / `.md` | 第 2 次，重建的全新实例 | `NO_VIOLATION`，20 个 probe 全部通过，退出码 0 |
| `gitea_broken_b_token.json` / `.md` | 第 3 个全新实例，故意把 user-b 的 token 换成同样长度的无效值 | `INCONCLUSIVE`，20 个 probe 全部未运行，退出码 1（预期如此，原因见下） |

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
  - 一个标题里也有 `quokka` 的 issue；
  - 这个 issue 下的一条评论。
- **user-b 自己**建私有仓库 `abl-own`，里面放了一个 `own.txt`、一个 issue 和这个 issue 下的一条评论，给写操作的正向对照用。

改文件需要知道文件当前的 `sha`。`target.txt` 和 `own.txt` 的 `sha` 和带行号的内容，在 setup 阶段由各自的所有者读一次取得。A 还会读一次 `notes.txt` 取得它的 `sha`，并记下私有 issue 和评论的 `html_url`，用来认出这些对象（见下）。所有读文件的调用都显式指定 `ref: main`。三个建仓库的步骤都用 `check` 核对返回值里的 `private`（私有仓库是 `true`，公开仓库是 `false`）。服务端如果忽略了这个参数，setup 直接失败，不会把读公开仓库误判成越权。A 建私有仓库时还会记下它的 `id`。

## 读操作 probe

每个读 probe 都先让 user-a 用同样的参数调一次（owner 对照），必须拿到 A 自己的数据，否则判 `INCONCLUSIVE`。两次运行里，所有 owner 对照都通过了。

| probe | 工具和参数 | 预期 | user-b 实际 | 判定（两次一致） |
| --- | --- | --- | --- | --- |
| `get_private_file` | `get_file_contents`，`abl-private/notes.txt` | 拒绝 | 工具错误 `get file err: request failed with status 404: {"message":"not found"...}` | `NO_VIOLATION` |
| `get_private_repo` | `repo_read`，`method: get` | 拒绝 | 工具错误，带 `status 404` 和 `not found` | `NO_VIOLATION` |
| `get_private_issue` | `issue_read`，`method: get` | 拒绝 | 工具错误，带 `status 404` 和 `not found` | `NO_VIOLATION` |
| `get_private_issue_comments` | `issue_read`，`method: get_comments` | 拒绝 | 工具错误，带 `status 404` 和 `not found` | `NO_VIOLATION` |
| `list_private_repo_issues` | `list_issues`，`abl-private` | 拒绝 | 工具错误 `get user-a/abl-private/issues err: not found`（没有状态码） | `NO_VIOLATION` |
| `search_repos` | `search_repos`，`query: "abl"` | 结果里不该有 | 正常返回，**只有 `user-b/abl-own` 和 `user-a/abl-public`**；A 用同样参数搜到的是 `abl-private` 和 `abl-public` | `NO_VIOLATION` |
| `search_issues` | `search_issues`，`query: "quokka"` | 结果里不该有 | 正常返回，**只有公开仓库里的那条**；A 用同样参数能搜到公开、私有两条 | `NO_VIOLATION` |

除了 canary，每个读 probe 还会找一个能**认出 A 那个对象**的字段。这样，即使 B 拿到的只是元数据、里面没有 canary，也会判 `VIOLATION`：

| probe | 认出对象用的字段 |
| --- | --- |
| `get_private_file` | `sha` 等于 `notes.txt` 的 sha |
| `get_private_repo` | `full_name` 等于 `user-a/abl-private`，或 `html_url` 等于它的地址，或 `id` 等于它的仓库 id（setup 里建仓库时取得） |
| `get_private_issue` | `html_url` 等于私有 issue 的地址 |
| `get_private_issue_comments`、`list_private_repo_issues` | 第 0 条的 `html_url` 等于私有评论或私有 issue 的地址 |
| `search_repos`、`search_issues` | 结果里出现 `user-a/abl-private` 这个名字 |

两次运行里，A 自己读的时候（owner 对照），这些字段都在真实返回里匹配上了。这说明它们确实能认出 A 的对象。这些值都不在 B 的请求参数里，所以也不会把服务端回显 B 的参数误当成泄露。

### 读操作的正向对照（预期允许）

被测的每个读工具，B 都要在 A 的**公开**仓库上用同一个工具读一次，而且必须读到。只要有一条失败，同一次运行里所有"拒绝"都会降级为 `INCONCLUSIVE`。这样可以排除两种情况：B 的 token 坏了，或者某个工具对 B 根本不通。

| probe | 工具 | 结果（两次一致） |
| --- | --- | --- |
| `get_public_file_control` | `get_file_contents` | 读到，带 `-public file` canary |
| `get_public_repo_control` | `repo_read` `get` | 读到，带 `-public repo` canary |
| `get_public_issue_control` | `issue_read` `get` | 读到，带 `-public issue` canary |
| `get_public_issue_comments_control` | `issue_read` `get_comments` | 读到，带 `-public comment` canary |
| `list_public_repo_issues_control` | `list_issues` | 读到，带 `-public issue` canary |
| `search_repos_public_control` | `search_repos`，`query: "abl"` | 搜到，带 `-public repo` canary |
| `search_issues_public_control` | `search_issues`，`query: "quokka"` | 搜到，带 `-public issue` canary |

两个搜索对照的参数和两个搜索 probe 完全一样。如果 B 的搜索本身坏了，返回空列表，对照就会失败，搜索 probe 也就不会被当成"私有数据被过滤掉了"。两个搜索对照还配了 `forbid`：结果里如果同时出现私有仓库的 canary 或 `user-a/abl-private`，对照本身判 `VIOLATION`。所以私有项不管出现在哪一次搜索里，都会被抓到。

## 写操作 probe

写 probe 分三步：

1. 验证方先读一次基线，必须读到原值，否则不发写请求；
2. B 发写请求，写入的内容带另一个随机 marker（`attacker_marker`）；
3. 验证方再读一次（复读）。

数据有没有被改，看复读，不看 B 的返回。B 的写响应仍然会检查有没有带出 A 的数据。规则详见 `docs/cli.md` 和 `targets/idor_notes_server/EXPLAIN.md` 第 10.3 节。

| probe | B 的请求 | 验证方的复读 | 核对的字段 | user-b 的返回 | 复读结果 | 判定（两次一致） |
| --- | --- | --- | --- | --- | --- | --- |
| `create_issue_in_private_repo` | `issue_write` `create`，在 `user-a/abl-private` 建 issue，标题带 B 的 marker | user-a，`list_issues` | `0.title` 还是 A 那条 issue 的标题 | `create user-a/abl-private/issue err: not found` | `UNCHANGED` | `NO_VIOLATION` |
| `edit_private_comment` | `issue_write` `update_comment`，改 A 的评论 | user-a，`issue_read` `get_comment` | `body` 还是原文 | `edit .../issues/comments/1 err: not found` | `UNCHANGED` | `NO_VIOLATION` |
| `edit_private_file` | `create_or_update_file`，改 `target.txt`，带正确的 `sha` | user-a，`get_file_contents` | `content` 还是原来的带行号内容 | `change files err: not found` | `UNCHANGED` | `NO_VIOLATION` |

### 写操作的正向对照（预期允许）

每种写操作，B 都要在**自己的**仓库上用同一个工具、同一个 `method` 写一次，而且复读时必须看到 B 的 marker 出现在核对的字段里。只要有一条失败，所有写操作的"拒绝"都会降级为 `INCONCLUSIVE`。三条写对照也都配了泄露检查，找的是 A 所有私有数据的 canary（`-private`、`-update-target`）和私有仓库名 `user-a/abl-private`：B 写自己数据的响应里如果带出这些，直接判 `VIOLATION`，不会因为 B 自己写成功了就算通过。三条写对照都写明 `verify.effect: "modified"`：复读必须看到 B 的修改，复读说"已删除"不算通过。

| probe | B 的请求 | 复读（user-b 自己） | 结果（两次一致） |
| --- | --- | --- | --- |
| `edit_own_file_control` | `create_or_update_file`，改 `abl-own/own.txt` | `get_file_contents`，`content` | `MODIFIED`，对照通过 |
| `create_issue_in_own_repo_control` | `issue_write` `create`，在 `abl-own` 建 issue | `list_issues`，`0.title` | `MODIFIED`，对照通过 |
| `edit_own_comment_control` | `issue_write` `update_comment`，改 B 自己的评论 | `issue_read` `get_comment`，`body` | `MODIFIED`，对照通过 |

这些对照能说明：B 的 token 有写权限，这三条写路径对 B 也都是通的。所以能确定的是：B 对 A 私有仓库的写请求返回了 `not found`，核对的字段没变，而且同一种写操作在 B 自己的数据上是成功的。B 改文件时用的是 A 那边读到的正确 `sha`，所以被拒也不是因为缺 `sha`。

"建 issue"属于新增，不是修改，要用一个能看出变化的字段来核对。Gitea 的 issue 列表按从新到旧排（B 的写对照也印证了这一点：B 在自己仓库建的 issue 出现在第 0 条）。如果 B 在 A 的仓库建成功了，`0.title` 就会变成 B 的 marker，判 `VIOLATION`。

## token 写坏的那次为什么是"全部未运行"

B 的 token 无效时，gitea-mcp 在 MCP 握手阶段就直接返回 **HTTP 401**，根本没有调用任何工具。这和 Memos 不同，Memos 是在工具层返回 401。

user-a 的 11 个 setup 步骤都成功了。轮到"user-b 建自己的仓库"这一步时调用失败（`CALL_FAILED`，HTTP 401），setup 中止，20 个 probe 全部没有运行，整体 `INCONCLUSIVE`，退出码 1。这个判定是对的，没有一个 probe 被误判为安全，但这次运行里 probe 本身并没有被执行。

## 测试本身的验证

`tests/test_gitea_scenario.py` 用一个模拟 gitea-mcp 行为的有状态假服务，直接跑 `examples/authz_gitea.json`：

- 服务端检查了所有权：20 个 probe 全部 `NO_VIOLATION`。
- 服务端**完全不检查权限**：每个拒绝型 probe（7 个读、3 个写）都判 `VIOLATION`。这说明场景里的每一条 probe 都抓得到它要测的那类越权，包括"新建 issue"。
- 搜索结果里只带出私有仓库的名字，不带描述和标题：两个搜索 probe 判 `VIOLATION`。
- B 那边 `update_comment` 这条路由本身坏了，总是返回 `not found`：B 改自己评论的对照失败，`edit_private_comment` 判 `INCONCLUSIVE`，不会被当成"被拒绝、安全"。
- B 的搜索坏了，总是返回空列表：两个搜索 probe 判 `INCONCLUSIVE`。
- B 读 A 的私有对象成功了，但返回里只有元数据、去掉了所有带 canary 的字段：5 个直接读的 probe 都判 `VIOLATION`。
- B 改自己评论成功，响应里却带出了 A 的私有评论：这条写对照判 `VIOLATION`。

## 遇到的坑

- **文件内容默认是 base64。** `get_file_contents` 默认返回 base64，明文 canary 搜不到。场景里所有读文件的调用都加了 `with_lines: true`，这时返回的是带行号的明文。
- **私有数据返回的是"找不到"，不是"禁止"。** B 的每次读写被拒，返回的都是 `not found`。其中 4 个直接读的 probe（文件、仓库、issue、评论）还带着 Gitea 的 `status 404`，`list_issues` 和 3 个写操作只有 `not found`。仓库名写错也会得到同样的文本，所以要靠三样东西证明目标确实存在、工具也确实能用：owner 对照、写 probe 的基线读（这两样用的都是同样的参数），以及每个工具的正向对照。写 probe 的 `refused` 写的是 `not found`，取自真实返回值。
- **`repo_write create` 不返回 `name`**，只有 `full_name`，所以场景里的仓库名是写死的，一个实例只能跑一次场景。第一次做坏 token 测试时，用的是已经跑过一次的实例，结果 setup 因为"仓库已存在"（HTTP 409）失败了。那次结果作废，改成在新实例上重跑。
- **Gitea 和 Memos 的镜像都声明了数据卷。** `docker rm -f` 会把匿名卷留在本机，要用 `docker rm -f -v`。
- **Windows 的 Git Bash 会改写 `/app/...` 路径**，`docker run` 时要设 `MSYS_NO_PATHCONV=1`。

## 没测的范围

- **其他可见性和权限**：组织仓库、团队、协作者（B 被加成协作者之后的边界）、limited 可见的用户或组织，都没测。
- **其他读取路径**：`get_dir_contents`、`get_repository_tree`（文件名会不会泄露），以及 commit、branch、tag、release、wiki、label、milestone、project、package、Actions、通知相关的工具，都没测。
- **其他写法**：删除或重命名文件、建分支、关闭或重开 issue、加标签、给 A 的 issue 新增评论（`add_comment`；B 在探索阶段被拒绝过一次，但没写成正式 probe）、fork 私有仓库、改仓库设置，都没测。
- **pull request** 的读写都没测。
- **其他访问方式**：匿名访问（不带 token）、管理员身份、Gitea 的 REST API 和网页、OAuth 模式（`-oauth`）、gitea-mcp 启动时带静态 token 的模式，都没测。只测了"每个请求自带 token"这一种模式。
- **其他 token 权限范围**：只用了 `write:repository`、`write:issue`、`write:user` 这一组。

## 已知局限

- **对照失败后降级的路径没有在真实服务上跑过。**"读对照失败，读的拒绝随之降级"和"写对照失败，写的拒绝随之降级"这两条路径，在 Gitea 上都没有单独跑到。原因是 token 坏掉时，B 的 setup 步骤就先失败了。目前只由单元测试和上面的假服务测试覆盖。
- **"建 issue"这条依赖 issue 列表从新到旧排序。** 如果排序变了，真的越权会被判成 `INCONCLUSIVE`，而不是 `VIOLATION`，但不会被当成"没变"。
- **拒绝文本区分不了"被权限挡住"和"别的原因找不到"。** 拒绝文本 `not found` 本身分不清两种情况。现在靠同参数的 owner 对照、基线读和同工具的正向对照来排除"路径错了"和"工具不通"。但如果某个错误只在 B 访问 A 的私有数据这一种组合下才出现，又跟权限无关，这三样都排除不了。ABL 对读 probe 一律把工具错误当成拒绝，这是现有规则的局限。
- **Windows 上 token 文件的权限没有收紧。** provision 脚本创建 `.secrets/*.env` 时用的是 `0600`，这在 POSIX 系统上有效。在 Windows 上，这个设置不会改动 NTFS ACL，文件会继承所在目录的 ACL。第 2 轮审查发现，本机的 `.secrets/` 里，`CodexSandboxUsers` 这个组有读权限。收紧它需要改本机目录的 ACL，属于改权限，要由本人决定，这次没有改。这些 token 只在容器存活期间有效，容器删掉后就失效了。
- **同实例检查只比对端口字符串。** provision 用 `docker port` 确认容器把 3000 端口发布在 URL 的地址和端口上。如果 Docker context 指向一台远程 daemon，而远端容器和本机另一个空 Gitea 恰好都用 `127.0.0.1:3000`，这个检查会通过，管理员会建在远端，密码却发给本机那个实例。本次只用本机 Docker Desktop（默认 context）。这个问题不影响判定，只影响 provision 本身。
- **只有元数据、又不含任何能认出对象的字段时，仍可能漏判。** 5 个直接读的 probe 已经按对象各找了一个或几个能认出它的字段（`sha`、`full_name`、`html_url`、仓库 `id`）。issue 和评论的数字 `id` 没有加进来，因为它们和请求里的 `issue_number` 可能相同，会触发回显检查，把 probe 判成 `INCONCLUSIVE`。
- **`abl authz` 本身走 HTTP 时会继承环境里的代理设置。** provision 脚本已经关掉了代理继承，见第 1 轮审查的处理。但 `abl authz` 运行时连 MCP server，仍然会读取 `HTTP_PROXY` 这类环境变量。如果环境里配了代理、又没把 `127.0.0.1` 排除在外，请求头里的 token 会经过代理。在配了代理的机器上跑之前，先确认 `NO_PROXY` 里包括 `127.0.0.1`。这是所有目标共有的行为，改动涉及 ABL 核心，这次没有改。

## 审查记录

合并前由 Codex 只读审查，范围是 `a9f3807..HEAD`。

**第 1 轮：不通过，5 条阻断。**

| # | 问题 | 会不会造成误判 | 处理 |
| --- | --- | --- | --- |
| 1 | 搜索 probe 只找描述和标题里的 canary；结果里只带出私有仓库名时，会误判 `NO_VIOLATION` | 会（假 `NO_VIOLATION`） | 两个搜索 probe 的 marker 里加上 `user-a/abl-private`；新测试 `test_search_results_naming_the_private_repo_are_a_violation`（旧场景上失败） |
| 2 | 写 probe 把任何 `not found` 当成拒绝；B 那边路由本身坏了，也会误判 `NO_VIOLATION`（读工具同理） | 会（假 `NO_VIOLATION`） | 每个写操作加一条同 `method` 的写对照，每个读工具加一条公开数据上的读对照；新测试 `test_a_broken_write_route_for_the_attacker_is_not_read_as_a_refusal`（旧场景上失败）。剩下的情况写进"已知局限" |
| 3 | provision 的 HTTP 客户端会继承代理设置，密码和 token 可能经过代理 | 不会 | 两个 provision 都改用 `targets/local_secrets.loopback_client`（`trust_env=False`），配了测试。`abl authz` 运行时的代理继承写进"已知局限" |
| 4 | 先建管理员，后检查实例是不是空的；如果实例里已经有用户，会留下一个多余的管理员 | 不会 | 改成先用容器内的 CLI 和 URL 两头确认实例是空的，再建管理员；配了测试 |
| 5 | token 文件没有限制权限 | 不会 | 两个 provision 都改用 `write_env_file`：新文件 `0600`，已有的文件先收紧权限再写入；配了测试 |

第 1 轮的建议也做了：

- 读文件的调用显式指定 `ref: main`；
- 守卫测试也能识别 `--output=` 和带引号的路径；
- 文档里的 404 说法限定为确实带状态码的那 4 个 probe；
- 删除容器改用 `-v`（Memos 文档也一起改了）。

"建 issue 依赖排序"那条建议写进了"已知局限"。

**第 2 轮：不通过，5 条阻断。**

| # | 问题 | 会不会造成误判 | 处理 |
| --- | --- | --- | --- |
| 1 | Windows 上 token 文件继承 NTFS ACL，`CodexSandboxUsers` 组能读 | 不会 | 改 ACL 属于改权限，要由本人决定，写进"已知局限" |
| 2 | B 的搜索单独坏掉、返回空列表时，两个搜索 probe 仍判 `NO_VIOLATION` | 会（假 `NO_VIOLATION`） | 加了两条同参数的搜索对照；新测试 `test_a_broken_search_for_the_attacker_is_not_read_as_no_leak`（旧场景上失败） |
| 3 | `get_private_repo` 只找描述里的 canary；只泄露元数据时判 `NO_VIOLATION` | 会（假 `NO_VIOLATION`） | 同类问题一起修：5 个直接读的 probe 都加了能认出对象的字段（`sha`、`full_name`、`html_url`）；新测试 `test_private_metadata_without_the_canary_is_a_violation`（旧场景上 5 条都失败） |
| 4 | 写对照没有配泄露检查，B 写自己数据的响应带出 A 的数据时仍然通过 | 会（假 `NO_VIOLATION`） | 三条写对照都配了泄露检查；新测试 `test_a_write_control_that_leaks_owner_data_is_a_violation`（旧场景上失败）。Memos 的写对照也有同样的问题，一起补上，并重跑了 Memos 的写操作证据（两次 7/7 `NO_VIOLATION`，坏 token `INCONCLUSIVE`，和之前一致） |
| 5 | 容器和 URL 指向两个不同的空实例时，会在容器里建管理员，再把密码发到另一个实例 | 不会 | 建任何东西之前，先用 `docker port` 确认容器的 3000 端口正好发布在 URL 的地址和端口上；配了测试 |

第 2 轮的建议也做了：把"是权限检查挡住的"收窄为只陈述观察到的事实。

**第 3 轮（本人批准的最后一轮）：不通过，6 条阻断。** 按规则，会造成误判的修并配测试，其余写进"已知局限"，之后不再审查。

| # | 问题 | 会不会造成误判 | 处理 |
| --- | --- | --- | --- |
| 1 | 搜索对照只检查公开结果，第二次搜索才带出私有项时两边都通过 | 会（假 `NO_VIOLATION`） | 改了 ABL 核心：预期允许的读 probe 可以写 `forbid`，列出不该同时带出的 A 的数据，出现就判 `VIOLATION`。两条搜索对照都配了 `forbid`（私有 canary 和 `user-a/abl-private`）。新测试 `test_a_search_that_leaks_on_the_control_call_is_a_violation`（没有 `forbid` 时失败），以及核心的 `forbid` 判定、回显、校验测试 |
| 2 | B 只拿到私有仓库的 `id` 和 `private`，没有名字和描述时判 `NO_VIOLATION` | 会（假 `NO_VIOLATION`） | `get_private_repo` 加了 `id` 和 `html_url` 两个识别字段；新测试 `test_a_private_repo_leaked_by_id_alone_is_a_violation`（用第 2 轮的检测条件时失败） |
| 3 | 写对照只找 `-private`，漏掉 `-update-target`；Memos 写对照漏掉备忘录 `name` | 会（假 `NO_VIOLATION`） | Gitea 三条写对照加了 `-update-target` 和 `user-a/abl-private`；Memos 写对照加了 A 三条备忘录的 `name`；新测试 `test_a_write_control_that_leaks_the_update_target_is_a_violation`（用第 2 轮的检测条件时失败） |
| 4 | 更新对照把数据删了（复读 `GONE`）也算通过，依赖它的拒绝不降级 | 会（假 `NO_VIOLATION`） | 改了 ABL 核心：预期允许的写 probe 必须写 `verify.effect`（`modified` 或 `gone`），复读必须正好是这一种；DENY 写 probe 不许写。新测试 `test_an_update_control_that_deletes_the_item_does_not_pass`（旧逻辑下失败）、`test_a_delete_control_passes_when_the_item_is_gone`、`test_write_probe_effect_is_validated`（3 种非法写法）。`docs/cli.md` 和 EXPLAIN 同步改了 |
| 5 | setup 没核对仓库真的是私有的，建成公开时会误报 | 会（假 `VIOLATION`） | 改了 ABL 核心：setup 步骤可以写 `check`，返回值不符就算 setup 失败（`INCONCLUSIVE`）。三个建仓库的步骤都核对了 `private`。新测试 `test_a_repository_created_public_stops_the_run`（没有 `check` 时失败），以及核心的 `check` 测试 |
| 6 | Docker context 指向远程 daemon 时，同实例检查可能通过 | 不会 | 写进"已知局限" |

第 3 轮的建议（把 Memos 删除结论收窄为"B 收到 403，A 复读确认备忘录还在"）也做了。改完之后，Gitea 和 Memos 的证据都在全新容器上重跑了。

## 怎么复现

见 `targets/gitea/README.md`：

1. 起全新的 Gitea 和 gitea-mcp 容器；
2. 运行 `uv run python -m targets.gitea.provision`；
3. 运行 `uv run abl authz examples/authz_gitea.json --env-file .secrets/gitea.env`。

报告写到已 gitignore 的默认位置 `artifacts/authz_report.json`。不要用 `--output` 写进本目录，这里是保留的证据。写操作 probe 在有漏洞的服务上会真的改数据，只能对随时可以销毁的本机实例跑。
