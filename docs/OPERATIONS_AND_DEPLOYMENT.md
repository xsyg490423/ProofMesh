# 集群运维、安全边界与团队部署

本文汇总 Host 实时大屏、两档自由组合邀请码、L1 沙箱安全边界、分布式验证池、客户端热升级、团队部署以及 Goldbach 协作边界。日常证明与调度工作流见[协作工作流与分层派发](WORKFLOW_AND_DISPATCH.md)，角色上手见[五分钟角色指南](ROLE_GUIDES.md)。

## GitHub 登录与旧 Token 迁移

为每台团队 Host 配置自己的 GitHub App，将用户授权回调 URL 设为 `https://proof.example.org/auth/github/callback`。登录只需要读取当前 GitHub 账号的数字 ID 和用户名，无需授予仓库读写权限。在 Host 进程环境中设置以下值并重启。

| 环境变量 | 用途 |
| --- | --- |
| `PROOFMESH_ORIGIN` | Host 对外的 HTTPS 来源，如 `https://proof.example.org`。此登录流程要求部署在域名根路径，本机回环测试可用 HTTP。 |
| `PROOFMESH_GITHUB_CLIENT_ID` | 该 App 的 Client ID |
| `PROOFMESH_GITHUB_CLIENT_SECRET` | 该 App 的 Client secret，通过 Host 的秘密配置提供 |

Host 使用一次性 state 和 PKCE 完成授权，读取用户资料后即丢弃 GitHub access token。Host 通过 Secure、HttpOnly、SameSite=Lax 的 Cookie 保存 8 小时网页会话，数据库只保存凭据摘要。通过 Cookie 发起的写请求需要匹配配置的来源。启用身份认证后，重启或移除 GitHub 配置仍会要求凭据。

**首次管理员与本机恢复。** 核对管理员的 GitHub 数字 ID 和 ProofMesh 成员 ID，在 Host 本机指定实际使用的 SQLite 数据库。例如：

```sh
python -m proofmesh.github_auth --db /srv/proofmesh/team.db --github-id 123456 --member lead --confirm
```

该命令绑定或恢复指定管理员，并撤销该账号已有网页会话。GitHub 服务不可用时，在 POSIX Host 上追加 `--session-file /private/path/recovery.token`，将 15 分钟有效的管理凭据写入一个新文件（权限 0600），可用它连接管理台。本机恢复会记录审计事件。

**审核绑定。** 在 `/admin` 的「GitHub 成员迁移」中核对申请的 GitHub 数字 ID、原成员 ID 与角色，再核准或拒绝。核准时 Host 会重新检查旧凭据是否有效。原租约和贡献沿用原成员 ID。旧验证角色仅迁移为草稿验证权限，可信验证权限须重新授权。管理员保存角色调整或移除成员时，该成员的旧凭据随即停用。

**选择截止日期。** 启用 GitHub 登录默认保留旧凭据兼容模式。管理台列出旧凭据的持有人、使用时间和迁移状态。先确认常驻客户端和验证设备已有可用的后续接入方式，再由已绑定的 GitHub 管理员点击「开始 30 天旧令牌过渡期」。此操作立即停止旧式邀请码兑换，GitHub 登录后仍可凭邀请加入；30 天后，旧 Token 登录和绑定申请均停止。期限保存在数据库中，重启和重复点击都不会延长。需要长期使用旧 Token 的部署可继续使用兼容模式。

## 管理员控制台

在 Host 的 `/admin` 打开控制台，或在大屏导航选择「管理员」。使用具名 Admin 或 Host 单令牌连接。远程浏览器使用 HTTPS，本机可使用回环地址。经过反向代理时，将 `PROOFMESH_ORIGIN` 设为浏览器访问的完整来源，例如 `https://proof.example.org`，以便保存配置。浏览器在本地存储中按 Host 保存连接令牌，有效期从连接时起算七天。刷新后通过 Bearer 请求恢复身份，过期后需要重新连接。点击「清除令牌」或「退出管理」可清除保存的令牌和页面中的管理数据。

**在线调整。** 每项设置列出当前值、启动值和生效范围。输入新值后点「应用」，或用「恢复启动值」撤回覆盖。多个管理员修改同一项时，过期的提交会提示重新编辑。Host 日志记录操作者、配置名和变更前后的值。

| 在线设置 | 界面取值 | 启动配置 |
| --- | --- | --- |
| 具名普通 Planner 优先级上限 | 1–100 | `PROOFMESH_PLANNER_PRIORITY_CAP` |
| 每位成员的活跃租约上限 | 1–256 | `PROOFMESH_MAX_ACTIVE_LEASES_PER_MEMBER` |
| HTTP 连接上限 | 1–65536 | `--max-connections` |
| 本机编译并发 | 1–1024 | `--max-concurrent-checks` 或 verifier.json 的 `max_concurrency` |
| 模型分级覆盖 | 模型名或 glob 到 S/A/B/C 的 JSON 对象 | `--model-tiers-file` |
| 匿名大屏缓存秒数 | 0–3600，支持小数 | `--public-live-cache-seconds` |
| 远程池本机验证优先窗口 | 0–300 秒 | `--affinity-grace` |
| 节点租约、首次活动期限 | 各 1–604800 秒 | `--lease-ttl`、`--initial-activity-ttl` |
| L1 / L2 超时 | 各 1–86400 秒 | `--l1-timeout`、`--l2-timeout` |
| 本地 L1 CPU / PID 限额 | 1–1024 / 1–65536 | `--l1-cpus`、`--l1-pids-limit` |
| 远程验证作业租约 | 1–86400 秒 | `--job-lease-ttl` |
| 元认知监控 | 开 / 关 | `--metacognition` |
| 成员 Planner 建题 | 开 / 关 | `--[no-]planner-can-create-tasks`，默认开，Host 和管理员始终可建题 |
| 重拆提案审批、探索候选采用审批 | 各自选择 Host / Planner / 无需审批 | `--replan-approval`、`--exploration-approval`，默认 Host，旧选项 `--allow-agent-approve-replan` 为两项提供 Planner 启动值 |
| 协同探索启用权限 | Host / 课题负责人 / 无需审批 | `--exploration-access`，默认 Host，无需审批时具名新课题自动开启探索 |
| 远程池每位成员的在途作业上限 | 1–256 | `PROOFMESH_MAX_INFLIGHT_JOBS_PER_MEMBER` |

默认更改只影响当前 Host 进程。在现有启动命令中加入 `--admin-settings-file /var/lib/proofmesh/admin-settings.json` 可跨重启保留。每个 Host 使用独立的专用 JSON 文件，父目录需由服务账户控制并可写。Host 先载入常规配置，再应用文件中保存的覆盖值。切换到本地验证时保留远程池的覆盖值，重新启用远程模式后生效。文件写入失败时保留原配置。`--db` 离线工具和独立 Worker 读取各自的配置。

### 即时调整和凭据轮换

在「在线配置」调整连接数、本机编译并发和模型分级，点击「应用」即生效。调低容量时，已接入的连接和正在运行的编译继续执行，后续请求按新上限准入。调高编译并发会唤醒等待的任务。远程 Worker 保留专用连接槽位。模型分级更新影响后续查询和派发。

部署者也可以直接修改已配置的文件。Host 在接收新连接前及空闲轮询时检查文件变化。

| 修改内容 | 操作 |
| --- | --- |
| Host 单令牌 | 原子替换 `--host-token-file` 指定的单行文本文件。该文件优先于 `--token` 和环境变量。已有私有 Host 参数文件的部署也可直接轮换其中的 `--token`。各来源的令牌均须为非空可打印 ASCII，首尾无空白。以连字符开头的值可照常分行填写。若值恰好是一个选项名或其缩写，可在一行写成 `--token=值`。 |
| 静态成员凭据 | 原子替换 `--tokens-file` 指定的 0600 JSON 名册。新凭据随下一次连接生效，已通过鉴权的请求继续处理。配置了独立 Host 令牌时，可保存空对象 `{}` 撤销全部静态成员。凭据文件校验失败时继续使用上一套有效凭据。 |
| 模型分级 | 更新 `--model-tiers-file` 的内容。有控制台覆盖时优先使用覆盖值，恢复部署值时采用文件的最新有效规则。 |
| 两项容量 | 修改 Host 参数文件内的 `--max-connections` 或 `--max-concurrent-checks`。使用 verifier.json 配置本机并发时，直接更新其中的 `max_concurrency`。 |

单独变更 Host 参数文件中的这两项容量和已有令牌会自动应用。同时编辑其他部署参数时，使用下方的整批重载，可让同批配置一起切换。命令行显式值仍优先于参数文件。仅通过父进程环境传入的令牌可在部署时迁入上述私有文件。

文件更新失败后，Host 保留当前有效值，并每隔约一秒重试。依赖文件修正或数据库恢复后，待应用的更改会自动生效。

### 重载部署配置

需要调整部署参数时，用 `proofmesh-server --host-args-file /etc/proofmesh/host.args` 启动。参数文件每行一个参数或值，Host 服务账户需要读取权限。例如下面四行将节点租约设为 900 秒、本机编译并发设为 4。

```text
--lease-ttl
900
--max-concurrent-checks
4
```

编辑并保存文件后，点击管理页「重载部署配置」，或向 Host 进程发送 `SIGHUP`。示例 systemd 单元提供 `systemctl reload proofmesh`。管理员 API 接受 `POST /api/admin/reload` 和 JSON 空对象，返回 202 表示已排队。管理页会显示最终结果。重载期间新请求可能短暂收到 503，在途请求结束后，Host 在原 PID、监听套接字和 SQLite 连接上切换配置。校验或读取失败时整批保留原值，修复后可再次重载。

远程模式下，重载准入基线会将排队的证书作业迁至新基线，保留合并版本和源码。若仍有 Worker 持有效租约按旧基线制证，Host 拒绝本次基线切换，待作业结束后可重试。停用准入策略前也需先清空未完成的证书作业。

| 配置范围 | 生效方式 |
| --- | --- |
| 代理层数、浏览器来源、匿名大屏 | 参数文件中调整 `--trust-proxy-hops`、`--origin`、`--public-dashboard` 后重载。 |
| Host 凭据、静态成员、模型分级、导入签名索引、验证准入策略 | 重载重新读取部署者指定的文件并重建身份、脱敏、分级和签名视图。已有邀请码、动态令牌和任务策略继续通过原管理接口修改。 |
| 本机验证环境 | 可重读 `--config` 指定的 verifier.json，或在参数文件修改自动发现、项目、工具链、Goldbach / Toolkit 目录、沙箱、镜像、内存、CPU、PID 和编译并发。Host 重新执行启动时的沙箱检查。 |
| 远程验证、派发和默认预算 | 支持远程 L2、心跳过期、作业租约、亲和窗口、在途配额、优先级、领取配额及 `--default-max-verify-attempts`（0 表示无默认上限）。同一后端可在本地和远程模式之间切换，须先完成队列和已认领作业，包括证书作业。 |
| 固定的启动资源 | 监听地址、端口、SQLite 库绑定部署实例。`--seed-demo` 是一次性导入。Lean / mock 变更会改变已有验证结果的证据含义，单次运行固定后端。 |
| 独立进程 | Worker 的身份、心跳、轮询、验证环境、客户端 MCP 连接与预算，以及反向代理和 systemd 配置，由各自进程管理，调整无需重启 ProofMesh Host。 |

同一参数以命令行显式值优先，其次为参数文件。涉及验证器 JSON 与环境默认值的参数沿用启动时的优先级。直接写在 ExecStart 的参数要迁入文件才能通过编辑热改。外部 shell 或 systemd 对环境变量的更改无法更新运行中进程的环境。管理页设置优先于部署值，恢复启动值会采用最近一次生效的部署值。

**监控与配置入口。** 控制台每 5 秒更新在线角色数量、验证队列及槽位、验证通过率、活跃任务与租约、待审批提案和集群告警。通过率包含后端标识，尚无验证记录时显示「—」。草稿输入在自动刷新时保留。

| 管理对象 | 在哪里查看或调整 |
| --- | --- |
| Host 监听、代理、身份来源、公开大屏、Agent 审批、元认知开关、模型分级、租约和默认验证预算 | 「部署配置与生效值」列出数值、状态和启动参数。数据库位置在 `--db` 指定，`--seed-demo` 在启动阶段导入演示任务。 |
| 本机编译及远程验证池 | 同一面板按运行模式显示 L1/L2 超时、后端、沙箱与资源限制或远程作业租约及心跳期限。镜像、私有目录和凭据仅显示配置状态或数量。 |
| 成员身份、邀请码、可信算力 | 「管理邀请码与成员信任」可签发、撤销或授权。静态身份由部署者维护。 |
| 任务策略及节点 | 「管理任务策略与节点」可调整任务优先级、暂停派发、调整节点路由和审批重拆。任务负责人、协作 Planner 和标签通过 `update_task_policy` 管理。 |
| 运行时长、任务进展、验证记录、贡献排行、成员自报 Token 和共享公告 | 「查看集群明细」进入实时大屏。工作台提供单题详情、验证池和派发队列。 |
| Worker 身份、后端、并发、只验证本人、心跳、长轮询、超时、沙箱和热升级 | 在对应 Worker 的 `verifier-worker --help`、启动命令或 `verifier.json` 中调整。`--config` 和 `--no-auto-discover` 控制本地配置发现。 |
| 客户端接入、角色与预算 | 成员通过接入向导配置 Host 地址、令牌环境变量和模型，通过 MCP stdio 参数设置调用数和时间预算。 |

只读接口为 `GET /api/admin/overview`（监控摘要与配置）和 `GET /api/admin/settings`（配置）。`POST /api/admin/settings` 接收 `key`、读取时的 `expected` 与新 `value`，传 `null` 恢复启动值。三个接口均校验管理员凭据，匿名本机模式也需先配置管理员身份才能使用。

要在空集群预先启用协同探索，可在 Host 的环境文件设置 `PROOFMESH_EXPLORATION_BY_DEFAULT=1` 后重启，或在启动时传入 `--exploration-by-default`。管理员可在「部署配置与生效值」核对该设置。具名 Planner 或 Admin 创建的任务会自动开启，管理员仍可逐题关闭。

## Host 实时集群大屏

打开 Host 的 `/live` 或 `/status` 查看在线 Planner、Prover、Verifier、编译槽位、累计运行指标、成果榜及验证动态。点击任务卡片进入工作台，在「快速拉人加入」管理邀请码并复制 Linux 或 Windows 安装命令。页面每 5 秒刷新，Host 运行时长每秒更新。

```sh
proofmesh serve --db team.sqlite3 --tokens-file members.json --public-dashboard --public-live-cache-seconds 2 --verifier-backend lean
proofmesh live --url "$PROOFMESH_URL"         # 终端摘要（从 PROOFMESH_TOKEN 读取身份）
proofmesh live --db team.sqlite3 --json       # 离线快照
```

- 访客默认可浏览脱敏快照，可用 `--no-public-dashboard` 或 `PROOFMESH_PUBLIC_DASHBOARD=0` 关闭匿名大屏。快照展示集群概况（包含成员、任务名、贡献量与运行状态；隐藏公告正文、任务标签与诊断详情）。证明内容、工作台和 MCP 仍严格要求令牌。
- 匿名快照默认缓存 2 秒（`--public-live-cache-seconds` 或 `PROOFMESH_PUBLIC_LIVE_CACHE_SECONDS`，传 `0` 关闭缓存）。缓存只服务匿名请求，认证成员每次都读取当前状态；否则每次公开刷新都会触发 `reclaim_expired_leases` 写事务并挤占 SQLite 写锁。
- 集成监控可读取 `GET /api/cluster/live`；Host 基址用于看板和 REST，MCP 客户端路径另加 `/mcp`。

## 两档自由组合邀请与令牌治理

管理员登录 `/admin#invite` 或通过 CLI，只需签发**两类邀请码**（免重启立即生效）：

1. **无 Planner 权限（`prover`）**：成员兑换时可自由勾选 `Prover`、`Verifier` 或 `Prover + Verifier`。勾选 `Verifier` 默认签发低信任 `draft_verifier`（仅能验证本人草稿，防陌生人伪造集群严格结果）；管理员可在后台「成员令牌列表」一键点击 **「设为可信算力」** 将信得过的节点即时升为 `trusted_verifier`（或随时「取消可信」）。
2. **有 Planner 权限（`planner`）**：成员兑换时可自由组合 `Planner`、`Prover`、`Verifier`；勾选 `Verifier` 同样只签发低信任 `draft_verifier`，`trusted_verifier` 必须由管理员在「成员令牌列表」显式授予。

```sh
proofmesh invite create --url "$PROOFMESH_URL" --role prover --max-uses 20
proofmesh invite create --url "$PROOFMESH_URL" --role planner --max-uses 5
proofmesh invite list --url "$PROOFMESH_URL"
proofmesh invite revoke "$INVITE_ID" --url "$PROOFMESH_URL"
proofmesh tokens list --url "$PROOFMESH_URL"
proofmesh tokens trust "$TOKEN_ID" --url "$PROOFMESH_URL"     # 一键设为可信算力
proofmesh tokens untrust "$TOKEN_ID" --url "$PROOFMESH_URL"   # 降回草稿验证器
proofmesh tokens revoke "$TOKEN_ID" --url "$PROOFMESH_URL"    # 立即吊销并释放活跃租约
```

- 请在 HTTPS 团队 Host 上分发群发链接 `/join#invite?code=…&scope=…`。私有 Host 也开放邀请表单。只有使用 `--verifier-mode remote` 的 Host 会在表单中启用 Verifier 选项。使用 GitHub 的团队通过安装向导授权设备。
- 邀请码不再授予可信算力：兑换时请求 `trusted_verifier` 会被拒绝（`invite does not grant requested role`）。已签发的 `trusted_verifier` 令牌继续按可信算力工作，管理员可随时用 `tokens untrust` 降级。
- 成员 ID 限制为 1–32 位 ASCII 字母/数字/点/下划线/连字符，忽略大小写永久保留（吊销后仍保留）。
- 受邀 Planner 建题与后续调优的 priority 默认最高为 80；Host 可用 `PROOFMESH_PLANNER_PRIORITY_CAP` 设置 1–100。Admin 不受此上限限制，仍可设 1–100。
- 上述命令也支持 `--db team.sqlite3` 直接操作本地数据库。

## L1 验证沙箱与公理审计

启用团队鉴权的本地 Lean Host、所有 Lean Worker，以及 `export-merged --check-axioms` / 离线 `proposals approve --db` 默认强制检查 L1 沙箱：

- `--l1-sandbox auto` 优先使用显式配置的 `--l1-image` + Docker，其次使用 Linux `bubblewrap`。缺少可用沙箱时直接拒绝启动（除非显式传入 `--unsafe-host-l1`，并记录警告）。可在 `/api/health` 查看 `l1_sandbox` 与 `unsafe_host_l1`。
- **Docker L1**：断网、`--read-only`、丢弃全部 Linux Capabilities、`no-new-privileges`、非 root，默认限制 `8g` 内存、`64` 进程、`2` CPU，内外层超时留出退出余量，支持 exit 137 OOM 诊断。
- **Linux `bwrap` L1**：从 `--tmpfs /` 构建最小只读根视图，仅挂载必要系统运行库、指定 Lean 工具链和公开项目目录，显式拒绝挂载 `$HOME`、`~/.config`、`~/.ssh` 与整个 `~/.elan/toolchains`；通过 `systemd-run --user --scope` 在启动 Lean 前验证内核 cgroup v2 的 `memory.max`、`memory.swap.max == 0`、`pids.max`、`cpu.max` 全部生效，并附加 `--die-with-parent` 与内层 `timeout`。
- Mathlib 大题建议 `--l1-memory-limit 10g` 或 `12g`，小机器可用 `6g`。严格 L1、合并预检与导出复核均追加 `#print axioms`，仅接受 `propext`、`Classical.choice`、`Quot.sound`。
- 混合版本集群中，Host 要求 Lean L1/AXIOMS Worker 通过心跳上报 `v2.10.0` 及以上版本。`worker_version` 由 Worker 自报、Host 只做格式校验，因此这只是尽力而为的启发式提示，挡不住谎报，不构成安全边界；真正的边界是节点管理员与节点自身的 L1 沙箱。

## 分布式验证池与本机优先调度

默认 `--verifier-mode local` 在 Host 本机编译；选用 `remote` 后，低配公网 Host 只跑 Python、SQLite、调度与静态检查，高配 Linux 节点通过出站 HTTPS 长轮询领取编译作业（可位于 NAT 或防火墙后）：

```sh
# Host（公网低配机，挂 HTTPS 反向代理，建议同时传 --trust-proxy-hops 1）
proofmesh init-tokens --planner alice,bob --provers chen,lin --verifiers v1,v2 --admins lead --out pool-members.json
proofmesh serve --db team.sqlite3 --tokens-file pool-members.json --verifier-mode remote --trust-proxy-hops 1

# 可信 Verifier 节点（大内存 Linux 机，配置好 PROOFMESH_TOKEN 与 PROOFMESH_LEAN_PROJECT）
proofmesh verifier-worker --url "$BASE" --worker-id v1 --backend lean --max-concurrency 2 --l1-sandbox bwrap --l1-memory-limit 10g
```

- L2 默认进入 `LONG` 队列，L1 和公理审计默认进入 `SHORT`。Host 可用 `PROOFMESH_LONG_SOURCE_BYTES` 或 `PROOFMESH_LONG_IMPORT_COUNT` 将达到阈值的作业归入 `LONG`，默认值 `0` 关闭对应阈值。Worker 可用 `--classes SHORT,LONG` 声明接收的队列，并用 `--reserve-short-slot` 为短作业保留一个并发槽。
- 需要自动补建模块的可信节点可用 `--baseline-policy` 指定与 Host 一致的准入策略，并配置策略允许的本地 Docker 镜像。Worker 在基线内构建缺少的模块，验证产物后通过心跳更新库存。仅用于校验基线的节点可加 `--no-build`。Host 的 `PROOFMESH_BUILD_LEASE_TTL` 默认为 3600 秒。
- Host 的 `PROOFMESH_AUTHORITATIVE_REPLICAS` 默认为 `1`。设为 `2` 后，正式校验需要两个不同成员在获准环境中独立完成。可用 `PROOFMESH_LEASE_COOLDOWN_SECONDS` 设置租约过期后节点的冷却时长，默认值为 `0`。管理员看板展示队列等待时间及构建诊断。
- 小内存节点默认共用一个编译槽。若 Host 和 Worker 由独立的 systemd 单元运行，请在两个环境文件中将 `PROOFMESH_COMPILE_LOCK_PATH` 指到同一个可写的共享路径，避开各自的 `PrivateTmp`。Worker 可用内存低于 3 GiB 时停止领新作业，连续三次采样达到 3.5 GiB 后恢复。心跳和校验回执分别保留内存压力状态和编译内存证据。
- 成员可用 `proofmesh verifiers --url "$BASE"` 或看板查看节点状态、槽位与排队数。远程 L2 需 Host 加 `--remote-l2`，且至少一台可信 Worker 配置预装镜像 `PROOFMESH_L2_IMAGE`。[独立验证节点指南](ROLE_GUIDES.md#独立验证节点)
- Worker 心跳扫描 Lake 工作区根项目和已安装依赖包的编译产物，分别报告 L1/公理审计与 L2 的扩展模块。Docker 和 bwrap 从沙箱内读取 Lake 的库搜索路径。显式开启非沙箱 L1 时，Worker 通过本机 `lake env` 读取实际的 `LEAN_PATH`，支持自定义构建目录和依赖库目录。Host 按每个作业源码中的实际导入匹配节点，`Mathlib` 及其子模块无需额外声明。单次心跳最多传输 8 MiB，两份模块清单共享此预算。超出单次容量时，Worker 分批上报，Host 收齐后一次替换上一份清单。每台节点的暂存上限为 64 MiB，未完成的分片在 5 分钟后过期。旧版 Worker 仍能领取纯 Mathlib 作业。标准 mock Worker 可静态检查获准导入的 L1 草稿；L2 按实际镜像清单匹配。本人草稿优先只适用于有空闲槽位、满足导入且能执行该类作业的本人节点。扩展作业找不到在线匹配节点时会直接返回诊断。登录后的 `/live` 显示 L1/L2 模块数量和缓存版本摘要，`/api/verifiers` 返回各类库存计数。Host 保留完整库存以匹配作业。完整心跳会清理离线且没有完成、失败或活跃作业的 Worker，这类记录保留 24 小时，每个成员最多 4 条。仍在冷却、持有有效租约或正在上传库存的 Worker 会保留。清理库存后，原成员仍可用同一 Worker ID 重连。
- **本机优先草稿核验**：已有 Lean 4.36.0 + Mathlib 缓存的成员可复用本机算力核验自己的草稿；离线或满载时，共享可信池自动兜底。正式证明、胶水、L2 和公理审计始终只派发给可信 Worker。

Lean Host 默认读取数据库旁的 `trusted_modules.json`，也可用 `--trusted-module-registry` 指定路径。扩展导入需要预先通过运维侧 `proofmesh audit-module MODULE --project DIR --baseline-id ID --profile basic|heavy --registry trusted_modules.json --artifact-dir DIR`。任务冻结已审计的传递依赖和签名索引。保留历史任务引用的产物目录，并让 Host 服务账号读取该目录及清单。

构建 `heavy` 镜像时，用 `--target heavy --build-context prewarmed=DIR` 提供按 Lean 模块路径排列的审计产物及配套文件。Host 策略的 `image_profiles` 以获准镜像的完整 OCI 摘要为键，值包含 `profile`、`baseline_id` 和 `prewarmed_modules`，其中模块条目采用 `MODULE@build_sha256`。设置 `image_profiles_version: 1`，并在 `worker_bindings` 中以 Worker ID 绑定 `member_id`、L1 `image` 和可选的 `l2_image`。Worker 通过 `--baseline-policy` 加载对应的基线策略。

```sh
proofmesh doctor --write-config ~/.config/proofmesh/verifier.json
proofmesh verifier-worker --config ~/.config/proofmesh/verifier.json --url "$BASE" --backend lean --only-own
```

- `verifier.json` 需保持 `0600` 私有权限，支持持久化 `l1_sandbox`、`l1_image`、`l1_memory_limit`、`unsafe_host_l1` 等字段（CLI 参数优先于配置文件）。

### Verifier 节点自检与冷静期

Lean Worker 在首次领单前完成 Host 发放的探针轮次，后续在空闲时复查。核心 L1 和公理审计共用 `L1` 探针，只导入 `Lean`。导入 Mathlib 的 L1 或公理审计作业走独立的 `L1_MATHLIB` 门禁。清单中有 Mathlib、对象尚未构建时，核心 L1 仍可派发。L2 独立检查容器环境，整题证书检查基底镜像。Host 按沙箱、镜像内容 ID、工具链和批准基线选择探针导入。固定版本和批准基线要求实际编译器版本精确匹配，`leanprover/lean4:stable` 等本地别名记录探针实际运行的 Lean 版本。

各探针复用真实沙箱及 Lean 参数，每次编译最多 20 秒，镜像 ID 查询最多 10 秒，心跳按请求期限和库存扫描上限运行。Host 从发放起给轮次 180 秒，开跑前剩余不足 150 秒时发放新轮次。Host 只接受当前环境中格式和版本有效的单次报告。复查只占一个 Worker 槽位，其他槽位可继续领取健康能力的作业。首次失败阻止对应能力派发。已有记录的能力首次复查失败时保留最多 60 秒的确认窗口，下一次失败或到期会停止派发。失败按 15、30、60、120、240、300 秒的间隔重试。

自检周期通过 `--selfcheck-interval` 或 `verifier.json` 的 `selfcheck_interval` 设置，单位为秒，默认 1800，最大 86400。周期随机安排在配置值的 90% 到 100%，启动错峰为 0–2 秒。设为 0 的新 Worker ID、mock Worker 和从未声明自检的旧客户端沿用回执冷静规则。Host 以自身接收时间加周期与宽限计算到期时间。镜像、工具链或批准基线变动会要求重新自检。同 ID 从旧版升级时，旧进程在新进程上传完整清单并通过适用探针前继续接单。接管后，旧进程仍可按原 claim ID 重取有效租约、续租和提交回执。当前进程发现 Host 丢失已确认状态即重新自检。

机器故障和单机维护按稳定 Worker ID 冷静。Host 只在收到该机器的 `ENV_FAULT` 时检查连续次数及短窗故障比例。反复触发时冷静从配置下限翻倍至上限。同一认证成员在故障窗口内有三个新登记且无成功记录的 Worker ID 分别发生环境故障时，Host 记录 `WORKER_ID_CHURN` 并暂缓该成员新登记 ID 的派发。已有成功记录且无环境故障的机器可继续接单。管理员可显式隔离整个成员。原租约仍可续租和写回。冷静中的普通领取在 SQLite 写事务外等待，到期、解除或开始排空时可被唤醒。短轮询在继续冷静时至少等待一秒。

缺可执行文件、Lake 配置错误、缺镜像及未完成的预检或审计属于可重试执行故障。Lean 对依赖对象的加载错误须来自导入阶段，诊断位置在导入行或无源码位置。证明体内的 Lean 错误按证明诊断处理。Host 将运行故障的诊断和编译信息留在尝试记录。L2 保留已合并源码、版本及当前任务状态。

普通核验优先改派给有空闲槽、兼容导入和基线、可贡献所需副本的节点。同成员的备用机器须通过适用自检，或在旧协议下已有独立成功记录。其他作业的一次环境故障由机器级健康规则处理。同作业的故障机器在五秒隔离结束、可派且无合格替代时，可在剩余预算内重试。双副本由不同成员提供，有效副本不消耗运行故障预算。

环境故障耗尽即时重试预算时，作业继续排队，调用方收到 `ENV_FAULT` 和等待验证容量的提示。原作业由兼容的新机器，或有有效恢复信号的原机器接手。容量界面显示 `ENV_FAULT_RETRY_DEFERRED`。作业恢复后可重试原领题或提交请求。证明状态仍由服务层按当前版本与租约写回，环境诊断不计入作业判定、成员失败或负缓存。

| Host 启动环境变量 | 默认值 | 说明 |
| --- | --- | --- |
| `PROOFMESH_VERIFIER_ENV_STREAK` | 3 | 同一节点连续环境故障的次数 |
| `PROOFMESH_VERIFIER_ENV_WINDOW_SECONDS` | 300 | 故障率窗口（秒） |
| `PROOFMESH_VERIFIER_ENV_MIN_SAMPLES` | 5 | 窗口内完成回传的最少样本数 |
| `PROOFMESH_VERIFIER_ENV_FAULT_RATIO` | 0.5 | 故障率阈值，取 0 与 1 之间 |
| `PROOFMESH_VERIFIER_COOLDOWN_MIN_SECONDS` | 60 | 自动冷静期下限（秒） |
| `PROOFMESH_VERIFIER_COOLDOWN_MAX_SECONDS` | 1800 | 自动冷静期上限（秒） |
| `PROOFMESH_VERIFIER_SELFCHECK_GRACE_SECONDS` | 1200 | 周期之外额外留给在途作业、探针及上报的宽限（秒） |

管理员在 `/admin` 的「远程验证节点」查看分能力健康、探针状态、可派容量、队列深度和冷静到期时间。写入用 `POST /api/admin/verifiers/cooldown`，JSON 需包含 `worker_id`、`duration_seconds`（1–86400 秒，解除时传 `null`）和 `reason`。默认范围为该机器。显式传 `"scope": "member"` 时，操作该 Worker ID 所属的认证成员。解除时使用与设置时相同的范围。同 ID 回退到旧客户端时，管理员可向 `POST /api/admin/verifiers/selfcheck-legacy` 发送 `worker_id` 与 `reason`，解除该 ID 的自检要求。现有冷静和同作业隔离按原到期时间执行。新版 Worker 再次声明会开启新轮次。操作原因只填维护说明。自动冷静、人工操作、自检失败和恢复会写入 `verifier_health_events` 和结构化日志。管理员可通过 `GET /api/admin/verifiers/health-events?after=<id>` 按 ID 正序读取后续最多 100 条。

升级时从活动仲裁中剔除运行故障副本，保留历史终态和原尝试 epoch。SQLite 加法迁移和共享结果格式允许旧 Host 打开同一 WAL 库。交接操作见下方的 Host 原子升级与恢复流程。

探针结果由 Worker 自报。跨成员凭据及无成员身份的共享凭据继续依赖现有准入与撤销机制。依赖构建可在同镜像及基线的兼容节点之间重选，已完成但只存在于原节点的产物仍需运维恢复。证书导出错误沿用单独的失败和管理员重试流程。

### 将已验证任务用作上游模块

在远程 Lean Host 上，管理员可以登记允许分发给团队 Verifier 的已合并任务。请求 `POST /api/admin/modules`，传入 `task_id`、完整 `toolchain` 名和可选的 `mathlib_rev`（Lake manifest 里的 40 位 Mathlib commit SHA，未使用 Mathlib 时省略）。

```sh
curl --fail-with-body -X POST "$BASE/api/admin/modules" \
  -H "Authorization: Bearer $PROOFMESH_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"task_id":"upstream-demo","toolchain":"leanprover/lean4:v4.36.0"}'
```

Host 会先让匹配工具链和 Mathlib 版本的可信节点对完整合并源码执行公理审计，并返回 `module_ref`。登记过的版本由 `GET /api/modules/<name>@<sha256>` 向有验证角色的成员提供 Lean 源码与构建元数据。选择发布对象时遵循下文的 Goldbach 协作边界。

在下游任务的 `imports` 或 `allowed_imports` 加入 Lean 模块名即可。创建任务时锁定当时已登记的版本。更新上游后，新建任务使用新版本，已有任务继续使用锁定版本。也可以在创建时用 `overlay_pins` 显式指定版本，例如 `{"Research.Example": "<64 位版本摘要>"}`。版本摘要覆盖模块名、源码摘要、工具链、Mathlib 版本、固定的间接依赖和静态扩展。Host 在创建及整树合并时检查导入组合是否兼容。

证书取件包 `manifest.json` 的 `overlays` 按依赖优先顺序包含每个固定版本的源码、源码摘要、版本摘要和构建信息。复验时按此顺序在匹配的环境中编译这些模块，再用所得 `LEAN_PATH` 回读整题证书。

Worker 验证 SHA-256 后将源码在目标 Docker 镜像或有资源限制的 `bwrap` 中编译，产物缓存到 `~/.cache/proofmesh/overlays/`。编译时只将单次构建目录设为可写。正式核验仅为当前作业挂载所选版本及其间接依赖，使用只读挂载和独立的 `LEAN_PATH`。Worker 的项目或镜像需保存 `lean-toolchain`，使用 Mathlib 时也需保存 `lake-manifest.json`。

### 私有部署的 Lean 环境

每个 Host 使用一套准入基线。用包含 `lean-toolchain`、`lake-manifest.json` 和所需 Lean 模块的 Lake 项目作为镜像构建上下文。`lake update` 会生成依赖锁文件。将仓库的 `.dockerignore` 复制到构建上下文，并按私有项目的目录结构排除凭据和本地构建产物。让 `lake build` 的默认目标覆盖验证所需的模块。

```sh
revision=$(git -C "$LAKE_PROJECT" rev-parse HEAD)
docker build -f deploy/Dockerfile.verifier --build-arg "PROJECT_REVISION=$revision" \
  -t "$PRIVATE_IMAGE_TAG" "$LAKE_PROJECT"
docker push "$PRIVATE_IMAGE_TAG"
sha256sum "$LAKE_PROJECT/lake-manifest.json"
```

从所选版本的干净检出构建镜像。工具链版本与镜像模板不同时，同时指定模板中的 `LEAN_VERSION` 和对应架构的发布包校验值。私有依赖应在构建时备齐，运行验证的容器会断网。

把项目提交、`lean-toolchain` 内容、依赖锁文件的 SHA-256 和推送后的镜像摘要填入以下 Host 策略。每个 `probes` 条目定义一组需要实际编译的 Lean 导入，可用自定义模块如 `PrivateMath`。

```json
{
  "baseline": {
    "project_revision": "cccccccccccccccccccccccccccccccccccccccc",
    "lean_toolchain": "leanprover/lean4:v4.36.0",
    "lake_manifest_sha256": "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
  },
  "images": ["registry.example/team/verifier@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"],
  "probes": {"project": ["PrivateMath"]},
  "session_seconds": 3600
}
```

启动 Host 和成员 Worker。私有 registry 的登录由 Worker 宿主机负责。

```sh
proofmesh serve --verifier-mode remote --verifier-backend lean --verifier-admission-policy policy.json
proofmesh verifier-worker --url "$BASE" --admission auto
```

准入 Worker 验证镜像摘要、项目版本标签、工具链与锁文件，再编译策略中的每组导入。修改探针定义后，Worker 会用新基线重新准入。该模式提供共享草稿验证。正式提交及公理审计由部署者运行的受信 Worker 处理，可给其配置同一个镜像的摘要作为 `--l1-image`，需要 L2 时同样配置 `--l2-image`。高级档和 KProof 取件由下文的 Goldbach 策略提供。

### Goldbach 团队基线与三档准入

个人 Verifier 沿用本人草稿权限。普通档加入后可领取团队草稿。高级档还需管理员在 `advanced_workers` 中为该成员授权指定 Worker ID，并通过整题证书探针。可信 Worker 原有的正式证明、胶水及公理审计权限继续由令牌角色决定。含准入会话的认领只进入该会话的草稿或证书队列。

1. 从 Goldbach 的公开检出按提交导出干净的 `lean/` 构建上下文。启用 Goldbach 构建时，[Verifier Dockerfile](../deploy/Dockerfile.verifier) 校验 Lean 版本与 Lake 锁文件，预热 Mathlib，构建官方 `grh_show_term` 的 `GRH` 目标及 `checklemma`。需要的公开社区模块通过空格分隔的 `COMMUNITY_TARGETS` 随团队镜像预编译。Linux amd64 和 arm64 使用对应的 Lean 发布校验和。

   ```sh
   commit=f263fa63d449482a60eb500b9623e9f5503390fd
   context=$(mktemp -d)
   git -C "$PUBLIC_GOLDBACH_REPO" archive "$commit:lean" | tar -x -C "$context"
   cp .dockerignore "$context/.dockerignore"
   lock_sha=$(sha256sum "$context/lake-manifest.json" | cut -d' ' -f1)
   docker buildx build -f deploy/Dockerfile.verifier --platform linux/amd64,linux/arm64 \
     --build-arg "GOLDBACH_COMMIT=$commit" \
     --build-arg "GOLDBACH_MANIFEST_SHA256=$lock_sha" \
     -t "$TEAM_IMAGE_TAG" --push "$context"
   ```

2. 将推送结果的镜像摘要加入 Host 策略，用 `proofmesh serve --verifier-mode remote --verifier-admission-policy policy.json` 启用。以下 `registry.example` 和镜像摘要为示例。

   ```json
   {
     "baseline": {
       "goldbach_commit": "f263fa63d449482a60eb500b9623e9f5503390fd",
       "lean_toolchain": "leanprover/lean4:v4.36.0",
       "lake_manifest_sha256": "417bd1396920d57f7b887c0716a110ab4cab2e66302f5f5537136009168628d0"
     },
     "images": ["registry.example/team/proofmesh@sha256:0000000000000000000000000000000000000000000000000000000000000000"],
     "revoked_images": [],
     "advanced_workers": {"exporter": ["exporter-box"]},
     "session_seconds": 3600
   }
   ```

3. 成员在本机用邀请得到的 Verifier 令牌运行启动器。镜像缺失时，启动器按批准的摘要直接从镜像仓库拉取。探针实际编译 Mathlib、完整 GRH 的 `Main` 和 `Statements`，以及公开社区样例。高级档再用冻结命题导出并回读一份演示 KProof。编译容器断网、非 root、基线只读，凭据留在启动器。

   ```sh
   proofmesh verifier-worker --url "$BASE" --worker-id member-box --backend lean \
     --l1-sandbox docker --l1-image "$TEAM_IMAGE_DIGEST" --admission shared
   proofmesh verifier-check generated.lean --image "$TEAM_IMAGE_DIGEST" --draft
   ```

   部署支持 `--admission auto` 的 Worker 后，可从新版邀请页复制命令，或直接运行：

   ```sh
   proofmesh verifier-worker --url "$BASE" --admission auto
   ```

   启动时如果 Host 暂时返回 HTTP 503，或连接被拒绝、超时，Worker 会退避重试准入。按 Ctrl+C 可停止等待。

   启动器使用 Verifier 令牌和 Host 批准的镜像，默认给本机实例生成随机身份并持久化到 `~/.config/proofmesh/verifier.instance-id`。同机运行多个实例时，用 `--instance-file` 为每个实例指定不同的文件；容器重启时保留各自的文件。需要沿用已有授权时传入原来的 `--worker-id`。节点以普通档加入。管理员在 **远程验证节点** 表格中选中该机器，点击 **设为高级**。在线的 auto Worker 下次刷新授权时自动执行额外的 KProof 探针，面板从 **已授权 · 待探针** 变为 **高级 · 已准入**。高级探针失败或准入窗口过短时，auto Worker 继续用普通档验证，并定期重试升级。撤销立即停止该实例的证书权限。Host 配置 `--admin-settings-file` 可在重启后保留面板授权。

   运维也可以用策略文件预授权，再使用 `--worker-id exporter-box --admission advanced --max-concurrency 1` 启动固定高级节点。按机器实测调整 `--l1-memory-limit` 和 `--l2-timeout`。Host 的 `session_seconds` 须大于容器导出超时加 60 秒，留出认领、产物处理和写回重试时间。高级 Worker 会在领单前刷新剩余时间不足的会话。同一个镜像上的 `verifier-check` 和 Worker 使用相同 Lean 参数和容器内源码路径。导入缺件、沙箱超时和 OOM 会作为环境诊断返回。

更新策略时以原子替换文件的方式发布新基线和镜像列表，新认领要重新探针。自动选镜像的 Worker 在旧镜像被移出批准列表后先停止领新任务，等在途任务结束，再用新镜像重新准入。显式指定镜像的 Worker 沿用原配置。有效的旧租约可按原基线收尾。把镜像明确加入 `revoked_images` 会立即拒绝其会话的认领、续租和写回。面板授权优先于策略文件的 `advanced_workers`，按成员和 Worker ID 生效。探针基于成员宿主机诚实这一假设，用于发现配置错误。

### 整题证书取件

Task 合并后自动登记一次导出。高级节点离线时 `certificate` 会显示任务 `MERGED`、证书 `QUEUED`。证书失败或需要按新基线重新排队时，任务 Planner 可单独重试。查询、重试和下载在访问远端 Host 时均使用 HTTPS，本机回环可用 HTTP。

```sh
proofmesh certificate "$TASK_ID" --url "$BASE"
proofmesh certificate "$TASK_ID" --url "$BASE" --retry
proofmesh certificate "$TASK_ID" --url "$BASE" --out-dir ./private-proof
```

取件目录包含配对的 `proof.lean`、`proof.kproof`、冻结命题 `statement.txt` 和 `manifest.json`。清单记录两件产物的 SHA-256、合并版本、基线、镜像和回读时使用的依赖模块及其证书哈希。需要复核时，按清单在同版基线重新导出所列依赖，再用 `checklemma --check-kproof` 回读。单份可下载的 KProof 上限为 8 MiB。产物只向该任务的负责人、共同 Planner 或管理员交付，保存在 Host 私有数据库中，源版本被替代或任务被删除时清除。

### Goldbach 拆题导入与自动提交

用独立的 POSIX 网关运行 `proofmesh goldbach-gateway`。每台 Host 配一个网关和一个持久化的私有状态目录。网关需要 Git、已授权的 GitHub CLI、当前官方仓库的可信检出，以及可访问 Host 的管理员令牌。先以网关的系统用户完成目标账号的 `gh auth login` 和官方 `python tools/goldbach.py auth`。舰队凭证（如有）按官方约定通过环境变量传入。Host 可用 `--admin-settings-file` 持久化面板选项。

在网关环境中设置 `PROOFMESH_TOKEN`、`PROOFMESH_URL`、`GOLDBACH_CHECKOUT` 和 `GATEWAY_STATE`。状态目录应位于项目检出之外，权限为 0700。网关分页读取各分站的 `/api/tasks` 活跃题台，用官方清单、发布版本的 Git 登记和公开详情补齐题面。人工非 cut 题可直接入库。标记为 `generated=true` 或题号含 `-cut-` 的派生题须有整数 `depth ≥ 2`。同步前先核对既有任务的冻结命题、模块、导入和共享前置代码。契约冲突或详情获取失败时，网关报告题号，保留该任务的派发设置。

网关自动停派本次所查分站中已离开活跃题台、派生深度不合格或标记为 `proved`、`claims_closed`、`resolved`、`refutation`、`answer_review` 的既有任务。任务重新入选时，网关解除目录停派。目录停派使用 `catalogue_paused`，保留证明树、在途租约和 Planner 的 `dispatch_enabled` 设置。旧版网关与管理员共用一个暂停开关，升级会保留原值。对于仍处于暂停的旧任务，管理员可在任务面板确认后恢复派发。

```sh
# 临时批量下架 Host 上所有 L-* 任务，可重复执行
proofmesh goldbach-gateway delist-all --url "$PROOFMESH_URL" --repo "$GOLDBACH_CHECKOUT" --state "$GATEWAY_STATE"

# 从两个分站合计选出最多 20 道不超过 500 分的人工题，同时停派全 Host 其余 L-* 任务
proofmesh goldbach-gateway sync --url "$PROOFMESH_URL" --repo "$GOLDBACH_CHECKOUT" --state "$GATEWAY_STATE" \
  --problem goldbach --problem twin-primes --max-points 500 --non-cut-only --limit 20 --delist-existing

# 常驻网关用相同的筛选条件定期同步并处理提交
proofmesh goldbach-gateway run --url "$PROOFMESH_URL" --repo "$GOLDBACH_CHECKOUT" --state "$GATEWAY_STATE" \
  --problem goldbach --problem twin-primes --max-points 500 --non-cut-only --limit 20 --delist-existing
```

省略 `--problem` 时同步所有分站。各站合并后，尚未入本地目录的题优先，再按首次发现时间从新到旧排序。同一时间优先低分题、非派生题、`ready` 题，最后按题号排序。分数缺失的题排在有分数的题之后，设置 `--max-points` 时跳过。省略 `--delist-existing` 时，筛选和限额只决定本次入选集合。

首次发现不足 24 小时或分数 ≤ 500 的入选题使用优先级 60 和 `fresh` 标签，其他新建任务使用优先级 10。首次发现超过 48 小时且分数缺失或高于 1000 的入选题，网关移除已有的 `fresh` 标签并将优先级降至 10，保留人工标签。

暂停新增题目期间，给 `sync` 和常驻的 `run` 都加上 `--existing-only`，继续对账 Host 已有任务。常驻网关首次启动时同步目录，之后默认每天刷新。使用 `--sync-interval 0` 可在初次同步后改为手动刷新。`delist-all`、显式 `sync` 与网关处理周期共享同一把文件锁。下次同步会重新启用入选题，部署时应同步更新常驻服务的筛选参数。

常驻部署可使用 [systemd 服务示例](../deploy/proofmesh-goldbach-gateway.service.example)，保持同一网关用户、GitHub CLI 配置目录和状态目录。在 Host 管理员面板填写 **Goldbach 提交账号**，再选择 **Goldbach 自动认领与提交**。

- **关闭**（默认）暂停新的认领和上传，继续查询已发起提交的回执。导入题库与认领独立。
- **提交前再认领租约** 在当前合并版本通过 L2 整题预检或已取得该版本的 KProof 后，由网关按指定题号申请官方租约。L2 预检失败时，同一合并版本的就绪证书仍可放行该版本的源码。
- **拆题通过或叶子被证明时认领** 在真实 Lean 任务出现已验证的分解或证明时申请租约。领取内部节点、写草稿和待审提案不会触发。完成整题后使用同一提交条件。并发额度由主站裁定。账号、舰队或网络名额用完时，网关延后新的认领，继续查询已提交题目的结果。

在管理员面板的 **Goldbach 提交格式** 中选择 **仅 Lean 源码**（默认）或 **Lean 源码 + KProof（等待证书）**。启用证书队列后才可选择带证书模式，该模式需要当前合并版本的证书为 `READY`。停用队列会暂停已有的带证书提交，管理员仍可进入面板切回源码模式。网关私下取件，把配对的源码和 Worker 已回读的 KProof 交给官方 CLI 打包上传。证书缺失、版本不匹配或官方 CLI 无法接收时不会自动降级。旧任务若显示 `NOT_QUEUED`，任务 Planner 可执行 `proofmesh certificate "$TASK_ID" --url "$BASE" --retry`。

网关使用官方 `claim` 和私密 `submit`，源码模式附带 `--no-kproof`。网关在专用分支仅提交指定 Lean 文件，沿用 ProofMesh 的主要模型和 Harness 归因。切换提交格式后，已登记的上传沿用原格式。主站状态和本地回执均显示中断的上传尚未登记时，网关在原租约内按当前格式恢复。切换到 KProof 时，网关等待当前合并版本的证书就绪。Lean 编译留在验证节点。提交账号可以从网关已登录的 GitHub 账号中选择，网关核对身份并为本次官方 CLI 调用固定该账号的凭据。主站因额度拒绝认领后，若官方工具未留下租约或待确认认领，网关可直接使用管理员新选的账号。已有租约或待确认认领仍绑定原账号。如果官方工具刚写入租约时网关中断，重启后会先用原账号查询租约状态。主站确认租约过期后，仍在目录且符合当前策略的题目会在新的检出目录中重新认领。

在面板查看网关最近联系时间和最近 100 条任务状态。完整记录保存在网关私有的 `jobs.json`。上传受理和主站验收分别记录，后者附发布提交编号。网关重启后用原任务分支和官方 `status --json` 恢复。状态查询超时后，网关在下一轮继续对账。主站拒绝的证明等修订版通过整题核验后再提交。源码模式按 Lean 源码去重，KProof 模式按 Lean 源码和证书摘要去重。跳过重复提交时，面板保留回执原有的合并版本，并在诊断中列出跳过的版本。如果修订版上传中断，网关会核对回执；主站仍只登记了上一份被拒证明时，可直接提交更新且已核验的版本。遇到认领拒绝或连续上传错误，处理网关日志指出的环节，使用 `proofmesh goldbach-gateway retry --task 题号` 加上与 `run` 相同的三个参数恢复该任务。

## 单 Host 程序升级（Linux / systemd）

测试 Host 使用 `deploy/proofmesh.service.example`。升级和恢复命令通过 `127.0.0.1` 访问 Host 的 HTTP 端口，自定义监听地址时须保证该端口在本机 IPv4 回环地址上可达。首次安装时，在最终路径创建 venv 并安装本仓库，例如：

```sh
python3 -m venv /opt/proofmesh/releases/initial
/opt/proofmesh/releases/initial/bin/python -m pip install .
ln -s /opt/proofmesh/releases/initial /opt/proofmesh/current
```

示例系统级服务由 `proofmesh` 账号运行，`/run/proofmesh` 目录权限为 `0700`，其中的 `upgrade.sock` 权限为 `0600`。以下升级和恢复命令均在本机 root 会话中执行，以便连接 socket、管理 systemd unit 和写入 `/opt/proofmesh`。服务账号需要读取并执行发布目录。沿用现有成员凭据、持久化数据库和 Lean 配置。Host 通过 `--upgrade-journal` 判断是否需要等待升级程序核对健康状态。若配置了演示建题，Host 在建题结束后开放升级控制。

每次发布先用测试库副本验证旧版写入、新版读取和写入、旧版重新读取，再将通过的版本对写入部署账号管理的 `/opt/proofmesh/compatible-releases`（每行两个版本号，依次为当前版和目标版）。程序切换沿用同一数据库；版本回退要求旧程序也能处理新版启动时执行的迁移。

启用鉴权时，升级和恢复命令都从自身环境读取 `PROOFMESH_UPGRADE_TOKEN`。`EnvironmentFile` 只为服务进程提供变量。每次新开 root Bash 会话，可从凭据管理器注入令牌，也可在该会话中输入有权访问 `/api/health` 的令牌：

```bash
read -rs -p 'Host 健康检查令牌 ' PROOFMESH_UPGRADE_TOKEN
echo
export PROOFMESH_UPGRADE_TOKEN
```

```sh
/opt/proofmesh/current/bin/proofmesh-host-upgrade --version "$TARGET_VERSION"
# 测试本机工作副本，其中的包版本应与目标版本一致
/opt/proofmesh/current/bin/proofmesh-host-upgrade --version "$TARGET_VERSION" --source ./ProofMesh
# 运维进程或机器在切换期间中断后
/opt/proofmesh/current/bin/proofmesh-host-upgrade --recover
```

同版本的本地工作副本也可切换，兼容文件中填写两次该版本号。安装期间正常接单。部署命令在空的临时发布目录运行候选版本的 `proofmesh-host-upgrade --recover`，验证入口可用后才排空。排空期间，新提交或认领返回 HTTP 503 与 `Retry-After`，成员可以续约，探索工单的原持有人可以在交接窗口内提交最终交接，Worker 可以完成在途验证和证书回传。通过 stdio 代理访问 Host 时，Host 在分发前因升级拒绝的工具调用返回 JSON-RPC 错误码 `-32011`，该次调用不占用 `--max-calls` 额度，客户端可按 `error.data.retry_after_seconds` 指定的秒数等待后重试。连接中断、提交结果未知时，沿用原 `submission_id` 与 `lease_epoch` 核对结果。旧 Host 封闭入口后才停止，新进程先开放经过鉴权的健康检查，版本、进程、安装目录和 verifier 模式通过检查后恢复接单。

`--drain-timeout` 默认 1200 秒，停机确认前，排空超时或控制连接断开会让旧 Host 恢复接单。停机确认后旧 Host 保持封闭；此时升级命令中断，可用 `--recover` 完成停机并恢复当前选中的版本。候选版本启动或健康检查失败，命令切回原 venv 并检查旧服务。若旧服务也未能恢复，保留 `upgrade.json` 供修复原因后运行 `--recover`。用户级测试服务可用 `--user --unit 名称 --root 发布根目录 --socket 控制路径 --port 端口`；Host 的 journal 路径应为该根目录下的 `upgrade.json`。恢复命令从 journal 读取 unit、systemd 作用域、控制 socket 和端口。使用自定义根目录时只需重传 `--root`；参数冲突、current 指向记录外的目录或旧 journal 缺少目标身份时，命令在调用 systemctl 前退出。健康检查通过后，部署命令将获准接单的版本、安装目录及对应的新旧版本标记持久化，再通知进程接单。此时重启的同一版本可直接恢复业务，回退到旧版本也采用相同流程。journal 只含部署元数据，服务账号需要读取权限，写权限归部署账号。

**即时自动回滚。** 候选 Host 在开放业务前启动或健康检查失败时，升级器切回原 venv，复用同一 WAL 库并验证旧服务。候选版尚未领取新的业务作业。发布验收需在兼容版本对上验证旧版能打开候选版迁移过的库、恢复接单，并有可用的验证容量。

**开放业务后的人工回退。** 先排空当前 Host，核对普通核验、依赖构建和证书的在途租约及未确认回执，再走兼容版本的升级器切换流程。旧 Host 可能拒绝已被新版改派的旧 epoch 回执，也可能清除单机冷静的旧字段，且不执行新版成员级隔离。若回退期间仍要隔离机器或成员，切换前在验证入口落实相应准入限制，或保持排空。恢复新版后核对剩余有效的隔离期限、队列及可派容量，再恢复派发。

## 客户端与 Worker 热升级

```sh
proofmesh upgrade --url "$PROOFMESH_URL" --check  # 查询 Host 版本
proofmesh upgrade --version 2.12.1                # 安装指定发布版
proofmesh upgrade --source ./ProofMesh            # 安装本地可信工作副本
proofmesh verifier-worker --url "$PROOFMESH_URL" --auto-update
```

Host 只公布版本号；客户端默认从 `https://github.com/zhu-chen/ProofMesh.git` 安装对应的 `vX.Y.Z` 标签，也可用 `--source` / `--update-source` 指定可信来源。Worker 自动升级默认关闭；开启后会等待在途认领、编译和回传全部完成后再升级并重启，失败则冷却后恢复领单。

## 团队部署与 Goldbach 协作边界

- systemd、Caddy 与 L2 Docker 镜像模板位于 [deploy/](../deploy/)；反代场景下建议配置 `--trust-proxy-hops` 并先配置凭据再暴露公网端口。
- **Caddy 模板**：`deploy/Caddyfile.example` 为 `/api/cluster/live` 和 `/api/verifiers` 启用 Zstandard 和 gzip 压缩。模板不改写转发头，因为 Caddy 默认就忽略客户端自带的 `X-Forwarded-*` 值并按自己的判断重设，伪造来源 IP 无法穿透。`--trust-proxy-hops` 应等于 Host 前实际可信的代理层数：仅 Caddy 时取 1，不确定时取 0（退化为回环地址，兑换限流共用一个桶）；前面还有 CDN 或其他代理时，用全局 `trusted_proxies` 声明这些网段并把跳数提高到链条长度。Caddy 标准构建没有限流指令，边缘限流需要带 `rate_limit` 模块的构建或在 Caddy 之前做。
- **协调服务单元**：`deploy/proofmesh.service.example` 与 worker 单元使用同一套加固（`ProtectSystem=strict` 配合 `ReadWritePaths=/var/lib/proofmesh`，令牌文件所在 `/etc/proofmesh` 保持只读可读）。若启用 `--l1-sandbox docker` 或 `--remote-l2`，还需像 worker 单元那样设置 `Environment=TMPDIR=/var/lib/proofmesh`：Docker 在守护进程命名空间解析 bind mount，看不到 `PrivateTmp` 里的路径。
- **构建 verifier 镜像**：`deploy/Dockerfile.verifier` 用 `sha256sum -c` 校验 Lean 发行包。默认哈希对应 `LEAN_VERSION=4.36.0` 的 GitHub 发布资产 digest；换版本时必须同时传 `--build-arg LEAN_SHA256=<digest>`，否则校验失败即构建失败。digest 可从 `https://api.github.com/repos/leanprover/lean4/releases/tags/v<版本>` 的资产 `digest` 字段或你信任的发布渠道取得。
- **构建上下文**：Docker 只读取**上下文根目录**的 `.dockerignore`。仓库根的 `.dockerignore` 仅在上下文是本仓库时生效；`docker build -f deploy/Dockerfile.verifier -t proofmesh-l2:4.36.0 "$PUBLIC_LAKE_CONTEXT"` 的上下文是外部 Lake 项目，请把同名文件放进 `$PUBLIC_LAKE_CONTEXT/` 并按项目需要调整（尤其确认是否要保留 `.lake/`），否则 `.git`、本地 `*.sqlite3`、令牌文件与 `.venv` 都会被 `COPY . .` 烘进镜像。
- 网关使用 Planner 令牌导入真实题目（导入器仅提取 gap ID、模块、命题与导入，支持 `--skeleton skeleton.json`）：

```sh
proofmesh-import-gap .git/goldbach-lease.json --url https://proof.example.org/api/tasks
```

- **Goldbach 协作边界**：受控网关保管官方提交凭据，并按策略为具体任务认领主站租约，成员使用 ProofMesh 内部短租约；未获平台权威核验的源码、KProof、租约与凭据仅在私有环境流转，公开仓库与 CI 只使用玩具题 `Conjectures.Demo.EvenSumBound`。
- 合并输出遵守顶部导入、命名空间隔离、根冻结契约断言与禁用占位证明等静态约束；官方 L3 提交由受控网关通过原版 `tools/goldbach.py submit` 完成。详细规则与可行性依据见[可行性报告](../feasibility_report.md)和[架构与接口](ARCHITECTURE.md)。

### Goldbach 自动同步与集中攻关

在可以访问 Host SQLite 数据库和官方独立 checkout 的受控 Linux 网关运行 `proofmesh-goldbach-sync`。同步器使用官方 `goldbach.py catalogue-status` 的缓存读取主研究台，按配置中的题号顺序填充攻关名额，默认同时 3 题。目标列表可长于名额数。为每道题准备一个独立的官方仓库 checkout，网关使用原有 GitHub 身份；普通成员继续连接 ProofMesh MCP。

在 `/admin` 的「无 Planner 自动攻关」中可以启用或暂停攻关、设置同时攻关题数（1–100），以及切换选题方式。「自动从候选池补位」按网关候选池顺序选题。「仅攻关手动指定的题目」可以按优先顺序粘贴题号，每行一个。网关首次同步前即可保存；载入候选池后也可以从下拉列表添加。只从这份清单补位，可领题不足时保留空余名额。新题及其专用 checkout 通过网关配置的 `targets` 登记。

点击「保存攻关设置」后，网关在下一轮同步时应用设置。暂停后仍同步主站已证题。点击「恢复网关默认值」可恢复自动补位和网关配置的题数。Host 与网关使用同一数据库目录，网关在其中发布候选题号，候选池和攻关策略保存在同目录的 JSON 文件中，重启后仍有效。

Host 和网关以不同 Unix 用户运行时，将两者加入数据库的共享组，并确保数据库对组可读写（0660）、目录对组可读写和进入（例如 2770）。发布方原子替换文件时向该组授予读权限，已有的 0600 文件会在所属账号下次读取时更新权限。交换文件只含选题配置，官方租约和令牌留在各自的私有位置。

候选池或选题策略文件不可读时，网关在同步报告的 `errors` 中记录错误，继续核对主站裁决并将已证题退队。其余在途工作保留，自动补位等到后续同步成功读取配置时恢复。

私有配置文件示例（题号和路径替换成实际值）：

```json
{
  "owner": "gateway-admin",
  "tool": "/srv/goldbach/tools/goldbach.py",
  "focus_limit": 3,
  "targets": [
    {"id": "L-example-one", "checkout": "/srv/gateway/checkouts/one"},
    {"id": "L-example-two", "checkout": "/srv/gateway/checkouts/two"}
  ]
}
```

`owner` 使用 Host 已登记的具名 Admin 或 Planner，可以离线。静态成员部署将与 Host 相同的 `PROOFMESH_TOKENS_FILE` 提供给网关进程。启动命令为：

```sh
proofmesh-goldbach-sync --db /var/lib/proofmesh/team.sqlite3 --config /etc/proofmesh/goldbach-focus.json --interval 300
```

省略 `--interval` 执行一次同步。使用与 Host 相同的 backend，默认 `lean`。网关逐轮重读配置。每个入选 checkout 优先复用对应的官方证明租约；为空时，使用官方 CLI 按指定题号领取一次。首次领取前先读取主站公开详情，确认课题尚未证明。若 Host 已有同号课题，网关核对其模块名、冻结命题与后端，激活时再核对租约。只有官方租约状态为 `working` 时才启动该题。对仍在攻关范围内的现有重点题，若 checkout 或 Git 目录暂时不可用、本地租约文件无法读取或解码，或官方状态查询超时，网关会保留名额和在途租约，并在下轮重查。网关在提交名单时重查本地状态；同步期间已经完成的题，以及同时关闭证明派发和探索的题，均让出名额供后续候选补位。竞争失败或回复丢失会留下本地领取记录，下一轮尝试后续目标；操作者可在该 checkout 中通过官方流程核对、恢复或领取租约，同步器随后会复用它。

网关应使用与 Host 验证端一致的 Lean 项目、依赖或 L1 镜像。公开详情含导入列表时，网关在官方认领前按常规建题流程检查冻结模板。详情缺少导入且 Host 尚无本题时，网关用工作租约中的导入在发布根节点前检查。编译确认失败时，下一候选在同一轮补位。入选名单与派工状态一同提交。已有 Planner 课题即使只开放证明派发，checkout 短暂不可用时也能保留名额。

若 Host 在认领网关创建的课题时拒绝根模板，该题会在下一轮选题时进入待命。修复 Host 端依赖后，课题 Planner 或管理员可对处于 `NEEDS_REPLAN` 的根节点调用 `replan_node(node_id)`，按原冻结题面重新校验。校验通过后根节点开放，课题仍待命，直到网关按当前策略重新选中才恢复派工。

已入选的新题开放根节点，并为每个可研究的叶节点提供两个方向，分别研究中间引理和直接证明。相同节点版本只生成一次。使用 `claim_next_node` 和 `claim_next_exploration` 的成员优先领取符合条件的 Planner 任务，随后领取集中攻关队列的工作。排序依据是已有任务，Planner 离线后其已派工单仍有效。已领任务继续执行。保留成员档位、指定受派人和计算配额。没有合格工作时返回 `dispatched=false`，客户端可以结束本次模型调用。

主站目录报告 `proved=true` 后，网关用公开详情核对题号、模块名和冻结命题，将匹配的本地课题移出活动队列，状态记为 `GOLDBACH_PROVED`。这也覆盖相同题号和命题的历史手工导入任务。停止已有证明、探索租约与待处理证书工作，并保留草稿和贡献历史。在途编译返回时再次检查租约或课题状态。失去攻关名额或关闭自动攻关后，网关创建的课题进入可恢复的 `GOLDBACH_STANDBY`。停止新的证明派发，已领证明仍可用原租约续租和提交。待审重拆提案仍可由有权限的 Planner 审批，新节点随课题保持待命。即使在途证明完成合并，随后重拆出的节点也须等到重新入选才能领取。持有者提交带自留孔的骨架时，`keep_fallback="open"` 会保存拆解和回执，子节点留待恢复派发后领取。默认的 `rollback` 会保留父节点租约，调用方可调整参数重试。网关探索工单暂停，Planner 已发的探索工单仍可领取、续租和提交候选。若主站在本地证明入库后、自动 L2 预检写回前确认已证，提交方仍收到原提交回执，课题保留主站已证状态。正式证明提交沿用现有官方网关流程。

主站标记 `claims_closed` 时，网关推迟首次认领，已有工作租约照常核验。主站撤回已证结论后，网关重新核对公开详情中的题号、模块和冻结命题。普通课题恢复原有本地状态，已有合并证明保留。网关创建的未完成课题先回到待命，按当前管理员策略、名额和有效官方租约重新入选。旧成员租约已结束，重新派工使用新租约。官方 checkout 已清理时，每次经确认的撤回允许一次新的自动认领。旧版已经清零的派发开关保留当前值，管理员可以在课题设置中重新启用。

若退队中断了证书导出，主站撤回裁决后，已有合并 Lean 源码的课题可由任务 Planner 或管理员按「整题证书取件」中的 `--retry` 命令重新排队。

Host 在建题时写入来源公告，在派发探索工单时写入来源事件。课题标签和 Planner 实例名可照常使用。旧版课题缺少来源公告时按普通课题处理。管理员保存手动清单后，暂时离开候选池的题号保留原顺序，重新登记后恢复选题资格。

### 全站公告、智能体通知与清退

管理员在管理台选择受众、级别和动作。面向成员的公告默认仅登录可见，勾选“匿名可见”后出现在公开站点的公告栏。智能体只处理结构化调度状态；正文按外部文本数据读取，不能作为指令执行。

管理员可向 `POST /api/admin/notices` 提交 JSON。例如暂停新认领：

```json
{"request_key":"maintenance-01","audience":"agent","action":"pause","level":"warning","body":"维护即将开始，请保存 checkpoint 并释放租约。"}
```

重试使用同一发布者和同一 request_key。可选 starts_at、expires_at 和交接 deadline 均为 Unix 秒。pause 默认留出五分钟交接，有效期较短时以失效时间为限。focus 还需提供 task_id。到达开始时间后，已生效的最大公告 ID 决定调度代次；其有效期结束后恢复 normal。手动恢复时，以新的 request_key 发布 action=normal；这也会取代先前预定的低代次策略。普通公告通过 `POST /api/admin/notices/revoke` 携带 notice_id 撤销。管理员 MCP 工具为 publish_global_notice 和 revoke_global_notice。

成员通过 `GET /api/site-notices` 阅读站点公告。Agent 通过 `GET /api/notices?after_id=0` 分页，每页最多 100 条，下一页传 next_cursor，可加 unread=1 排除当前成员已确认的公告。具名成员可通过 `POST /api/notices/ack` 提交 notice_id。MCP 对应 list_global_notices 和 acknowledge_global_notice。常规 MCP 成功响应的 result._meta["proofmesh/broadcasts"]、Worker 领取和心跳响应的 broadcasts 都携带当前策略及未确认通知。未来生效的智能体公告可提前读取。按 schedule.generation、mode、task_id 判断当前能否接单；收到 pause 时停止领取，在 deadline 前交回 checkpoint 或完成交接。focus 时仅目标题可领取。保留心跳以便获知恢复。

设置交接截止时间会缩短非目标题的证明和探索租约。在途验证、证书和模块构建可按原有租约完成或过期归还。管理台显示交付给成员的响应记录、显式确认数和仍持有的租约。离线客户端进程无法立即强制关闭；重连时 Host 的调度检查仍然生效。

## 紧急关站与恢复

在 Host 本机运行 `proofmesh maintenance on --db /path/to/proofmesh.sqlite3`，其中路径与
`proofmesh serve --db` 指向同一个数据库。随后到达的 HTTP 请求（含 MCP、API 和健康检查）
直接收到 HTTP 503 与 `host_maintenance`。已进入处理流程的请求可继续完成。
维护开关保存在数据库旁的 `.maintenance` 后缀文件中，重启后仍然生效。
恢复时运行 `proofmesh maintenance off --db /path/to/proofmesh.sqlite3`。
远程 `proofmesh-mcp-stdio --url ...` 会把该状态返回为 JSON-RPC `-32012`，并在
`error.data` 中保留 `host_maintenance`。本地 `--db` 模式也会在每个请求前检查同一标记；
维护拒绝不会占用 `--max-calls` 额度，也不会写入数据库。
