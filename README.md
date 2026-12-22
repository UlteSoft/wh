# wh

ROS Hub 的 Rust 命令行客户端。通过浏览器或个人访问令牌登录，为 wasm-git 提供本站的 HTTPS 授权，按账号权限查询和管理资源。下载指定版本的 Wasm ROS 应用，检查主模块和预加载库，调用本地 WROS 工具链验证签名，在用户确认后运行一次，并向 Hub 发送带签名的执行回执。

部署和同机浏览器配对面向 Linux。发布包包含客户端、本文档和对应源码。部署还需要本机已配置的 `wros-deployer`、`uwvm2-ros`、`wasm-cosign`、相应策略和 Hub 注册目标。

## 安装

Hub 配套版请按页面提供的命令校验并安装。下列 GitHub 下载示例适用于 0.6.1 版本。

从 [GitHub Releases](https://github.com/UlteSoft/wh/releases/tag/v0.6.1) 下载对应平台的压缩包和 `SHA256SUMS`，在下载目录核对摘要后安装。Linux 和 macOS 提供 x86_64、aarch64 两种架构，Windows 提供 x86_64。Linux x86_64 示例使用以下命令，ARM64 请将文件名中的 `x86_64` 改成 `aarch64`。

```sh
(
  set -eu
  archive=wh-0.6.1-linux-x86_64.tgz
  grep -F "  $archive" SHA256SUMS | sha256sum -c -
  work=$(mktemp -d)
  trap 'rm -rf "$work"' EXIT
  tar -xzf "$archive" -C "$work" wh
  install -Dm755 "$work/wh" "$HOME/.local/bin/wh"
  "$HOME/.local/bin/wh" --version
)
```

将 `~/.local/bin` 加入 `PATH`。macOS 可用 `shasum -a 256 文件名` 核对，解压后将 `wh` 放到 `PATH` 中。Windows 可用 PowerShell 的 `Get-FileHash -Algorithm SHA256 文件名` 核对，用 `tar.exe -xzf` 解压后将 `wh.exe` 所在目录加入 `Path`。在各平台执行 `wh --version` 和 `wh auth login --help` 核对安装结果。

也可使用 Hub 仓库页提供的下载和校验命令。要自行构建，请进入仓库根目录或压缩包内的 `source` 目录。开发环境使用 Rust 1.98。

```sh
cargo test --locked
cargo build --release --locked
./target/release/wh --help
```

## Hub 自动安装部署助手

Linux 客户端 0.6.1 支持 Hub 的 `--assist` 交接选项。使用 [部署助手 v0.7.0](https://github.com/UlteSoft/wasmros-deploy-assistant/releases/tag/v0.7.0) 的独立可执行文件，目标机需提供 glibc、允许执行的私有临时目录和 cgroup v2。主机配置、受信任的签名工具、监督运行时、密钥和授权策略由目标管理员提供。

```sh
wh assistant --from https://hub.example.org inspect
wh plan /etc/wh/target.json run/handoff.json run/release.tar --assist
wh deploy /etc/wh/target.json run/handoff.json run/release.tar --assist --assist-profile front
```

- 首次使用按本机系统与架构从 HTTPS Hub 下载 `/assets/wros-assist-0.7.0-平台.bin`。下载不带登录凭据，不跟随重定向。核验内置的长度和 SHA-256 后写入私有 assistants 缓存，每次启动前复核。失败时停止本次部署。目标交接使用目标文件的 Hub 与 CA。独立命令可用 `--from` 或已配置的 Hub。
- `wh assistant` 始终使用受管程序。未设置旧别名时也可以用 `wh assist`。已有手动安装的别名继续有效，不参与 `--assist` 的核验。
- 默认使用 `/etc/wros-assist/profiles.json`，可用 `--assist-config` 指定受保护的配置绝对路径。按助手格式将目标类型设为 `hub`，固定当前 wh 与目标文件的绝对路径和摘要。升级后须重新核对。缺少默认文件时只做设备盘点和 CPU 预算。指定配置、配置名或 `--assist-controllers` 时必须匹配，不能降级。
- 仿真需要推进中的时钟和输入话题。实机按驱动及型号或 USB 身份匹配。多个候选用 `--assist-profile` 选择。指定 `--assist-controllers` 时还要有可用的 ros2_control。输入话题采样需要目标机上的 `/usr/bin/timeout`。XML 用摘要绑定配置、匹配设备、仿真时钟状态和控制器清单，保留原始观测在本机。确认后复查绑定与 CPU 预算。变化时重新审阅。
- 探测信息只保留在目标端。wh 用实际导入与审核过的权限生成 XML，向 wros-deployer 申请验签和本地审批。Hub 交接不加载未登记厂商驱动。独立原生驱动清单请使用助手的本地生成和审批流程。
- 预览与执行均把主模块、所有预加载模块和权限建议的长度与 SHA-256 绑定到 `deployment.lock`，由 XML 固定锁文件摘要。初始安全代为 1，目标已有更高安全代时须由管理员提供适配其策略的发布方案，不能清除防回退记录。

### 原生关节观测

在 Linux 目标机为助手配置已审核的 `target.native`。固定驱动、ELF 签署证书、硬件编号、驱动目录、独立 UID、版本和风险上限 6。驱动与站点端点由本站管理员提供。发布包无法修改这些值。ROS 的 8 种 site 配置还要固定 ROS CLI、发布节点、关节话题与 SDK 端点。部署前助手复核关节名、顺序、坐标系和发布者 GID。

```sh
wh plan /etc/wh/target.json run/handoff.json run/release.tar --assist --assist-profile lab --assist-native tesla-optimus-site@1.0.0
wh deploy /etc/wh/target.json run/handoff.json run/release.tar --assist --assist-profile lab --assist-native tesla-optimus-site@1.0.0
```

主模块的 WSEA 签名和对应的操作员、VM 策略需要 ROS 能力位（单独使用时为 `--capabilities 32`）。发布声明需匹配实际 IPC、时钟与编解码导入，并声明同一版只读状态请求。驱动与契约均写入离线锁。wh 拆分可用 CPU 配额，复核签名和用户审批摘要，再交 wros-deployer 执行。只有部署器证明已交付一帧且全部检查通过，才记录完成。成功只证明本次观测，不承诺持续连接或运动控制。其他厂商控制路由继续使用部署器交互审核。

## 纯命令行登录

在「个人访问凭据」的「访问令牌」页创建有期限的个人令牌，限定工作空间、项目和操作，例如 `repositories.get`。仅使用为当前 HTTPS 站点签发的令牌。终端没有图形显示时，`wh auth login --hub https://hub.example.org` 会提示隐藏输入。也可以直接从标准输入读取：

```sh
wh auth login --hub https://hub.example.org --with-token < /secure/path/hub.token
wh auth status
wh whoami
wh api list
wh api describe repositories.get
printf '%s\n' '{"params":{"repositoryId":"robot-nav"}}' | wh api repositories.get --input -
wh auth logout
```

- 输入只包含个人令牌。不要把密码、Cookie 或 `Bearer` 前缀放进去。文件应仅本人可读。私有 CA 用 `WH_CA_FILE` 指向可信 PEM 文件。
- 登录和后续命令通过 HTTPS 核验令牌。Linux 临时会话仅在代理内存中保留令牌，最长 1 小时，空闲 15 分钟断开。过期或被撤销的令牌无法继续使用。退出只断开本机连接，在网页撤销可停用令牌。
- `wh whoami` 显示主体 ID、令牌范围和有效期。`wh api list` 列出与授权范围匹配的操作，实际资源权限仍由 Hub 核对。修改需加 `--write`。网页确认和二次验证仍需浏览器配对。
- 脚本可由密钥管理工具注入 `WH_TOKEN` 并设置 `WH_HUB=https://hub.example.org`，直接运行 `wh auth status`、`wh whoami` 或 `wh api`。环境变量优先，不启动代理。结束时用 `unset WH_TOKEN`。项目服务账号的 `tokenFile` 仍按目标配置使用。

## 设备授权和账号切换

`--hostname hub.example.org` 可替代 `--hub https://hub.example.org`，支持指定端口。`wh auth login --web --clipboard` 打开授权页并复制一次性配对码。用 `--device --clipboard` 复制跨设备授权码。剪贴板不可用时仍可手动输入。只在信任的本机剪贴板上使用此选项。`wh auth status --profile work` 在线核验指定账号，不切换当前账号。

在没有桌面的终端上执行以下命令。用另一台可信设备访问终端显示的地址，在个人访问凭据页选择「授权另一台设备上的 wh」，输入终端上的设备码，核对工作空间、项目、操作和到期时间并完成二次验证。设备码五分钟内有效，只能领取一次。只批准自己刚发起的登录。

~~~sh
wh auth login --hub https://hub.example.org --device --profile work
wh auth status --all
wh auth switch work
wh auth refresh --with-token < /secure/path/new.token
wh auth logout --profile work
~~~

Linux 的 `--web` 连接同机浏览器，`--no-open` 只打印同机配对地址。`--device` 和 `--with-token` 默认使用临时代理。指定 `--profile` 保存具名账号，默认使用系统凭据库，Linux 需要 `secret-tool`。无凭据库的 Unix 环境可以显式选择 `--store file`，令牌明文保存在权限为 0700 的 `WH_CONFIG_DIR` 或默认配置目录中，文件权限为 0600。保存失败不会自动改用明文。`WH_TOKEN` 优先，其次为运行中的代理和当前保存的账号。切换或替换保存的账号前，先停用环境令牌并断开当前代理。刷新和退出只替换或删除本地凭据，旧令牌须在 Hub 撤销。

macOS 13 及以上与 Windows x86_64 支持令牌、设备授权和 API 命令。`--web` 在这些系统上打开设备授权页，默认保存在钥匙串或由 Windows 当前用户保护的凭据文件中。浏览器逐次确认、本机签署、部署和 wasm-git HTTPS 代理仅在 Linux 上提供。

`wh auth status --all --hostname hub.example.org` 只列出指定站点的已保存账号。`wh auth switch --hostname hub.example.org` 在该站点仅有一个其他账号时切换，有多个可选账号时用 `--user work` 指明本地名称。省略站点时，自动切换限于当前站点。`--profile` 与 `--user`（`-u`）均使用本地账号名称。

用 `wh auth refresh --profile work --with-token < /secure/path/new.token` 更新指定账号，其他账号的活动状态保持不变。用 `wh auth logout --hostname hub.example.org --user work` 删除匹配的本地凭据。在网页「个人访问凭据」中撤销令牌才会使它在其他设备上失效。

## 常用命令

~~~sh
wh config set project "$PROJECT_ID"
wh repo list --paginate --json id,name --table
wh repo set-default robot-nav
wh pr list
wh issue list
wh workflow list
wh run watch "$RUN_ID"
wh release list
wh search robot
wh status
wh alias set repos repo list
wh repos --jq '.items[].name'
wh completion bash
~~~

`WH_ORGANIZATION`、`WH_WORKSPACE`、`WH_PROJECT` 和 `WH_REPO` 可覆盖默认配置。没有默认仓库时，从当前目录的 wasm-git 远端读取与登录站点相同的 origin。`wh api` 支持 `-f params.repositoryId=robot-nav`、`-F query.limit=20` 和 `--paginate`。`--jq` 调用本机 jq。退出码 0 表示成功，1 表示操作失败，2 表示命令语法错误，4 表示需要登录。补全支持 bash、zsh、fish 和 powershell。

修改 Hub 数据需显式传 `--write`。`wh pr review` 和 `wh pr merge` 可加 `--revision` 和 `--head` 检查预期版本。`wh workflow run` 需要 `--version-id` 和 `--revision`。重跑仿真时用 `--scenario` 提供原场景选择文件。`wh release upload` 在项目中登记文件，发布仍需完成 Hub 发布准入流程。`wh release download` 验证文件长度、分段范围和完整摘要后写入新文件。

用 `wh issue edit "$ISSUE_ID" --add-label bug --remove-label triage --write` 调整标签，`--title` 和 `--body` 可修改标题和正文。用 `wh issue close "$ISSUE_ID" --write` 关闭，`wh issue reopen "$ISSUE_ID" --write` 重新打开。三条命令都先读取 Issue，提交时校验修订号。可加 `--revision` 指定已核对的修订号。遇到冲突先用 `wh issue view "$ISSUE_ID"` 确认最新内容。

令牌只能调用获准的操作。Issue 还需要 `repositories.get` 或 `resources.get` 核对主题归属。`wh status` 需要 `notifications.inbox.list`。公开搜索和公开目录使用匿名请求。组织目录、私有搜索、网页确认和二次验证使用浏览器配对。

`wh browse --print` 显示当前仓库的网址，省略 `--print` 会打开浏览器。`wh repo sync` 仅快进同步，`wh pr checkout 12 ./review-12` 将指定 PR 的提交导入新目录。创建 PR 时可仅给出 `--source-branch` 和 `--base-branch`，客户端从同一代分支引用中解析两个提交。`wh release pr` 管理发布版本的协作请求，`wh release create` 创建版本草稿。使用 `wh release download --resume` 可在同一账号配置目录中保留未完成的分段，成功后删除缓存。

`wh workflow run --name` 按唯一名称选择已启用工作流最近的有效修订。`wh run watch` 输出日志并在运行未成功时返回非零状态。`wh secret set` 使用终端隐藏输入或标准输入，工作空间变更需先完成 `wh auth reauth --scope workspace-governance --id "$WORKSPACE_ID"`。`wh ssh-key add key.pub --title laptop --write` 只接收公钥。保留浏览器授权页以确认写入。

`--template '{{.name}}'` 逐行格式化记录，支持嵌套字段。`wh extension install NAME FILE --sha256 DIGEST` 将已核对摘要的本地程序安装到个人配置目录。扩展有当前用户的权限，务必确认来源。用 `wh extension list` 检查，`wh extension exec NAME` 显式运行，`wh extension remove NAME` 移除。

在 Linux 上用 `wh auth setup-git` 为令牌账号启用临时只读代理，`wh auth setup-git --write` 允许同一系统用户的进程请求推送。必须给令牌授予仓库查询、快照和版本包读取权限，推送还需提交选项、分片上传、文件登记和仓库提交权限。用 `wh repo clone robot-nav program` 克隆。代理在 `wh auth logout` 后停止，已保存的账号可另行删除。

### 打开网页

`wh browse 7 -R robot-nav` 打开指定仓库的 PR。`--issues`、`--pulls`、`--branches`、`--tags`、`--settings` 和 `--commits` 分别打开对应列表或设置页，`--commit` 指定完整的小写提交标识，`--actions` 打开项目运行列表。纯终端可加 `-n`、`--print` 或 `--no-browser` 只输出网址。

`wh repo view`、`wh pr view`、`wh issue view`、`wh workflow view` 和 `wh run view` 支持 `--web`（`-w`）打开网页，也支持 `--print-url` 输出网址。例如 `wh pr view 7 --print-url`。工作流链接会保留查询到的修订号。浏览器需要登录有访问权限的账号。

### 筛选列表

- `wh pr list --state open --base main --author @me` 列出自己提交到 main 的未关闭 PR，含草稿和合并中的请求。`--draft` 只看草稿，`--head` 指定源分支。`--search` 在标题、分支和提交标识中查找文本。
- `wh issue list --state open --label bug --label linux --search timeout` 查找同时具有两个标签且标题或正文含有 timeout 的问题。`--author @me` 指定当前账号。
- `wh run list --workflow checks --status failure --user @me` 按工作流 ID、状态和启动人筛选。`--status completed` 包含所有终态。`--commit` 仅匹配关联 PR 的完整源提交标识。
- 不加筛选时保持服务端的列表顺序和分页。筛选在客户端逐页执行，`--limit` 限制匹配数，PR 和 Issue 默认 30 条，运行默认 20 条。使用 `--paginate` 读取全部页，此时 `--limit` 表示每页读取数。`--search` 是不区分大小写的文本匹配。

### 从文件提交正文

PR 与 Issue 的 `create`、`edit`、`comment` 以及 `pr review` 支持 `--body-file`（`-F`）。可指定 UTF-8 文件或用 `-` 从标准输入读取，多行内容和末尾换行保持原样。不可同时传 `--body`。例如 `wh issue comment "$ISSUE_ID" --body-file notes.md --write`，或 `wh pr review 7 -r -F - --write < review.md`。审阅可选 `-a` 批准、`-r` 请求修改、`-c` 仅评论。

### 审阅 PR

使用 `wh pr diff 7 -R robot-nav` 比较被审提交的文件，`--name-only` 仅列出路径，`--path nav.wasm` 请求 Hub 对同一路径的两个版本作原生分析。`wh pr view 7 --comments` 包含所有页的评论和审阅意见。`wh pr preview 7` 预览快进条件、目标变化和冲突。

`wh pr checks 7 --watch` 按检查名称汇总当前提交对的最新上报。`--interval 5` 设置轮询秒数，`--fail-fast` 在检查失败时提前退出。单次查询尚在等待时退出码为 8，失败或缺失检查时为 1。结果保留上报者，强制检查与上报者是否可信由服务器在合并时判定。

`wh pr edit 7 --title "Navigation" --write` 只改标题。`wh pr ready 7 --undo --write` 转回草稿。`wh pr refresh 7 --revision 19 --write` 刷新同仓库的源和目标提交，变更后须重新审查。跨仓库刷新请在网页核对分享范围。

### 管理仓库

`wh repo set-default --view` 查看默认仓库，`--unset` 清除配置。`wh repo fork robot-nav --project "$PROJECT_ID" --name trial --write` 从同一代引用派生仓库，`--generation` 可指定核对过的来源。`wh repo rename Navigation -R robot-nav --write` 使用仓库元数据修订号。`wh repo archive robot-nav --write` 使用托管修订号。可传 `--revision` 校验预期修订号。删除还必须通过 `--confirm` 指明完整仓库 UUID。

操作显示 `pending` 时，使用 `wh repo operation "$OPERATION_ID" --watch` 跟踪已有操作。终止状态和归档结果以持有仓库的服务返回为准。

### 工作流与运行日志

`wh workflow revisions "$WORKFLOW_ID" --paginate` 列出历史修订。`wh workflow view "$WORKFLOW_ID" --revision 3 --yaml` 输出指定版本的原文。启用或停用前先从 `wh workflow list` 确认当前修订号，再用 `wh workflow enable "$WORKFLOW_ID" --revision 4 --write` 或将 `enable` 换成 `disable`。这些命令使用 `--project` 或已配置的项目。

`wh run view "$RUN_ID" --log` 读取全部可用的日志页，`--step check --search error` 按步骤和内容过滤。默认输出按行转义控制字符，可加 `--json stepId,stream,text` 供脚本处理。日志缺失或被截断时会提示。`--exit-status` 在运行未成功时返回非零状态。

## 通过网页登录

需要支持 wh 配对的 ROS Hub 网页版、同一台 Linux 电脑上的浏览器和有效的 HTTPS 站点。下方域名替换为实际 Hub 地址，只填协议、主机和可选端口。

```sh
wh auth login --hub https://hub.example.org --web
wh auth status
wh whoami
wh api list
wh api list identity.
wh api describe identity.organizations.list
printf '%s\n' '{"query":{"limit":10}}' | wh api identity.organizations.list --input -
```

1. 桌面环境默认打开浏览器，也可用 `--web`（`-w`）明确指定。默认使用 `xdg-open`，可用 `WH_BROWSER` 指定浏览器可执行文件。在浏览器确认站点与账号，按网站原有流程登录。仅在自己发起连接时输入终端里的 12 位配对码。配对码 5 分钟内有效。加 `--no-open` 手动打开链接，加 `--foreground` 让连接进程留在当前终端。
2. 默认允许读取该账号能访问的数据，包括私有项目。勾选「允许请求写入」后仍需在网站逐笔确认。请保留授权页和它打开的本机连接窗口。连接持续至多 1 小时，空闲 15 分钟断开。
3. 当前浏览器持有登录凭据。wh 只通过本机回环地址配对，随后使用私有目录内的 Unix 套接字。请仅在可信的本机用户环境中授权，同一系统用户运行的其他程序也能向套接字提出请求。不要共享授权链接、配对码、终端记录或私有响应文件。

### 登录后用 wasm-git 访问仓库

在 Linux 上安装与站点配套的 wasm-git，替换下面的站点与仓库地址。使用同机浏览器配对时，在登录页勾选「允许请求写入」，并保留授权页。

```sh
wh auth login --hub https://hub.example.org --web
wasm-git push . https://hub.example.org/robot-nav
```

上面的推送适用于本地已有提交且分支与目标默认分支同名的情况。也可以克隆远端仓库，之后在克隆目录创建提交，直接执行 `wasm-git push .`。

```sh
wasm-git clone https://hub.example.org/robot-nav program
cd program
wasm-git fetch .
```

浏览器配对时会自动为该站点注册本机连接。使用令牌登录后，执行 `wh auth setup-git` 启用只读代理。令牌模式下，推送还需相应的操作权限和 `wh auth setup-git --write`。执行 `wh auth logout` 可断开代理。

使用浏览器配对时，网页保留登录凭据，按仓库权限读取版本，并在每次写入前显示目标和提交供确认。当前支持默认分支、完整历史和最多 32 MiB 的版本包。若收到待处理的操作编号，先在仓库页核对原操作。

用 `wh auth status` 检查配对和写入权限。用 `wasm-git remote . -v` 查看远端，返回 `[]` 时也能用完整地址推送。无需设置 SSH 密钥、HTTP 口令或访问令牌。已显式设置的 `WASM_GIT_REMOTE_TOKEN` 会优先使用独立服务的原生 HTTPS 协议。

### 调用网页操作

`wh api list` 显示网页声明的操作。是否启用取决于具体站点，数据访问与变更由服务器按账号、工作空间和项目权限判定。登录回调、凭据管理页面、机器专用接口和内部接口不提供通用调用。网页有配对页才能使用这一功能。

`wh api describe 操作名` 显示请求结构、写入标记、二次验证范围和二进制传输要求。JSON 文件只包含该接口需要的 `params`、`query`、`headers` 和 `body`。按共享契约填写业务请求头，浏览器负责登录凭据和 CSRF 校验。要求 `x-hub-operation-id` 的操作可传入自己的 UUID，省略时网页生成。

```sh
wh api identity.preferences.get -o preferences.json
wh api describe identity.preferences.update
wh api identity.preferences.update --input change.json --write
wh auth reauth --scope project-access --id "$PROJECT_ID"
```

上例的 `change.json` 使用 `{"body":{"expectedRevision":...,"preferences":{...}}}` 结构，填写读取到的版本和修改后的完整偏好。敏感操作按实际要求先完成二次验证，在授权页确认对应范围并打开身份服务。可选范围为 `account-security`、`project-access`、`organization-governance`、`workspace-governance` 和 `platform-operations`。项目、组织、工作空间均需对应的 `--id`。

- 写入加 `--write`。使用 `--input -` 从标准输入传入 JSON。二进制上传使用 `--file 路径` 代替 `body`，二进制下载使用 `-o 新文件`。单次请求和响应各限 32 MiB，包含编码开销的本机消息限 48 MiB。
- 涉及新令牌、临时密码等一次性值的操作，结果仅在授权页展示。切勿在命令参数或 JSON 里提供网页登录密码、Cookie 或 CSRF 值。
- 一次处理一个命令。连接中断时，已提交的操作仍可能完成。请根据操作 ID 或网页记录核实结果，再决定是否重试。
- `wh auth logout` 只断开 wh，也可以取消正在等待的配对或确认。`wh auth logout --web` 需要写入授权，确认后会同时发起网页登录退出。

### 用网页登录下载

在下方目标配置中省略 `tokenFile`，并确保 `hub` 等于授权的站点。下载并申请交接单需要允许写入，在网页确认目标和摘要。

```sh
wh pull target.json "$RESOURCE_ID" "$RELEASE_ID" --web -o ./run-web
wh plan target.json ./run-web/handoff.json ./run-web/release.tar
wh deploy target.json ./run-web/handoff.json ./run-web/release.tar
```

已有交接单且尚未下载归档时，`plan` 和 `deploy` 也支持 `--web`，此时省略归档路径。本机执行仍需要目标密钥、可信工具链、签名、策略检查和独立的部署确认。

## 查看已下载的包

```sh
wh inspect release.tar
```

该命令离线读取 ROS Hub v1 tar 中的清单、各模块 SHA-256 和 Wasm 导入名，不运行模块。签名和目标策略由 `plan` 校验。

## 配置部署目标

1. 在目标机的私有目录中生成 Ed25519 密钥。已有密钥文件不会被覆盖。

   ```sh
   umask 077
   mkdir -p "$HOME/.config/wh" "$HOME/.local/state/wh"
   cd "$HOME/.config/wh"
   wh keygen target.pem > target-public.pem
   ```

2. 在 ROS Hub 的消费项目中，用公钥、目标 ID 和策略摘要注册并启用目标。保留私钥在本机。不用 `--web` 下载时需要该项目的短期服务账号令牌，操作范围为 `artifacts.package.manifest`、`artifacts.package.range`、`artifacts.package.handoff` 和 `artifacts.package.deployment`。将纯令牌放在 `tokenFile`，不要加 `Bearer` 前缀。
3. 仅使用自己信任的工具和策略，按下方结构写入 `target.json`。替换所有示例路径、UUID、域名和摘要。摘要为 64 位小写十六进制，只有 `policyDigest` 带 `sha256:` 前缀。若使用内部 CA，将 `caFile` 设为该 CA 的 PEM 绝对路径。
4. 配置、令牌、私钥的权限设为 `0600`，已有的状态目录设为 `0700`。工具文件不能允许组或其他人写入。工作负载账号须可执行运行时并读取其依赖、VM 策略和公开信任根。VM 防回退目录及内部状态文件均由该账号独占。保护配置及其父目录，配置指定了本机执行的程序。

```json
{
  "version": 1,
  "hub": "https://hub.example.org",
  "region": "CN",
  "workspaceId": "<消费工作空间 UUID>",
  "projectId": "<消费项目 UUID>",
  "targetId": "local/guest",
  "caFile": null,
  "tokenFile": "/home/user/.config/wh/hub.token",
  "keyFile": "/home/user/.config/wh/target.pem",
  "stateDir": "/home/user/.local/state/wh",
  "policyRoot": "/opt/wros/policies",
  "policyDigest": "sha256:<policy 的 SHA-256>",
  "checksSha256": "<checks.policy 的 SHA-256>",
  "vmSha256": "<vm.policy 的 SHA-256>",
  "deployer": { "path": "/opt/wros/bin/wros-deployer", "sha256": "<部署器摘要>" },
  "runtime": { "path": "/opt/wros/bin/uwvm2-ros", "sha256": "<运行时摘要>" },
  "cosign": { "path": "/opt/wros/bin/wasm-cosign", "sha256": "<验签工具摘要>" },
  "supervision": {
    "uid": 24101,
    "gid": 24101,
    "cgroupParent": "/sys/fs/cgroup/target/guests",
    "runtimeElfSigner": { "path": "/opt/wros/policies/runtime.pem", "sha256": "<受信任的运行时签名证书摘要>" },
    "elfVerifier": { "path": "/opt/wros/bin/uwvm2-ros", "sha256": "<独立核对的 ELF 验证器摘要>" },
    "allowedWasiOperations": []
  }
}
```

`plan` 和 `deploy` 均要求配置 `supervision`。选用目标端保留的非零 UID 和 GID，预先设置受委派的 cgroup v2 目录。运行时 ELF 必须有目标机信任的签名。通过受信任渠道核对程序、验证器、证书和策略的摘要。示例中的 ID 和路径仅用于说明。

`allowedWasiOperations` 是目标机允许的上限。空数组会拒绝调用。仅在批准让出时间片的目标配置中添加 `"sched_yield"`。模块仍须在发布时显式请求该操作，并实际导入对应的 WASI 接口。拒绝调用后程序可能自行退出或触发陷阱，部署结果以目标回执和本地审计为准。

## 下载、验证、运行

用实际的资源 UUID 和发布版本 UUID 设置 `RESOURCE_ID` 和 `RELEASE_ID`。输出目录必须尚不存在。

```sh
wh pull target.json "$RESOURCE_ID" "$RELEASE_ID" -o ./run-1
wh plan target.json ./run-1/handoff.json ./run-1/release.tar
wh deploy target.json ./run-1/handoff.json ./run-1/release.tar
```

- `pull` 通过 HTTPS 请求指定公开版本，校验分段响应、完整包与清单，向 Hub 申请有时限的目标交接单。
- `plan` 核对交接单、版本、模块身份、权限声明和真实导入，验证各模块的 WSEA 签名及运行时 ELF 签名。核对目标、各项允许或拒绝决定和原生部署器给出的 `Deployment SHA256`。
- `deploy` 再次验证，要求在终端输入审核过的完整部署审批摘要。自动化可传 `--approve <已审核的部署摘要>`。请勿自动批准未经审阅的输出。省略本地 tar 路径会重新下载同一版本。工具调用原生部署器时强制启用 `--require-signed`，仅在目标审批和 Hub 确认后执行。
- 每张交接单只允许一次部署尝试。请保留 `stateDir`，其中按尝试 UUID 保存交接单、签名回执及部署器生成的 `audit.json`。成功时可检查 `PASS`、运行时摘要、VM 退出码及库数量。

如果网络中断，使用 `wh sync target.json "$ATTEMPT_ID"` 按顺序重发已保存的签名回执。它不会启动 VM，也不会补造缺失的回执。若运行结果未知，先核查本地审计和目标状态。确需再次执行时，用新的输出目录重新 `pull` 并审核。

## 从外部来源拉取模型等内容

若发布者提供了可信的来源锁文件，可将独立的 HTTPS 文件拼回已发布 tar 中的指定位置。其余区间仍由 Hub 提供。

```sh
wh pull target.json "$RESOURCE_ID" "$RELEASE_ID" -o ./run-2 --sources sources.json
wh plan target.json ./run-2/handoff.json ./run-2/release.tar
wh deploy target.json ./run-2/handoff.json --sources sources.json
```

`sources.json` 的结构如下。偏移量从未压缩 tar 的第一个字节开始计算，随版本变化。以下数字仅作格式示例。

```json
{
  "version": 1,
  "bundleSha256": "<完整 tar 的 SHA-256>",
  "parts": [{
    "offset": 4194,
    "bytes": 3164,
    "sha256": "<外部文件的 SHA-256>",
    "url": "https://models.example.org/releases/v1/model.tflite"
  }]
}
```

仅使用经过审核的来源锁文件。最多 32 个按偏移递增、互不重叠的区间。每个 URL 应直接返回完整文件，客户端不跟随重定向，不向外部站点发送 Hub 令牌。所有外部内容和最终 tar 都必须匹配指定摘要。当前需要显式提供锁文件，不会从 README 或仓库链接推断依赖。

## 当前范围

- 面向公开的 Wasm ROS v1 发布包。支持一个主模块和最多七个预加载库，预加载库按依赖在前的顺序排列。每个模块上限 32 MiB，归档上限 257 MiB。
- 使用单个受监督的 VM，内存上限 512 MiB，进程数上限 16。每个模块须有独立的签名身份和权限声明，空请求使用 `interfaces: []`。旧交接单缺少声明时需重新发布并获取交接。拒绝未解析的导入、循环依赖、闲置的库、非函数导入和需要额外开发隔离的交接单。
- 主模块支持无资源限定的 WASI Preview 1 函数 `sched_yield`、`args_get`、`args_sizes_get`、`environ_get`、`environ_sizes_get`、`random_get` 和 `proc_exit`。预加载库只可引用先加载的库，不能借用主模块的宿主权限。当前配置无法执行的接口或资源限额会阻止部署。
- 该客户端负责消费已发布的包。应用的编译、签署、发布和 Native ROS 的命令行安装由相应工具完成。

## 在线签名

签名密钥专用于发布，与登录、HTTPS 推送和部署回执的密钥分开。每个密钥归实际工作空间的个人或指定组织。组织成员要有当前项目维护权限，登记和撤销还需要管理工作空间。请为不同设备分别登记密钥，不共享口令或复制设备文件。

1. 运行 `wh auth login --hub https://hub.example.org --web`，勾选允许写入并保留配对页。此功能需要浏览器交互确认。网页只接收登记信息和签名结果。
2. 在发布草稿的「辅助签名」里复制登记命令，核对终端显示的站点、账号、所有者、工作空间和资源。输入独立的本机签名口令。它不应与登录密码相同。
3. 冻结版本，选定公钥指纹并发起在线签名。复制页面命令，在本机指定独立取得的模块文件或规范化清单。核对修订、用途和 SHA-256 后在终端确认。15 分钟内完成，回到网页核对原操作并另行确认发布。

```sh
wh signing setup <resource-id> --name workstation
wh signing list <resource-id>
wh sign <operation-id> ./module.wasm
wh signing revoke <resource-id> <key-id>
```

也可以在同一台电脑断网运行 `wh signing generate --name workstation`，恢复连接后使用 `wh signing setup <resource-id> --key <key-id>`。若登记中断，核对原有密钥再用同一编号重试。已登记的密钥不能改绑。

wh 在本机使用系统随机源生成 Ed25519 种子和每个密钥独立的 32 字节设备秘密。Argon2id 使用独立口令、设备秘密和随机盐派生 AES-256-GCM 密钥。设备记录默认保存在 `~/.wh-signing`，不含明文私钥或口令。密文在登记确认前暂存本机，确认后仅由 Hub 的独立库保存。解锁和签名都在本机进程内完成。没有私钥导出、导入和无人确认签名命令。

请使用独立可信来源校验客户端，保护本机账户和磁盘。网站、管理员和密码重置均无法替代本机因素。口令或设备记录丢失时请撤销并重新登记。终端失陷、设备秘密和口令同时泄露或误签恶意材料均超出此保护范围。
