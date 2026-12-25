# SingBox Panel

集中管理多台服务器上官方 sing-box 的 Web 面板。可在其中管理全局节点、全局规则集、服务器入站与路由、用户及订阅，并远程执行 sing-box 的安装、更新、启停、配置下发和卸载。

## 安装

### 原生面板安装

需要 Linux x86_64 或 arm64、systemd、已解析到面板服务器的域名，以及支持 WebSocket 的 HTTPS 反向代理。

```bash
curl -fsSL https://github.com/Tokinx/SingBox-Panel/releases/latest/download/install.sh | sudo bash
```

安装脚本支持非交互安装（`--base-url`、`--admin`、`--password`、`--non-interactive`），用 `--version vX.Y.Z` 可指定版本。安装完成后在面板中创建服务器，并在目标 VPS 上执行该节点详情页生成的 Agent 安装命令。

节点 Agent 支持 Linux amd64/arm64 的 systemd 节点，也支持 Alpine Linux 的 OpenRC。面板生成的安装命令是一行 `curl … | sh -s -- <一次性码>`：以普通账号执行时，脚本会自行通过 `sudo` 或 `doas` 提权；在无 `curl` 的极简系统（如最小 Alpine）上可先安装 `curl` 或将命令开头的 `curl -fsSL` 替换为 `wget -qO-`，脚本后续仍会自动补齐 `curl` 依赖并为 Agent、sing-box 服务及面板日志读取配置 OpenRC。在 Alpine 节点通过「官方脚本」安装或升级 sing-box 时，Alpine 3.23+（`apk-tools 3.x`）使用上游官方 `.apk`，Alpine 3.22 及更早版本自动回退安装上游 GitHub Release 官方 `musl.tar.gz` 静态二进制；若二进制发生变更且服务正在运行，升级后会自动重启 sing-box 进程。

面板和 Agent 独立版本管理。仅更新面板时，已运行随包 Agent 版本的节点无需同步。面板升级重启后，在线 Agent 会重连，离线节点会在下次上线时检查版本。面板只自动升级版本号低于随包 `agents/VERSION` 的 Agent，每次最多同时升级 4 个节点。Agent 重启后会重新获取面板保存的配置，尚未托管的节点保留本地配置。此流程不会升级 sing-box 内核。

自动升级命令失败后仍会下发托管配置，并在 1 分钟、2 分钟后依次重试升级。同一面板进程内，同一节点对同一目标版本最多尝试 3 次。Agent 已接受升级后即使回滚也不会循环升级。版本未知、需要降级或同版本修复时，可手动使用「同步 Agent」。不支持自更新的旧 Agent 需重新执行一次安装命令。

### Docker 部署

Docker 仅运行控制面板，各节点 VPS 上的 Agent 和 sing-box 仍以原生方式运行。提供以下两种部署方式（二选一），直接拉取官方镜像即可使用。

前置要求：Docker Engine、已解析到服务器的域名，以及支持 WebSocket 的 HTTPS 反向代理（Compose 方式另需 Compose 插件）。

#### 方式一：docker run

替换域名、管理员账号和初始密码后执行：

```bash
docker run -d \
  --name singbox-panel \
  --restart unless-stopped \
  -p 127.0.0.1:32334:8080 \
  -v singbox-panel-data:/app/data \
  -e SINGBOX_PANEL_BASE_URL='https://panel.example.com' \
  -e SINGBOX_PANEL_ADMIN_EMAIL='admin' \
  -e SINGBOX_PANEL_ADMIN_PASSWORD='请替换为自己的初始密码' \
  ghcr.io/tokinx/singbox-panel:latest
```

- `SINGBOX_PANEL_BASE_URL`：面板对外公开访问的 HTTPS 根地址（节点 Agent 连接及订阅分发均依赖此地址）。
- 管理员账号和初始密码仅在首次初始化数据库时使用。
- 宿主机仅发布 `127.0.0.1:32334`，映射到容器内 `8080`，需由反向代理统一对外提供 HTTPS。
- 反向代理必须用真实来源地址覆盖 `X-Real-IP`（Nginx：`proxy_set_header X-Real-IP $remote_addr;`），否则登录限流可被伪造的请求头绕过，详见 [Docker 部署说明](docs/docker.md#https-与-websocket-反向代理)。

#### 方式二：Docker Compose

在新目录创建 `compose.yaml`：

```yaml
services:
  panel:
    image: ghcr.io/tokinx/singbox-panel:latest
    restart: unless-stopped
    ports:
      - "127.0.0.1:32334:8080"
    environment:
      SINGBOX_PANEL_BASE_URL: "https://panel.example.com"
      SINGBOX_PANEL_ADMIN_EMAIL: "admin"
      SINGBOX_PANEL_ADMIN_PASSWORD: "请替换为自己的初始密码"
    volumes:
      - panel-data:/app/data

volumes:
  panel-data:
```

> **提示**：如果初始密码中含有字符 `$`，在 YAML 中需写为 `$$` 转义。

启动服务：

```bash
docker compose up -d
```

更多关于镜像更新、数据备份恢复及生产安全加固配置（如只读文件系统、权限收紧等），详见 [Docker 部署说明](docs/docker.md)。

## 卸载

### 原生面板卸载

```bash
# 卸载面板服务，保留配置与数据库
curl -fsSL https://github.com/Tokinx/SingBox-Panel/releases/latest/download/install.sh | sudo bash -s -- --uninstall --yes

# 完整卸载，连同配置与数据库一并删除
curl -fsSL https://github.com/Tokinx/SingBox-Panel/releases/latest/download/install.sh | sudo bash -s -- --uninstall --purge --yes
```

### Docker 面板卸载

停止并删除容器（数据保存在数据卷中，默认保留）：

```bash
# docker run 方式
docker stop singbox-panel && docker rm singbox-panel

# Docker Compose 方式（在 compose.yaml 目录下）
docker compose down
```

> **注意**：请勿添加 `-v` 或删除数据卷，除非确认清空所有数据。各 VPS 上的节点 Agent 与 sing-box 可在面板对应服务器详情页单独卸载。

## 工作模式

面板通过 HTTPS 提供管理界面，节点上的 Agent 主动以 WSS 连接面板，节点无需开放额外管理端口，也不提供任意 Shell 执行能力。Agent 以官方方式安装 sing-box，下发配置前执行 `sing-box check`，程序与配置更新采用校验、原子替换与失败回滚，并在升级替换二进制后自动重启运行中的 sing-box 服务。systemd 节点从 journal 读取 sing-box 日志；Alpine/OpenRC 节点的服务输出写入 `/var/log/sing-box.log`（实时日志通过 `tail -F` 跟踪），Agent 日志写入 `/var/log/singbox-panel-agent.log`，两者应纳入节点日志轮转策略（配合 `supervise-daemon` 建议使用 `copytruncate` 或在轮转后重启服务）。

面板支持两种配置模式：管理模式根据面板中的节点、协议与路由设置生成配置；原始配置模式保存并下发完整 JSON，适合面板暂未结构化支持的 sing-box 配置项。

### 全局节点与规则集

服务器的路由及其余流量出站可选择其他自有服务器已启用的入站节点，也可选择「节点」中统一管理的手动节点和订阅节点。自有目标服务器需处于管理模式并配置有效连接地址；多用户入站使用独立的内部转发凭据，不借用用户的订阅凭据。在「规则集」中统一配置远程或本地规则集，各服务器按需引用；本地路径需在引用它的服务器上存在。管理模式只下发该服务器实际引用的节点和规则集。

升级时，已有服务器出站会迁入全局节点并保留路由目标，不会自动分配给用户订阅；已有规则集会转为全局配置，同名且内容一致的定义合并，内容不同的保留并自动调整标签和引用。仍被引用的节点与规则集需先解除引用再删除。

### Reality 前置 SNI 过滤

在 VLESS 入站选择 REALITY 与 TCP 传输后，可以开启「前置 SNI 过滤」。原入站端口仍是客户端和订阅使用的公网端口；开启时会随机填入一个内部端口，避开同节点面板入站的公网与内部端口以及统计服务保留端口，也可手动修改。面板自动生成公网 `direct` 入站与仅监听 `127.0.0.1` 的 VLESS 入站。例如公网 `31735`、内部 `31736`，订阅始终连接 `31735`。

SNI 白名单留空时沿用 Reality 的 SNI／握手域名，可填写多个完整域名；名单必须包含订阅使用的域名。REALITY 最大时间差默认 `1m`，留空仍按 `1m` 生成配置，明确填写 `0` 才关闭客户端时间差检查。新建入站的握手端口预填 `443`，uTLS 指纹默认选择 `chrome`。嗅探超时默认 `300ms`，留空仍按 `300ms` 保存，显式填写的 `0` 或 `0ms` 会原样保留到生成配置中。SNI 过滤后仍由 Reality 和 VLESS 完成认证。

入站表单按协议预填 ALPN：TCP TLS／REALITY 为 `h2,http/1.1`，WebSocket／HTTPUpgrade 为 `http/1.1`，Hysteria2／TUIC 为 `h3`。切换协议或传输层时，预设值会相应更新，已填写的自定义值保留。ALPN 同步写入服务端配置和支持该参数的客户端订阅；其中 TUIC 的 `h3` 是面板采用的互通默认值，可按客户端需求修改。

面板将过滤规则放在普通分流规则之前，只允许指定前置入站访问对应的本地端口，其余回环保护继续生效。内部端口不能与公网端口、其他入站或统计服务保留端口 `29091`／`29092` 冲突。关闭开关后自动恢复单入站，公网端口和客户端凭证保留。

导入支持明确的单用户组合：一个公网 `direct` 转发至本地 VLESS Reality，开头依次为 TLS 嗅探、SNI 白名单放行、拒绝三条规则。识别后恢复为一个面板入站并使用公网订阅端口；未知字段、目标歧义或更复杂的组合继续保留原始配置模式。

可选真实连接回归：设置 `SING_BOX_BINARY` 为 sing-box 可执行文件的绝对路径，再运行 `go test ./internal/domain/singbox -run TestRealityGuardLive -v`。测试使用本地 TLS 伪装站点与 HTTP 目标，验证允许和拒绝路径及回环保护。

## 管理员登录安全

在「设置 → 安全」修改密码或启用 Passkey。登录后填写密钥名称，在系统提示中创建通行密钥即可。任何持有有效管理员会话的人都能添加密钥，请妥善保护登录设备。生产环境请使用与 `SINGBOX_PANEL_BASE_URL` 一致的 HTTPS 域名，变更域名前请先恢复密码登录。

- 启用后只接受 Passkey，保留原密码的 bcrypt 哈希，禁止密码登录和网页改密。请保管好原密码。
- 建议绑定两把独立的密钥，最多支持 10 把。删除前需验证已有密钥，最后一把不能单独删除。
- 选择「恢复密码登录」并验证任一已绑定密钥，即可清除面板上的全部绑定，恢复原密码登录。设备或密码管理器中保存的条目需自行移除。添加密钥后仅当前浏览器保持登录，删除密钥或恢复密码登录会注销所有面板会话。
- 网页恢复备份时，如果任一方启用了 Passkey，将保留当前面板的密钥、密码哈希和签名密钥，用户名随备份恢复。两边均使用密码时沿用原恢复规则。

### 丢失全部密钥或忘记密码

在服务器上选择对应的命令。二进制部署请使用面板的工作目录、环境变量和配置文件，确保指向同一个数据库。不要同时执行备份恢复或升级。

```sh
docker compose exec panel singbox-panel admin reset-auth
# 或
singbox-panel -config /path/to/config.yaml admin reset-auth
```

核对管理员用户名，输入 `RESET`，再输入两次新密码（不回显）。命令清除通行密钥、重置密码并注销已有会话，不更改订阅或代理凭证。刷新登录页后用新密码登录。

## 用户与订阅

面板采用单管理员登录模式：仅 `admin` 管理员可登录面板，其余用户均作为无密码订阅对象管理。在「用户」列表点击任意用户行进入详情页；管理员自己的订阅也从对应用户行进入。

- 「已分配」展示该用户的节点，可拖拽左侧手柄排序（支持鼠标、触屏和触控笔，键盘支持上下方向键），填写节点显示名称或取消分配。手机使用紧凑列表，右侧仅保留铅笔与取消分配按钮；点铅笔才展开重命名输入框，点「完成」或回车收起并保留草稿，Esc 取消当前这次改名，名称留空恢复默认值。分配视图支持整行勾选，保存区吸附在底部并避让安全区域。
- 「面板节点」「外部节点」支持按节点、按组勾选分配；切换视图保留当前草稿。
- 点击「保存更改」统一保存分配、顺序和名称，客户端更新订阅后生效；名称仅对当前用户生效，不修改服务器或其他用户的节点名称。离开未保存的页面会提示确认。
- 页面中的 Surge、ClashMeta、Shadowrocket 复制按钮返回当前所选用户的订阅地址，不会切换管理员身份。其中无 Clash 配置时点击 `ClashMeta` 直接复制仅含 `proxies:` 节点的 `?target=clash`；存在已保存的 Clash 配置时，点击 `ClashMeta` 弹出选择框，可从「配置管理」中创建的配置选择并复制（`?target=clash&config=<id>`）或直接预览渲染结果，如需仅导出节点可在配置中将输出模式设为「仅节点列表」（亦兼容 `?nodes=1` / `?raw=1` / `?target=clash-nodes`）。订阅地址包含访问凭证，请仅交给对应用户。
- 编辑用户与「使用记录 / 拉取记录」入口位于用户详情页；新增与编辑非管理员用户无需设置密码。当用户仅分配单用户入口、端口转发或外部节点且无历史按用户用量时，仅统计并展示「拉取记录」；分配多用户入口或存在按用户用量数据时展示「使用记录」（含「用量」与「订阅拉取」）。
- 「重置链接」同时更换当前用户的订阅 token 和多用户节点连接凭证（UUID/password），不修改管理员登录密码、其他用户或单用户／外部节点的共享凭证。旧订阅地址立即失效，旧节点配置在节点成功同步后失效；离线节点在重连后同步，重置后请更新客户端订阅。
- 重置后的节点同步状态单独显示；下发失败不会被视为同步完成。待同步状态与凭证一起保存，短时重试耗尽后仍每 30 秒重新尝试，面板重启后继续；旧凭证在对应节点成功同步前仍可能有效。

「使用记录 / 拉取记录」中的订阅拉取按来源 IP 合并计数，支持 24 小时、7 天、30 天范围、筛选和排序，展开后分页查看明细。统计覆盖所选范围的完整记录，不受明细分页条数限制。

管理员查看记录时，面板后端按需向 GeoJS 查询公网 IP 的大致位置和网络归属，仅发送待查询的 IP，不发送用户名、订阅凭证或客户端信息；内网与保留地址不会发送。结果在进程内缓存 24 小时，查询失败不会阻塞订阅下载或隐藏拉取记录。位置不是精确定位，数据保留期为 30 天。

## Clash.Meta 配置管理

在「配置」页面（`/admin/clash-configs`）可创建、复制、编辑与删除多套独立的 Clash.Meta 订阅配置；用户详情页不再单独维护「Clash 配置」，改由复制 `ClashMeta` 订阅链接时按需选择配置：

- **模板与订阅配置一体化**：每套配置独立保存专属 `模板 YAML`（新建默认预填内置 `Clash.Meta 默认模板`，支持随时一键「恢复内置默认模板」）以及订阅渲染规则与覆写。模板 `proxy-groups` 支持 `<all>`、`<countries>` 以及两位国家/地区代码占位符（如 `<hk>`、`<us>`）。
- **128 国识别与精简输出控制**：内置 128 项国家/地区边界安全识别规则（台湾地区自动补充 `🇨🇳`）。提供 4 项输出控制：输出模式（完整配置 / 仅节点列表）、国家分组（关闭 / 手动选择 `select` / 自动测速 `url-test`）、自动补国旗、IPv4 优先（写入 `ip-version: ipv4-prefer`）。
- **可拖拽排序的结构化规则与 YAML 覆写**：Rule Providers 与自定义规则表格均支持行级开关、前插/后追加，以及拖拽手柄（支持鼠标、触屏和触控笔）与键盘上下方向键调整优先级顺序；同时提供支持深度合并、`key!`、`+key`、`key+`、`<...>`、`$patches` 与 `$select` 的 YAML 覆写编辑器，详见 [YAML 覆写与占位符语法](docs/clash-override.md)。
- **实时预览**：在配置编辑页与用户详情页的「选择 ClashMeta 配置」弹窗中，均可选择任意用户一键预览最终渲染的 YAML、代理节点数、国家分组数与警告信息，并支持复制或下载 `.yaml` 文件。

## 外部节点与订阅源

「外部节点」可手动填写连接参数、粘贴单条节点 URI，或添加 HTTP(S) 订阅源定期同步。支持 VLESS、VMess、Trojan、AnyTLS、Shadowsocks、TUIC、Hysteria 1/2、Snell 1–6、WireGuard、SSH、SOCKS5、HTTP/HTTPS 和 Mixed；`wireguard://` / `wg://`、`ssh://` 与 `snell://` 支持分享链接与结构化配置导入，Mixed 对客户端输出为 SOCKS5。其中 `WireGuard` 与 `SSH` 仅面向 Clash.Meta 订阅分发，不会下发为受管服务器端的 sing-box 路由出站。

HTTP 与 HTTPS 代理统一使用 `http` 类型，通过 TLS 开关区分。Clash 中的 `type: http`、`tls: true` 会保留为 HTTPS 代理，用户名和密码各自可选，包括仅填写用户名、密码为空的节点。URI 示例：`https://user:password@proxy.example.com:8443#HTTPS`。节点 URI 不会触发订阅下载，带资源路径的 HTTP(S) 地址应填写到「订阅源」。

订阅内容支持明文/Base64 URI 列表、Clash/Mihomo YAML、Surge/Loon、Quantumult X 的 `server_local`、sing-box JSON、V2Ray/Xray JSON 和 SIP008。各格式按可表达的协议与字段导入；V2Ray/Xray JSON 支持 VLESS、VMess、Trojan、Shadowsocks、SOCKS 和 HTTP，SIP008 仅包含 Shadowsocks。仅提取节点，不导入规则或递归下载配置中的其他订阅引用。

同步会清理源中已删除或更名的旧节点。部分节点解析失败时，只保留能按源名称定位到的对应旧节点，其余节点仍按当前订阅更新；无法定位失败条目或超出节点数量限制时，整轮保留上次结果，避免旧节点持续累积。部分同步以警告提示，列表显示黄色「部分成功」及当前实际节点总数；整轮失败才显示红色「同步失败」。旧版本历史状态会在下次同步后更新。

Surge 订阅和节点预览支持 VLESS + REALITY（TCP），需要 Surge iOS 6.0.0 或 Mac 6.12.0 及以上版本。导出时使用第一个 Short ID，未设置时省略该字段。导入时识别 `username`、`flow`、`sni`、`reality-public-key` 和 `reality-short-id`。详见 [Surge VLESS 手册](https://manual.nssurge.com/policies/vless.html)。

HTTP 代理的 TLS、SNI、证书验证设置、认证和自定义请求头会保留；自定义 CONNECT 路径可通过 sing-box JSON 保存与输出。URI、Clash、Surge 无法完整表达的 HTTP 参数不会被静默删除后输出，客户端应选用能够保留这些参数的订阅格式。VLESS/VMess/Trojan 传输仍限 TCP、WebSocket 和 HTTPUpgrade。

## 导入出站

在「服务器 → 出站 → 新增出站」中，可手动填写，或解析一条节点 URI。解析后确认协议、地址和端口，填写出站标签并保存；出站会按现有配置下发流程应用到服务器。

URI 入口接收单条节点分享链接，解析结果保存为独立的出站配置。订阅地址由外部节点页面管理。

## 流量周期

服务器到期日期可选，仅作提醒，不会停机。选择日期时会自动填入对应的重置日，之后可单独修改。清空到期日期不改变已选重置日。

在服务器新增或编辑中设置每月流量重置日（1–31 日，默认 1 日）。每个周期从该日 **UTC 00:00** 开始，到下次重置时刻结束；不足该日期的月份使用月末，例如 31 日在二月按 28 日或闰年 29 日起算。

服务器详情优先显示整机网卡的本期累计、上下行用量、速率和下次重置时间。sing-box 的实时速率和历史用量在下方图表中单独显示。切换图表范围不会改变本期累计。升级 Linux Agent 后，面板从首次有效采样开始统计整机流量，每 10 秒采样，详情页每分钟刷新。整机统计优先汇总有设备映射的网卡，找不到时使用 eth/en 开头的非 VLAN 接口。内网流量也可能计入，实际账单以服务商为准。首次采样、重启、计数器回退或跨 UTC 午夜超过 45 秒的采样间隔会重新建立基准，期间的流量可能少计。整机数据不影响用户额度。

流量页保留最近 1 小时、12 小时、24 小时、7 天和 30 天的切换，默认 24 小时，上传、下载、合计及入站明细随所选范围变化。时间统一使用 UTC；各范围只计入最近一次重置之后的流量，重置之前的图表时段显示为零。修改重置日会立即重新划分计量起点，不删除历史记录，也不重启 sing-box；统计范围为面板已采集的 sing-box 流量。

新版 Agent 在控制连接断开期间继续按 UTC 分钟采集；重连后按原时间补报，面板在历史记录与接收序号一并提交后确认，重传不重复计量。此修复需要同步更新节点 Agent；旧 Agent 仍走兼容的累计计数路径。已经错计的历史没有原采集时间，无法自动重建。Agent 进程停止期间无法采集，未确认用量目前保存在 Agent 内存中。

入站重命名后，旧标签的延迟上报仍归属于原入站；历史标签永久保留在该服务器内，不按重命名时间过期。同一入站可以改回自己的旧标签，但其他入站不能复用这些标签（包括删除原入站后新建、导入或编辑原始配置），请为新入站选择新标签，以免离线积压流量串账。删除入站不会把尚未接收的端口或用户用量转移给其他入站；节点总量仍正常接收。升级只能记录当时存在及之后使用的标签，无法恢复升级前已丢失的标签关联。

## 迁移选项

面板仅支持 SQLite。可省略 `database.driver`，或将其设为 `sqlite`。环境变量 `SINGBOX_PANEL_DB_DRIVER` 会覆盖配置文件。若生效的驱动不是 SQLite，或 `database.dsn`、`SINGBOX_PANEL_DB_DSN` 指向可识别的网络数据库连接串，面板会在创建数据库和密钥前中止启动，避免误建空库。原有网络数据库的数据不会自动迁移，请先备份并完成数据迁移。

SQLite 数据库升级默认在迁移前生成一致性备份。明确无需备份的部署可临时设置环境变量 `SINGBOX_PANEL_SKIP_MIGRATION_BACKUP=true`，或在配置的 `database` 下设置 `skip_migration_backup: true`。
