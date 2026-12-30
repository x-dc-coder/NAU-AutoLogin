# NAU-AutoLogin: 南审校园网智能自动登录与双网卡保活守护程序

NAU-AutoLogin 是专为南京审计大学（NAU）校园网环境打造的高稳定性、全自动网络守护程序。旨在解决日常有线断网、节假日断网、无线弱信号 AP 粘连（Sticky AP）、掉线重登等网络痛点。

---

## 一、核心特性与技术优势

1. **凭据安全隔离与环境解耦**：
   - 敏感认证信息（学号、密码、认证服务地址）独立存放于 `.env` 环境变量文件中，权限受严格控制，不入版本库；
   - 运行策略参数（网卡名称、检测周期、AP 优选阈值等）收敛至 `config.ini`，实现凭据与业务配置解耦。
2. **有线优先与双网卡平滑故障转移**：
   - **日常状态**：优先走有线（`以太网 2`，Metric 20 < WLAN Metric 50），享受高速低延迟；
   - **断网容灾**：有线断开或无 DHCP 时，毫秒级感知并自动拉起无线 `i-NAU`，完成免密/PAP 门户登录；
   - **平滑回切**：后台独立绑定有线源 IP 探测，有线稳定健康后平滑切回并可选断开无线；断开后立即复核，异常瞬间回滚。
3. **无线 AP 智能优选（打破 Windows AP 粘连）**：
   - Windows 漫游算法存在保守滞回特性，常粘连在弱信号 AP（如 20%~40% 信号或 DFS 频段）；
   - 本守护进程实时监测网卡信号强度与网关首跳延迟（RTT）；
   - 触发去抖门限后，自动扫描环境同 SSID 周围 AP 拓扑；若存在满足滞回余量（默认高出 15% 以上）的备选 AP 且度过冷却期，自动断开重连促使系统选优，并自动复核与补发登录认证。
4. **零黑框零闪屏静默运行**：
   - 网卡与 IP 查询基于 Win32 `iphlpapi.dll` 内存直读，0 外部子进程开销；
   - 外部命令均显式注入 `CREATE_NO_WINDOW` 与 `SW_HIDE`；
   - 基于 Local 命名互斥体实现单实例锁，多开自动退出；
   - 标准库自动日志轮转（默认 5MB），防日志无限增长。
5. **常规运行免管理员权限**：
   - 自启动注册至当前用户注册表 `HKCU:\Software\Microsoft\Windows\CurrentVersion\Run`；
   - 常规保活、WLAN 连接断开与网络查询使用普通用户权限即可；
   - 开启 `manage_route_metric = true` 动态调整 Windows IPv4 接口 metric 需要管理员权限，无管理员权限时自动告警并降级。

---

## 二、文件结构

```
NAU-AutoLogin/
├── .env                  # 敏感认证凭据 (chmod 0600，严禁提交至公共仓库)
├── .env.example          # 凭据示例模板 (含 NAU_USE_PROXY 代理开关说明)
├── .gitignore            # Git 忽略配置
├── config.ini            # Windows 运行策略配置 (网卡/检测周期/AP 优选/[cas]/会话清理)
├── requirements.txt      # 第三方依赖声明 (仅 nau_auth.py 需要，其余模块纯标准库)
│
│  ── 平台无关核心层 ──────────────────────────────────────────
├── nau_core.py           # 核心层：HTTP(强制直连/可绑源 IP)、门户协议、判活、
│                         #   单会话定向注销、MAC·IPv6 解析 (纯标准库，双平台共用)
├── nau_auth.py           # CAS OAuth 认证唯一实现 (AES 密码加密 + 验证码 OCR，需第三方库)
├── session_manager.py    # 门户会话管理兼容薄壳 (委托 nau_core，纯标准库)
├── sessions.py           # 会话管理命令行工具 (列表/下线/流量巡检/历史详单)
├── diagnose.py           # 多维只读自检与 AP 诊断工具 (委托 nau_core，单次运行输出完整状态)
│
│  ── 平台入口 ────────────────────────────────────────────────
├── nau_autologin.pyw     # Windows 守护进程 (pythonw 静默常驻、双网卡调度、AP 优选)
├── nau_portal_login.py   # CLI 薄壳 (委托 nau_auth/nau_core，供手动单次登录与排障)
├── linux/                # Linux (树莓派) 部署
│   ├── nau_keepalive.py  # Linux 保活守护入口 (探测→CAS 登录→保活，复用同一 nau_auth/nau_core)
│   └── config.ini.example # Linux 配置模板 (portal_ip / check_interval / 探针 / use_proxy)
│
│  ── 部署与文档 ──────────────────────────────────────────────
├── deploy/               # Linux 部署与升级
│   ├── nau-autologin.service # systemd 单元模板 (install.sh 渲染占位符)
│   └── install.sh        # 幂等安装/升级脚本 (契约校验 → 软链原子切换 → 失败回滚)
├── deploy.yml            # 部署契约声明 (required_paths / env_keys / health_marker)
├── install.ps1           # Windows PowerShell 运维管理脚本 (部署自启、状态、停止等)
├── docs/                 # 设计与修复规范文档
│   └── FIX_SPEC_2026-12.md   # 本次重构契约 (门户实测事实 F1~F12、模块接口、需求落点)
├── tests/                # 单元测试 (pytest，全部通过注入假 transport 实现，不访问真实网络)
└── README.md             # 本文档
```

---

## 三、快速开始

### 1. 配置认证凭据 (`.env`)
复制 `.env.example` 为 `.env` 并填写实际账号信息：
```ini
NAU_USERNAME=your_student_id
NAU_PASSWORD=your_password

# 以下端点已适配 2026-12 现状，通常无需修改
NAU_PORTAL_IP=10.255.252.12
NAU_PORTAL_API=http://10.255.252.12:803/eportal/portal/
NAU_WLAN_AC_IP=10.255.255.22
NAU_CAS_BASE=https://cas.nau.edu.cn
NAU_OAUTH_CLIENT_ID=1567822621675417600
NAU_OAUTH_CALLBACK=http://10.255.252.12:801/eportal/portal/oauth/login
# 多点独立外网真实探针（逗号分隔，强制直连绕开代理；任一通即判通）
NAU_DETECT_URLS=http://connect.rom.miui.com/generate_204,http://cp.cloudflare.com/generate_204
# 单值兼容键（未设置 NAU_DETECT_URLS 时生效）
NAU_DETECT_URL=http://connect.rom.miui.com/generate_204

# 代理开关：默认 0 关闭（详细说明见第八节）
NAU_USE_PROXY=0
```

> 2026-11 校园网改造：旧自服务门户 `10.255.254.23` 已实测完全不可达（ConnectTimeout），
> 现为深澜 eportal（`10.255.252.12`）。旧地址不再可用，相关自服务接口已从本文档移除。

### 2. 安装依赖（可选，仅自动登录需要）

**除 `nau_auth.py` 外的所有模块都是纯标准库**，只跑判活与保活无需安装任何东西。
第三方依赖的唯一使用方是 CAS OAuth 认证实现 `nau_auth.py`：

```bash
pip install -r requirements.txt
```

包含 `requests` / `pycryptodome` / `Pillow` / `ddddocr`。
其中 `ddddocr` 用于识别 CAS 登录验证码，会连带安装
`numpy` / `onnxruntime` / `opencv-python`（Linux 上为 `opencv-python-headless`）。

依赖在 `nau_auth` 内部**延迟导入**，未安装时不影响模块导入与判活：
`nau_core` / 两个平台的守护进程 / `diagnose` / `sessions` 全部可正常运行，
仅自动登录这一步会返回明确的“认证依赖缺失”信息，不会静默失败。

### 3. 检查与调整运行策略 (`config.ini`)
根据本机实际网卡名称配置：
```ini
[adapter]
eth_name = 以太网 2
wlan_name = WLAN
wlan_profile = i-NAU

[ap_optimization]
enable_ap_optimize = true
weak_signal_threshold = 45
high_rtt_threshold_ms = 150
debounce_cycles = 2
hysteresis_margin = 15
cooldown_seconds = 300
max_daily_reassociations = 15
```

### 4. 一键运行只读诊断
在部署前，建议先运行自检脚本排查当前网络与 AP 拓扑：
```powershell
python diagnose.py
```
该工具会输出：
- 双网卡状态、IP、网关；
- 当前关联 AP 的 BSSID、频段、信道、信号强度、协商速率与首跳延迟；
- 周围同 SSID 下所有可见 AP 评分排序与优化建议；
- 账号全量在线会话与外网 204 探针检测。

### 5. 一键部署开机自启
在 PowerShell 中执行：
```powershell
powershell -ExecutionPolicy Bypass -File install.ps1
```
脚本会自动同步文件至 `%USERPROFILE%\.nau-autologin\`，配置开机自启，并在后台静默拉起守护进程。

---

## 四、服务运维与管理指令

通过 `install.ps1` 可以便捷管理后台守护进程：

```powershell
# 查看运行状态与最新 20 行日志
powershell -ExecutionPolicy Bypass -File install.ps1 -Status

# 运行完整自检诊断
powershell -ExecutionPolicy Bypass -File install.ps1 -Diagnose

# 停止后台守护进程
powershell -ExecutionPolicy Bypass -File install.ps1 -Stop

# 重启后台守护进程
powershell -ExecutionPolicy Bypass -File install.ps1 -Restart

# 卸载开机自启 (保留配置文件与日志)
powershell -ExecutionPolicy Bypass -File install.ps1 -Uninstall
```

---

## 五、多设备会话管理与"幽灵会话"清理

### 1. 什么是幽灵会话

校园网门户按 **IP** 统计在线会话。设备关机、重启、睡眠唤醒或无线漫游导致换 IP 时，
若未显式注销，旧 IP 的会话会一直残留直到门户空闲超时（通常 30 分钟 ~ 2 小时），
形成"幽灵会话"，白占账号的在线设备名额，严重时新设备无法登录。

### 2. IP 交接清理（自动，守护进程内置）

守护进程为每个网卡在本地 `state.json` 中记录最近使用过的 IP。当本次登录的 IP
与历史记录不一致时（DHCP 续租、AP 优选重连、睡眠唤醒、重启换 IP），自动把旧 IP
的残留会话**按单条会话定向注销**（`nau_core.cleanup_stale`）：

- **只清理"本账号在线列表中存在"的旧 IP**，绝不会误伤其他设备（树莓派/笔记本/手机）；
- 注销时携带 `wlan_user_ip` + `wlan_user_mac`，只针对这一条会话，**不再整账号注销**——
  不带参数调用 `logout` 会把账号下所有设备一起踢下线；
- 旧 IP 的 MAC 从账号在线列表里现查，查不到就跳过（绝不猜）；
- 当前 IP 永不下线，旧 IP 已被 DHCP 回收时自动跳过；
- IP 未变化时零 HTTP 开销；
- 每条注销都会重新拉取在线列表复核（服务端返回值不可信），失败只记日志，不影响保活主流程；
- 可在 `config.ini` 的 `[session_mgmt]` 段中关闭或调整记忆深度。

### 3. sessions.py 会话管理工具（手动清理其他设备的幽灵会话）

```powershell
# 列出账号全部在线会话 (IP / MAC / 区域 / 上线时间 / 实时流量)
python sessions.py -l

# 按 IP 或会话 id 强制下线
python sessions.py -k 10.200.34.163
python sessions.py -k 393587733

# 下线全部会话 (保留指定 IP 不下线)
python sessions.py -k-all --exclude 10.100.109.52

# 流量巡检: 两次采样, 找出"零流量且上线较久"的疑似幽灵会话 (只建议, 不自动杀)
python sessions.py -w --interval 600 --min-age 1800

# 历史会话详单 (核对某设备何时认证/掉线/漫游路径)
python sessions.py -d
```

也可在任意终端直接运行（注意用 `python.exe` 而非 `pythonw.exe`，后者无控制台输出）：

```powershell
python "$env:USERPROFILE\.nau-autologin\sessions.py" -l
python "$env:USERPROFILE\.nau-autologin\sessions.py" -k 10.200.34.163
python "$env:USERPROFILE\.nau-autologin\sessions.py" -w
```

### 4. 门户接口速查（2026-12 实测）

旧自服务门户 `10.255.254.23` 的 `/api/selfservice/*` 系列接口已完全不可达
（ConnectTimeout），相关表格已删除。当前统一走 eportal API（`10.255.252.12:803`）：

| 方法 | 路径 | 行为要点 |
|---|---|---|
| GET | `mac/find?find_mac=1&user_account=X` | 账号级**全量**在线会话（含手机、树莓派等所有设备） |
| GET | `online_list` | 按**请求来源 IP** 反查，参数 `wlan_user_ip` 被服务端忽略 |
| POST | `logout` | 同时带 `wlan_user_ip`+`wlan_user_mac` 才只注销该单条会话；不带则注销账号下全部会话 |

> 注意：`logout` 对任意参数都返回 `{"result":1,"msg":"Radius注销成功！"}`，
> 返回值不代表真的注销成功，因此 `nau_core.logout()` 会重新拉取在线列表复核，
> 并强制要求 ip 与 mac 同时非空——绝不发匿名 logout。

---

## 六、AP 智能优选工作机制说明

1. **去抖判定（Debounce）**：网卡当前信号低于 `weak_signal_threshold`（默认 45%）或网关 RTT 高于 `high_rtt_threshold_ms`（默认 150ms），连续达到 `debounce_cycles`（默认 2 个周期 = 60s）才确认链路劣化。
2. **滞回评估（Hysteresis）**：扫描周围所有同 SSID AP，仅当存在信号高出当前 AP `hysteresis_margin`（默认 15%）以上的强信号 AP 时才触发动作，避免在信号接近的 AP 间来回震荡。
3. **安全选优与会话续期**：执行 `disconnect` 后等待 2 秒再 `connect`，促使 Windows WLAN AutoConfig 重新打分接入优质 AP；重连后立即请求外网 204 探针，若会话失效则自动重新认证。
4. **冷却保护（Cooldown）**：每次重选后进入 5 分钟冷却期，且设立单日重选上限（默认 15 次），彻底杜绝网络环境全盘异常时的死循环。

---

## 七、Linux 部署（树莓派 dc-pi / i-NAU 门户保活）

面向树莓派等设备的**最小保活守护**：默认保持单 `wlan0` 链路行为（`探测外网 → CAS OAuth 登录 → 按 check_interval 周期保活`）；也可显式开启 Linux 有线/无线双通道故障转移。被踢下线（如手动 kick 自身 IP）后一个周期内自动重登。

核心逻辑（HTTP、门户协议、判活、单会话注销）来自 `nau_core.py`，认证来自 `nau_auth.py`，
与 Windows 守护**共用同一份实现**，没有第二套认证逻辑。`nau_core` 与守护进程为纯标准库，
仅 `nau_auth` 的 CAS 登录需要 `requirements.txt` 中的第三方库。

Linux 双通道默认执行基于源 IP 绑定的故障转移与自动回切。开启 `[failover] manage_route_metric = true` 时，还会通过 `ip route replace` 联动调整主/备通道默认路由 metric，需要 `CAP_NET_ADMIN`（模板单元已声明）；关闭该项时仅做源 IP 绑定。程序不修改防火墙规则。AP 优选、托盘/单实例互斥体与 `sessions.py` 移植仍属于其他平台场景。

### 双通道故障转移（可选，默认关闭）

在 `~/.nau-autologin/config.ini` 的 `[failover]` 段配置两块不同的物理网卡，例如主通道有线 `eth0`、备通道无线 `wlan0`：

```ini
[failover]
enabled = true
primary_iface = eth0
backup_iface = wlan0
check_interval = 30
fail_threshold = 2
link_fail_threshold = 2
auth_fail_threshold = 2
wired_stable_cycles = 2
auto_failback = true
cooldown_seconds = 120
max_cooldown_seconds = 600
ban_cooldown_seconds = 900
max_ban_cooldown_seconds = 3600
```

- 主通道留空时继承 `[portal] iface` / `NAU_IFACE`。所有配置键均可用 `NAU_FAILOVER_*` 环境变量覆盖，例如 `NAU_FAILOVER_BACKUP_IFACE`。
- 通道 IPv4 只从指定网卡读取并排除虚拟地址；探针、`online_list` 复核、CAS 登录全部绑定当前通道源 IP。IPv6 补测也绑定同网卡 IPv6，没有同网卡 IPv6 时跳过补测。
- 外网探测默认使用多点独立 HTTP 204 探针（`detect_urls` / `NAU_DETECT_URLS`，如 `connect.rom.miui.com/generate_204` 与 `cp.cloudflare.com/generate_204`），严格强制直连（`ProxyHandler({})` + 绑源 IP）；任一端点通过即判通，全部 IPv4 端点均失败（且 IPv6 补测亦失败）才判本轮失败。仅配置旧单值 `detect_url` / `NAU_DETECT_URL` 时完全向后兼容。
- 外网探测失败先用 `online_list` 复核：门户在线判为 `UPSTREAM_DEGRADED`，不重复登录，连续达到 `fail_threshold` 才切换。断链连续达到 `link_fail_threshold` 才切换，单通道守护模式连续失败达到 `probe_fail_threshold`（默认 `3`；`--once` 保持单次即触发）才认证，避免偶发失败引起震荡。
- 登录且门户复核确认在线才记录 `门户登录成功`。CAS 取票成功但连续复核离线达到 `auth_fail_threshold` 时判为通道封禁，立即切换；验证码等一般认证失败达到阈值后进入冷却。
- 防死循环与 `CIRCUIT_OPEN` 显式熔断冷却：10 分钟滑动窗口（`login_window_seconds=600`）内，默认最多 `max_logins_per_window=4` 次外层登录（Windows 默认 `3` 次）、`max_switches_per_window=2` 次通道切换；超限进入显式 `CIRCUIT_OPEN` 静默冷却（`circuit_open_seconds=600`），输出包含原因、剩余冷却时长与计数摘要的结构化告警日志，期间停止自动重认证与切网。仅在冷却到期或检测到物理网卡链路/IP 恢复变化时解除熔断并执行单次恢复探测。
- 冷却与封禁采用指数退避，分别受 `max_cooldown_seconds` / `max_ban_cooldown_seconds` 限制，到期前不参与候选或回切。
- 开启 `auto_failback` 时，主通道连续健康 `wired_stable_cycles` 轮后试切换，备通道保持 `ACTIVE`；试切换失败时主通道冷却/封禁，备通道继续工作。关闭回切后主通道恢复为 `STANDBY`，仅在备通道故障时切换。
- 状态全部保存在内存中，兼容 `ProtectHome=read-only`，不写 `$HOME` 状态文件。`--once` 任一通道健康或登录成功返回 0，全部失败返回 1。
- 路由管理会保留每块网卡当前最低 metric 的默认网关并清理其余旧条目；检测到 `tailscale0`、`eth1` 等非受管网卡（含无 `via` 点对点默认路由）的默认路由 metric 低于或等于主/备通道时分别输出出口竞争告警（无显式 metric 按 0 处理）。缺少 `CAP_NET_ADMIN` 时明确告警：整机默认出口未切换，仅降级为按源 IP 绑定探测/认证。若系统由 `dhcpcd` / `NetworkManager` 管理 DHCP 租约，建议固定其 `ipv4.route-metric` 以避免续租时回写覆盖。
- `[failover]` 缺失、`enabled=false`、主/备网卡缺失或相同、`use_proxy=true` 时安全回退单通道并记录日志。Windows 专用键会被忽略并记录 WARN。单通道 `[portal] iface` / `NAU_IFACE` 行为保持不变。

### 认证方式（统一 CAS OAuth）

Windows 与 Linux 共用同一套认证实现，**没有**后端分支可选，也没有 `auth_type` 配置项：

| 环节 | 实现 | 说明 |
|---|---|---|
| 认证 | `nau_auth.login(cfg, source_ip=...)` | CAS 统一身份认证 → eportal OAuth 授权，AES-CBC 加密密码 + 验证码 OCR |
| 判活 | `nau_core.is_online(ip, source_ip=...)` | 以 `online_list` 按来源 IP 反查为唯一依据 |

NAT 私网目标（`192.168.0.0/16`、`172.16.0.0/12`）不能仅凭 `total` 判在线：必须存在有效 `online_ip` 记录，并匹配 `account` 或 `expected_wan_ip`；两者同时提供时必须同时满足。校园网 `10.0.0.0/8` 直连目标仍要求 IP 精确匹配。

旧的 `drcom`（`POST /drcom/login`）与 `legacy`（`POST /api/portal/v1/login`）明文登录分支已**彻底删除**：
它们既不绑源 IP，也无法区分“账号在线”与“本出口在线”，在多设备场景下会误判。

判活**不再**依赖静态页标记：`3.htm` 是静态页，`Dr.COMWebLoginID_3` 字样在 `1.htm`/`2.htm`/`3.htm` 中均存在，
`Gno=02` 与在线状态无关，用它们判定会恒判“已在线”。

### 运行环境要求

| 项目 | 要求 | 说明 |
|---|---|---|
| Python | **>= 3.8** | 实测基线 **3.8.10 / Ubuntu 20.04**（gpu220）、3.10 / 3.12 均验证通过 |
| 平台 | Linux，systemd | 树莓派 dc-pi、GPU 工作站 gpu220 均已实测部署 |
| 网络 | 能到门户 | 校园网内网可达 10.255.252.12 |

**为什么锁 3.8**：dataclass 的 slots 形参自 Python 3.10 才有，硬写 slots=True
在 3.8 上会在 **import 期**抛 TypeError（unexpected keyword argument slots），
整个守护进程直接起不来。当前实现按版本降级（_DATACLASS_SLOTS），
非 3.10+ 退化为普通 frozen dataclass，语义不变。
deploy/install.sh 已内置版本门禁，低于 3.8 会在**安装第一步**明确报错，
不会等到 systemctl restart 之后才失败。

### 依赖安装的两种做法

**做法 A：venv（默认，需要 python3-venv）** —— install.sh 会自动尝试建 venv 并安装
requirements.txt。存在 requirements.txt 或 vendor 时，安装后的 `--check-deps` 是硬门禁，
失败会触发回滚或非零退出，避免“服务 Running 但无法登录”。纯标准库降级模式会明确列出
缺失依赖并提示自动登录不可用；也可用 `--allow-missing-deps` 显式跳过硬门禁。

**做法 B：--target 预置到 vendor（apt 源被校园门户拦截时的替代方案）** ——
gpu220 采用此法。Python 入口会自动探测版本目录的 `vendor/`，安装脚本也会设置
`PYTHONPATH`，systemd 模板同样声明该路径：

```bash
# 1) 把依赖装进版本目录下的 vendor（不需要 venv / ensurepip）
pip3 install --target /opt/nau-autologin/releases/<ver>/vendor -r requirements.txt

# 2) 以服务用户显式检查（不会读取账号配置）
sudo -u pi /usr/bin/python3 \
  /opt/nau-autologin/current/linux/nau_keepalive.py --check-deps
```

对应单元片段（gpu220 实际使用，见 systemctl cat nau-autologin）：

```ini
[Service]
User=daichuang
WorkingDirectory=/opt/nau-autologin/current
ExecStart=/usr/bin/python3 /opt/nau-autologin/current/linux/nau_keepalive.py
Environment=PYTHONUNBUFFERED=1
Environment=PYTHONDONTWRITEBYTECODE=1
Environment=PYTHONPATH=/opt/nau-autologin/current/vendor
Restart=always
RestartSec=5
NoNewPrivileges=true
PrivateTmp=true
```

> 注意：vendor 里的 .pth / .dist-info 与 requirements.txt 版本必须一致；
> 升级依赖时先清空 vendor 再重装，避免残留旧版本被优先导入。

### DynamicUser 与只读沙箱契约

`--check-deps` 显式检查 `requests`、`Crypto.Cipher.AES`、`PIL.Image`、`ddddocr`、
`onnxruntime`、`cv2`，逐项输出状态，全部可用返回 0，任一缺失返回 1。单/双通道守护启动时
也会汇报认证依赖，缺失会立即输出 ERROR/WARN，不会等到重试 15 次才失败。

配置目录优先级为：`--config` > `NAU_CONFIG_DIR` > `CONFIGURATION_DIRECTORY` > 脚本目录/仓库根 >
~/.nau-autologin`。`.env` 还会优先搜索 `CREDENTIALS_DIRECTORY`。`Path.home()` 在
`DynamicUser=yes` / `ProtectHome=yes` 下不可用时安全跳过，不会令守护崩溃。

模板通过 `StateDirectory=nau-autologin`、`CacheDirectory=nau-autologin`、
`XDG_CACHE_HOME=/var/cache/nau-autologin` 为 OCR/ONNX 提供可写缓存。若启用
`DynamicUser=yes` 与 `ProtectHome=yes`，删除 `User=`，改用
`ConfigurationDirectory=nau-autologin` 提供 `/etc/nau-autologin/{config.ini,.env}`，并设置
`NAU_CONFIG_DIR=/etc/nau-autologin`；不要依赖家目录。

### 树莓派主路由与 NAT 下 Windows 客户端共存

树莓派作为主路由时，在 `[failover]` 配置有线/无线通道与 `CAP_NET_ADMIN`，推荐
`login_jitter_seconds = 3`，避免两端同时抢认证。NAT 下的 Windows 客户端推荐设置
`wired_auth_mode = standby`，礼让主路由先认证，并开启
`disconnect_wlan_when_wired_healthy = true` 收敛无线兜底。

### 主路由有线宕机时双台式机独立账号 Wi-Fi 兜底方案

当树莓派主路由（如 `dc-pi`）使用账号 A 负责有线出口，两台 Windows 台式机分别使用
独立的校园网账号 B、C 作为有线全断时的 Wi-Fi 兜底时，按以下配置部署：

1. **台式机 `config.ini`**：
   ```ini
   [failover]
   wired_auth_mode = passive
   fail_threshold = 2
   wired_stable_cycles = 2
   disconnect_wlan_when_wired_healthy = true
   release_wlan_session_on_wired_healthy = true
   manage_route_metric = true
   ```
   - `wired_auth_mode = passive` 下，有线口**仅**通过多点外网真实探针判定是否健康，
     绝不在有线口发起门户认证，也绝不拿本机账号（账号 B/C）调用 `online_list`
     校验主路由（账号 A）的有线 NAT 出口，避免因账号不匹配导致误判或冲突重登。
   - 有线连续探测失败达到 `fail_threshold` 时，自动拉起校园 Wi-Fi（`wlan_profile`），
     调低无线路由 metric（有线 80 / 无线 25），并使用无线专用账号完成 CAS 登录兜底。
   - 有线恢复并稳定达到 `wired_stable_cycles` 轮后，跳过有线口基于账号的
     `cleanup_stale`，仅使用**无线账号**执行定向注销并按配置断开 Wi-Fi，不留幽灵会话，
     也绝不会触碰主路由账号 A 的有线会话。

2. **台式机 `.env`**（凭据仅存 `.env`/环境变量，严禁写入 `config.ini`）：
   ```ini
   # 可保留为主账号（或与无线账号一致）
   NAU_USERNAME=account_a_or_primary
   NAU_PASSWORD=password_a_or_primary

   # 无线通道独立凭据（必须成对配置；若只配置其中一项将输出 WARN 并安全回退主账号）
   NAU_WLAN_USERNAME=account_b
   NAU_WLAN_PASSWORD=password_b
   ```
   - 未配置 `NAU_WLAN_USERNAME` / `NAU_WLAN_PASSWORD` 时，无线通道无缝回退至
     `NAU_USERNAME` / `NAU_PASSWORD`，100% 兼容单账号旧配置。

3. **设备上线感知变化与运维观测**：
   - **出口 IP 变化**：切入 Wi-Fi 兜底期间，台式机公网出口 IP 切换为校园 Wi-Fi 直连地址
     `10.200.x.x`（无线路由 metric 低于有线）；有线网卡可保留**无默认网关的静态 LAN IP**，
     维持台式机之间及与树莓派的局域网互通。
   - **状态文件隔离**：`state.json` 按 `(adapter_key, account)` 维度隔离历史 IP 记忆
     （如 `"WLAN::account_b"`），兼容读取旧格式且独立无线账号不会认领旧无主记录，
     彻底避免双账号清理串号。
   - **`diagnose.py` 双账号巡检**：检测到与主账号不同的完整 `NAU_WLAN_USERNAME` 时，
     自动分组巡检主账号与无线专用账号的在线设备列表；`passive` 模式下有线链路仅输出
     外网探针结果并明确标注跳过有线出口账号校验。
   - **`sessions.py` 双账号管理**：
     ```powershell
     # 默认同时分组列出主账号与独立无线账号的在线会话（-w 同理）
     python sessions.py -l
     python sessions.py -w --interval 600 --min-age 1800

     # 显式针对无线专用账号查询或定向踢人
     python sessions.py --wlan -l
     python sessions.py --wlan -k 10.200.34.163

     # 显式指定任意账号
     python sessions.py --account account_b -l
     ```
### 1. 文件与目录约定

| 路径 | 说明 |
|---|---|
| `linux/nau_keepalive.py` | 守护入口：探测 → CAS 登录 → 保活；仅在掉线分支才登录，登录结果以 `nau_core.is_online()` 复核 |
| `linux/config.ini.example` | 配置模板：`portal_ip` / `check_interval` / 探测 URL / `use_proxy` / `max_captcha_retry` |
| `deploy/nau-autologin.service` | systemd 单元模板（`Restart=always`、`WantedBy=multi-user.target`，由安装脚本渲染） |
| `deploy/install.sh` | 幂等安装/升级：解包 → **契约校验**（`deploy.yml` 的 `required_paths`，缺失即中止）→ venv/vendor → 写配置 → `systemctl restart` → `--check-deps` 与单轮健康检查 |
| `/opt/nau-autologin/releases/<ver>/` | 各版本完整解包 |
| `/opt/nau-autologin/current` | 指向当前版本的软链（原子切换，健康检查失败自动回滚） |
| `~/.nau-autologin/{config.ini,.env}` | 配置与凭据落位（跨版本保留，安装脚本永不覆盖） |

### 2. 快速开始

```bash
# ① 把仓库目录（或 CI 产出的 tar.gz 包）传到 pi
scp -r NAU-AutoLogin/ pi@dc-pi:~/          # 或: scp nau-autologin-1.0.0-linux.tar.gz pi@dc-pi:~/

# ② 首次安装（会生成凭据模板）
sudo ~/NAU-AutoLogin/deploy/install.sh --user pi

# ③ 填写凭据后重新执行一次安装（配置已存在不会覆盖，仅生效服务）
nano ~/.nau-autologin/.env                  # 填 NAU_USERNAME / NAU_PASSWORD
sudo ~/NAU-AutoLogin/deploy/install.sh --user pi
```

安装脚本健康检查会先以运行用户和实际服务环境执行 `nau_keepalive.py --check-deps`，再执行
`--once` 单轮检测：在 i-NAU 网内会真实登录一次；不在网内属预期（报 WARN 不影响安装）。
依赖自检在 requirements/vendor 模式失败会触发回滚。

### 3. 服务运维

```bash
journalctl -u nau-autologin -f              # 实时日志（stdout → journald，轮转由 journald 管理）
sudo systemctl restart nau-autologin        # 重启
sudo systemctl stop nau-autologin           # 停止
python3 /opt/nau-autologin/current/linux/nau_keepalive.py --once   # 手动单轮检测/登录
```

### 4. 升级与回滚

```bash
sudo ./deploy/install.sh nau-autologin-1.1.0-linux.tar.gz   # 升级 = 解包新版本 + 原子切换软链
```

重启后健康检查失败时脚本自动回切上一版本软链并重启；新版本保留在 `releases/` 供排查。

### 5. CI/CD 打包约定（供后续 Release 流水线收口）

tar 包名为 `nau-autologin-<ver>-linux.tar.gz`，内容为仓库根目录**平铺**（或单一顶层目录，安装脚本两者兼容）。

必需文件清单以 `deploy.yml` 的 `required_paths` 为唯一契约，当前为：

```
session_manager.py  nau_core.py  nau_auth.py
linux/nau_keepalive.py  linux/config.ini.example  .env.example
```

`deploy/install.sh` 会直接解析 `deploy.yml` 逐项校验，任一缺失即中止安装（并在报错里列出全部缺失项）；
`deploy.yml` 本身缺失时回退到脚本内置的同名清单。链路上的契约预检也必须与这份清单保持一致。

链路：打 tag → GitHub Actions 打包发 Release → pi 定时拉取 → `install.sh` 契约校验 + 原子切换 → 失败自动回滚。


---

## 八、代理开关（`NAU_USE_PROXY`）

CAS 认证与门户请求默认**完全不走代理**。这个开关存在的唯一原因是：某些环境（公司出口、
抓包调试）需要让 CAS 的 HTTPS 请求经过本机代理。日常校园网使用必须保持关闭。

### 1. 为什么默认关闭

`requests.Session()` 默认 `trust_env=True`，会自动继承系统代理设置（例如本机常驻的
`127.0.0.1:7890`）。而 WLAN 判活与登录必须**绑定源 IP**（`source_address`），
一旦代理监听在另一块网卡上，绑定源地址就会因“源地址与代理出口不在同一网卡”
直接抛 `WinError 10049`，认证整条链路失败。

关闭时代理会话被强制设置为：
- `session.trust_env = False`（不读环境变量与系统代理）
- `session.proxies = {}`（清空代理表）

`nau_core` 里的 `http_get` / `http_post_form` 更是**无条件**挂载 `ProxyHandler({})`——
门户是内网地址，任何情况下都不该走代理。

### 2. 两个配置位置与优先级

| 位置 | 键名 | 说明 |
|---|---|---|
| `.env` | `NAU_USE_PROXY` | 环境变量，**优先级最高** |
| `config.ini` `[cas]` 段（Windows） | `use_proxy` | 环境变量未设置时生效 |
| `~/.nau-autologin/config.ini`（Linux） | `use_proxy` | 同上 |

取值：`1` / `true` / `yes` / `on` 视为开启，`0` / `false` / `no` / `off` 视为关闭；
**非法值一律回落为关闭**，不做推断。环境变量与配置项都缺失时同样按关闭处理。

### 3. 怎么临时开启

```bash
# 仅本次进程生效（推荐；不污染 .env）
NAU_USE_PROXY=1 python nau_portal_login.py --force

# 常驻开启（写入凭据文件）
NAU_USE_PROXY=1   # 追加到 .env
```

```powershell
# PowerShell 临时生效
$env:NAU_USE_PROXY = "1"
python nau_portal_login.py --force
```

> 开启后如果日志出现 `WinError 10049` 或绑定源地址失败，说明系统代理与本机网卡不同源，
> 此时应关闭该开关，或把系统代理改为直连后再试。
