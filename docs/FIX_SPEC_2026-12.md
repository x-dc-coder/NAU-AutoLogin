# NAU-AutoLogin 修复规范 (2026-12-01)

本文件是本次修复的**唯一契约**。所有实现、测试、验收均以本文件为准，不得自行变更接口。

---

## 一、已实测确认的门户事实（不可再猜测，以此为准）

| 编号 | 事实 | 证据 |
|---|---|---|
| F1 | `online_list` 按**请求来源 IP** 反查，参数里的 `wlan_user_ip` 被服务端忽略（传 1.2.3.4 仍返回本机真实行） | 实测 total=1，行内容与来源 IP 一致 |
| F2 | `mac/find?find_mac=1&user_account=X` 返回**账号级**全量在线会话（含手机、树莓派） | 实测返回 3 条不同 IP |
| F3 | `logout` **不带** `wlan_user_ip`+`wlan_user_mac` 时注销**账号下全部会话** | 实测 3 条会话全部消失 |
| F4 | `logout` **同时带** `wlan_user_ip`+`wlan_user_mac` 时**只注销该单条会话** | 实测只消失 10.200.31.87，其余保留 |
| F5 | `logout` 对任意参数都返回 `{"result":1,"msg":"Radius注销成功！"}`，**返回值不代表真的注销成功** | 伪造 MAC 也返回成功 |
| F6 | `3.htm` 是**静态页**，`Dr.COMWebLoginID_3` 字样在 `1.htm`/`2.htm`/`3.htm` 中都存在；`Gno=02` 与在线状态无关 | 三页对照实测 |
| F7 | CAS 的 `execution` token **一次性**：每次提交后响应页会轮换为新 token，复用旧 token 提交必失败 | 实测 e1s1→e1s2，旧 token + 正确验证码仍无 CASTGC |
| F8 | 未认证链路上 `https://cas.nau.edu.cn` **可达**（200），CAS 不被门户拦截 | 绑定 10.200.48.84 实测 |
| F9 | `requests.Session()` 默认 `trust_env=True`，会继承系统代理（本机 127.0.0.1:7890），导致 CAS 全部走代理；绑定 `source_ip` 时因源地址与代理不同网卡直接 `WinError 10049` | 实测 |
| F10 | `online_list` 从不同源 IP 调用返回不同结果，可用于按网卡精确判活 | 绑源实测 |
| F11 | 旧自服务门户 `10.255.254.23` 已完全不可达（ConnectTimeout） | 实测 |
| F12 | `uuid.getnode()` 在双网卡机器上返回 WLAN MAC 且多播位置位，与真实网卡 MAC 不一致 | 实测 c85ea97c0d13 vs e89c257b390e / c85ea97c0d12 |

---

## 二、目标架构

```
nau_core.py            [新增] 平台无关核心层：HTTP / 门户协议 / 判活 / 单会话注销 / MAC·IPv6 解析
nau_auth.py            [新增] CAS OAuth 认证（唯一认证实现，Windows/Linux 共用）
nau_portal_login.py    [重写] CLI 薄壳，委托 nau_auth
session_manager.py     [重写] 兼容薄壳，委托 nau_core
sessions.py            [微调] 仅适配新接口
diagnose.py            [重写] 委托 nau_core，修正接口与 settings
nau_autologin.pyw      [改造] Windows 守护：调用 nau_auth + nau_core，删除重复实现
linux/nau_keepalive.py [重写] Linux 守护：调用同一 nau_auth + nau_core
install.ps1            [改造] 部署完整模块 + 精确进程识别
deploy/install.sh      [改造] 校验完整模块
deploy.yml             [改造] 契约同步
config.ini / .env.example / linux/config.ini.example / requirements.txt  [同步]
tests/                 [新增] 单元测试
```

**平台差异只允许出现在两处**：`nau_core` 内的 `mac_for_ip()` / `local_ipv6_for()`（按 `sys.platform` 分支），以及两个守护入口的链路控制（WLAN 断开/重连、双网卡调度）。**认证与判活逻辑必须单一实现**。

---

## 三、nau_core.py 契约

纯标准库，Windows/Linux 均可导入，**不得** import `nau_autologin`（.pyw 不可跨平台导入）。

```python
DEFAULT_PORTAL_IP  = "10.255.252.12"
DEFAULT_PORTAL_API = "http://10.255.252.12:803/eportal/portal/"
DEFAULT_AC_IP      = "10.255.255.22"
DEFAULT_AC_NAME    = "bras"

class PortalError(Exception): ...
class TransportError(PortalError): ...   # 网络/解析失败
class PortalRejected(PortalError): ...   # result != 1

# ---- HTTP ----
def http_get(url, params=None, *, source_ip=None, timeout=8) -> tuple[int, str, str]
def http_post_form(url, fields, *, source_ip=None, timeout=8, headers=None) -> tuple[int, str, str]
# 二者均强制 ProxyHandler({})：门户是内网，永不走代理。
# source_ip 非空时必须绑定源地址（HTTP 与 HTTPS 都要）。

def parse_jsonp(text) -> dict

# ---- 本机标识 ----
def local_ip_for(portal_ip: str) -> str | None      # UDP connect 技巧
def local_ipv6_for(portal_ip: str) -> str           # 无则 ""
def mac_for_ip(ip: str) -> str                      # 12 位小写 hex；无则 ""

# ---- 在线判定（权威）----
def list_sessions(*, api_base=DEFAULT_PORTAL_API, account="", source_ip=None,
                  timeout=8, transport=None) -> list[dict]
# mac/find?find_mac=1，账号级全量。

def local_session(*, api_base=DEFAULT_PORTAL_API, source_ip=None,
                  timeout=8, transport=None) -> dict | None
# online_list，来源 IP 级。返回自身那一行或 None。

def is_online(ip, *, api_base=DEFAULT_PORTAL_API, source_ip=None,
              timeout=8, transport=None) -> tuple[bool, dict | None, str]
# 真实认证判定（需求 8）：
#   以 online_list 为准（F10）。source_ip 缺省时用 ip。
#   返回 (online, row, reason)。TransportError 时抛异常，由调用方区分"查询失败"与"未在线"。
#   **禁止**用 3.htm / Dr.COMWebLoginID_3 / Gno 等静态标记判定（F6）。

# ---- 单会话注销（安全）----
def logout(ip, mac, *, api_base=DEFAULT_PORTAL_API, source_ip=None,
           timeout=8, verify=True, transport=None) -> tuple[bool, str]
# 强制安全约束（需求 3）：
#   * ip 为空 或 mac 为空 -> 抛 ValueError，**绝不发匿名 logout**（否则按 F3 注销全账号）
#   * 请求必须同时带 wlan_user_ip=ip 与 wlan_user_mac=mac（F4）
#   * 服务端返回值不可信（F5）-> verify=True 时必须重新 list_sessions() 复核：
#       目标 (ip,mac) 已消失 => 成功；仍在 => 失败（返回 False 并说明）
#   * 复核失败不得抛异常打断调用方，返回 (False, 原因)

def cleanup_stale(adapter_key, current_ip, *, state_path, api_base, account,
                  enabled=True, recent_max=5, logger=None, transport=None) -> None
# 只对 state 中记录的历史 IP 逐条 logout(旧ip, 其mac)，每条独立复核。
# 当前 IP 永不注销。任何异常只记日志。IP 未变时零 HTTP。
# 旧 IP 的 mac 从 list_sessions() 的账号列表里查；查不到则跳过（绝不猜）。
```

**关键**：`logout()` 是全项目唯一允许调用 `logout` 接口的地方。任何其他位置禁止直接拼 `/logout` URL。

---

## 四、nau_auth.py 契约

唯一认证实现。`requests` / `Crypto` / `PIL` / `ddddocr` **全部延迟导入**，保证不装第三方库时判活仍可用。

```python
DEFAULT_CAS_BASE   = "https://cas.nau.edu.cn"
DEFAULT_CLIENT_ID  = "1567822621675417600"
DEFAULT_OAUTH_CB   = "http://10.255.252.12:801/eportal/portal/oauth/login"

@dataclass
class AuthConfig:
    username: str
    password: str
    cas_base: str = DEFAULT_CAS_BASE
    client_id: str = DEFAULT_CLIENT_ID
    oauth_callback: str = DEFAULT_OAUTH_CB
    portal_ip: str = DEFAULT_PORTAL_IP
    ac_ip: str = DEFAULT_AC_IP
    ac_name: str = DEFAULT_AC_NAME
    max_captcha_retry: int = 15
    use_proxy: bool = False          # 需求 1：默认关闭
    cookie_file: str = ""            # 空则不落盘

@dataclass
class AuthResult:
    ok: bool
    msg: str
    detail: dict = field(default_factory=dict)

def load_config(env=None) -> AuthConfig          # 环境变量 / .env，use_proxy 读 NAU_USE_PROXY
def login(cfg, *, source_ip=None, verbose=False, session_factory=None) -> AuthResult
def ensure_online(cfg, *, source_ip=None, force=False, verbose=False) -> AuthResult
```

### 需求 1：代理开关
- `cfg.use_proxy` 默认 `False`。
- `False` 时：`session.trust_env = False`，`session.proxies = {}`。
- `True` 时：允许继承环境/系统代理。
- 环境变量 `NAU_USE_PROXY`，取值 `0/1/true/false/yes/no`，非法值回落 `False`。

### 需求 2：验证码重试一致性
**每次 attempt 必须重新 GET 登录页取新的 `execution` / `pwdEncryptSalt` / `lt`**（F7）。
流程：

```
for attempt in 1..max_captcha_retry:
    r = GET login_url                       # 每轮都取，不能复用
    execution = parse_hidden(r.text, "execution")
    salt      = parse_hidden(r.text, "pwdEncryptSalt")
    if not execution: -> 已持票或异常，按原逻辑分支
    cr = GET getCaptcha.htl (同 session)
    code = recognize_captcha(cr.content)
    pr = POST login_url(payload with execution/salt/lt)
    if CASTGC/TGC in cookies: 成功
    else: 记录失败原因，continue
```

- 验证码 GET 与登录 POST 必须同一 `requests.Session`。
- `recognize_captcha` 的"双路 OCR 取较长结果"策略保留。
- 每次 attempt 的失败原因累积到 `AuthResult.detail["attempts"]`（便于诊断）。

### 需求 4 相关：CAS 也必须绑源 IP
`login(cfg, source_ip=...)` 时，整个 CAS 会话的所有请求（含 HTTPS）都必须绑定该源地址。实现方式：自定义 `HTTPAdapter`，在 `init_poolmanager` 注入 `source_address`。

### 登录成功判据（需求 8）
不以静态页标记判断。`login()` 成功后：
1. 从响应 URL 判断是否落到 eportal（`2.htm`/`3.htm`/`oauth/login`）；
2. **最终判活以 `nau_core.is_online(source_ip)` 为准**，写进 `AuthResult.detail["verified"]`。

---

## 五、各文件改造要点

### nau_portal_login.py（重写为 CLI 薄壳）
- 保留参数：`--force` `--status` `--exact` `--quiet`，新增 `--source-ip IP`、`--use-proxy`。
- 全部逻辑委托 `nau_auth`；判活委托 `nau_core`。
- 退出码：0 在线/登录成功，1 失败，2 缺凭据。
- 删除重复的 `get_local_ip*` / `check_online*` / `remove_color_lines` 等，改由核心提供。

### session_manager.py（重写为兼容薄壳）
- 保留公开名：`PortalSessionManager` `PortalAPIError` `SessionInfo` `http_request` `long2ip` `human_bytes` `human_duration` `cleanup_stale_sessions` `default_state_path` `load_state` `save_state`。
- `_resolve_mac` **必须按 IP 反查网卡**（F12），调 `nau_core.mac_for_ip(ip)`。
- `PortalSessionManager.kick(session)` 改为接收会话对象（含 ip+mac），内部调 `nau_core.logout(ip, mac)`；**禁止**裸调 logout。
- `kick_by_ip(ip)`：先从 `list_sessions` 拿到该 IP 的 mac，再定向注销。
- `cleanup_stale_sessions` 委托 `nau_core.cleanup_stale`。

### nau_autologin.pyw（Windows 守护）
- 删除自带的 `http_request` / `_parse_jsonp` / `get_online_sessions` / `get_online_session_exact` / `check_portal_online` / `int_to_ipv4` 等重复实现，改调 `nau_core`。
- `portal_login(portal_ip, local_ip, settings, bind_source)` 改为**进程内调用** `nau_auth.login(cfg, source_ip=local_ip)`，不再 shell out 子进程（子进程无法绑源 IP，是隐性缺陷）。`nau_auth` 依赖缺失时返回明确失败信息。
- **所有** `check_portal_online` 与登录调用必须传 `bind_source=True`（需求 4）。
- `_LOCAL_IPV6`：不再使用该键；改为需要时调 `nau_core.local_ipv6_for(portal_ip)`（需求 7）。
- `session_cleanup` 每周期调用保持，但内部只做定向单条注销（需求 13）。
- 保留 Win32 `GetAdaptersAddresses` 读网卡，但 MAC 通过 `nau_core.mac_for_ip` 取。

### linux/nau_keepalive.py（重写）
- **删除** `_drcom_login` / `_legacy_login` / `_drcom_status` / `detect_auth_type` / `AuthType`（需求 9：彻底舍弃明文，只保留 CAS）。
- 认证统一调 `nau_auth.login()`；判活统一调 `nau_core.is_online()`。
- 保留 `--once`，保留 `Settings` 数据结构（新增 `use_proxy`）。
- **必须保留日志字面量** `"外网连通"` 与 `"门户登录成功"`（`deploy.yml:7` 的 `health_marker` 依赖）。
- 保留 IPv6 备用探针逻辑（v4 失败补测 v6）。

### diagnose.py（重写）
- 账号会话列表改用 `nau_core.list_sessions()`。
- **必须把 settings 传给判活调用**（原 bug：`_RUNTIME_SETTINGS` 为空导致恒输出"未在线"）。
- 有线/无线分别用各自源 IP 判活。

### install.ps1
- 部署文件补全：`nau_core.py` `nau_auth.py` `nau_portal_login.py` `requirements.txt`（需求 5）。
- `Get-RunningProcess` **必须**只精确匹配命令行含部署绝对路径的进程；**删除** `Get-Process -Name pythonw` 兜底（需求 10，不得影响其他 pythonw 服务）。
- `daemon.pid` 正确写入并在 Stop 时清理。

### deploy/install.sh + deploy.yml
- `required_paths` 补 `nau_core.py` `nau_auth.py` `nau_portal_login.py`。
- `env_keys` 去掉 `NAU_DOMAIN`，加 `NAU_USE_PROXY`。
- install.sh 校验这些路径存在，缺失即 die。
- install.sh 的 venv 分支：`nau_auth` 依赖缺失不应阻断保活，改为警告。

### 配置清理（需求 12）
- `.env.example` 删除 `NAU_AUTH_TYPE`、`NAU_DOMAIN`；新增 `NAU_USE_PROXY=0`。
- `config.ini`：`STATE_PATH` 若使用则真正接入 `settings`，否则删除；新增 `[cas]` 段：`use_proxy` `max_captcha_retry`。
- `linux/config.ini.example` 删除 `auth_type`，新增 `use_proxy`。
- `requirements.txt` 保留，注明仅 CAS 需要。

---

## 六、需求 → 落点对照

| 需求 | 落点 | 验收方式 |
|---|---|---|
| 1 代理开关默认关闭 | nau_auth.AuthConfig.use_proxy=False | 单测：session.trust_env is False |
| 2 验证码重试一致 | nau_auth.login 循环内重取 token | 单测：假 CAS 轮换 token，第 3 次成功 |
| 3 单独注销不影响他人 | nau_core.logout 强制 ip+mac + 复核 | 单测：缺参拒发；复核失败报 False |
| 4 WLAN 判活/登录绑源 IP | 守护内 bind_source=True | 单测：断言 source_ip 透传 |
| 5 两平台同一认证 py | 单一 nau_auth + nau_core | 验收：无第二套认证实现 |
| 6 MAC 按 IP 反查 | nau_core.mac_for_ip | 单测：mock 双网卡返回正确 MAC |
| 7 IPv6 真实取得 | nau_core.local_ipv6_for | 单测：mock 无 v6 返回 "" |
| 8 真实认证判定 | nau_core.is_online（online_list） | 单测：静态标记不参与判定 |
| 9 舍弃明文登录 | 删除 drcom/legacy | 验收：grep 不到 /drcom/login |
| 10 不影响其他 pythonw | install.ps1 精确匹配 | 单测/验收：无 Get-Process pythonw |
| 11 diagnose 接口 | 改用 list_sessions + 传 settings | 单测：settings 非空 |
| 12 配置有效性 | 删除死键，接线在用的 | 验收：键与代码一一对应 |
| 13 会话清理定向 | cleanup_stale 逐条定向 | 单测：当前 IP 不在注销列表 |

---

## 七、测试要求

`tests/` 使用 pytest，**不得访问真实网络**。所有 HTTP 通过 `transport` / `session_factory` 注入假实现。

必须覆盖：
1. `parse_jsonp` 正常与异常。
2. `logout` 缺 ip 或 mac → `ValueError`，且 transport **未被调用**。
3. `logout` 成功后复核发现会话仍在 → 返回 `(False, ...)`。
4. `logout` 只注销目标，其他会话不受影响（用假 transport 模拟 F4）。
5. `is_online` 依 online_list 行匹配；不含该 IP → False；transport 异常 → 抛 TransportError。
6. `mac_for_ip` 双网卡分别返回正确 MAC；取不到返回 ""。
7. `local_ipv6_for` 无 v6 → ""。
8. `AuthConfig.use_proxy` 默认 False；`NAU_USE_PROXY` 解析各取值。
9. 验证码重试：假 CAS 每次 GET 返回不同 execution，前 2 次提交失败，第 3 次成功；断言每次 POST 的 execution 与同轮 GET 一致。
10. 代理开关生效：use_proxy=False 时 session.trust_env False 且无 proxies。
11. `cleanup_stale`：当前 IP 永不出现在注销调用里。
12. `source_ip` 透传：调用链任一环节丢失 source_ip 即失败。
