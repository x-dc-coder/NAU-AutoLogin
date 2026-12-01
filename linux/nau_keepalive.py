#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
南京审计大学校园网门户保活守护 (Linux, 树莓派单无线链路)
Project: NAU-AutoLogin
Location: linux/nau_keepalive.py

场景: 树莓派 dc-pi 等单 wlan0 链路设备 (SSID i-NAU)。双网卡切换、AP 优选、
Win32 单实例互斥体均为 Windows 场景专属, 此处不涉及; 单实例由 systemd 保证。

职责链:
  探测外网 (204 探针超时/被门户劫持 => 视为疑似掉线)
  -> 用 online_list 复核 (探针失败不代表掉线, 可能是上游劣化)
  -> 确认不在线才登录
  -> 成功后按 check_interval 周期保活; 被踢下线后一个周期内自动重登。

分层约定 (2026-12 重构, 见 docs/FIX_SPEC_2026-12.md):
  nau_core.py  平台无关核心层: HTTP / 门户协议 / 判活 / 单条会话注销 / MAC·IPv6 解析
  nau_auth.py  唯一认证实现 (CAS OAuth, 含验证码 OCR 与绑源 IP)
  本文件只保留 Linux 专属职责: 链路探测 (wlan 是否关联到门户) 与外网探针。

认证只有一条路: nau_auth.login(cfg, source_ip=local_ip)。
明文表单登录 (Dr.COM 哆点表单提交与旧自服务接口) 已彻底移除 (需求 9):
门户已切换为 CAS 统一身份认证, 两平台共用同一套认证与判活实现 (需求 5)。

日志字面量 "外网连通" 与 "门户登录成功" 被 deploy.yml 的 health_marker 与
install.sh 的健康检查 grep 消费, 修改会导致安装流程判定失败, 不得改动。

配置: config.ini 的 [portal] 段 (portal_ip / detect_url / detect_url_v6 /
check_interval) 与 [cas] 段 (use_proxy / max_captcha_retry);
凭据走 .env (NAU_USERNAME / NAU_PASSWORD, 与根目录 .env.example 字段对齐)。
日志: stdout -> journald (systemd 接管, 轮转交给 journald, 不自建文件日志)。

用法:
  python3 nau_keepalive.py            # 守护常驻 (systemd 调用)
  python3 nau_keepalive.py --once     # 单轮检测+登录 (install.sh 健康检查/手动测试)
"""

import sys
import os
import time
import enum
import socket
import argparse
import configparser
import http.client
import urllib.request
import urllib.error
from pathlib import Path
from typing import Final
from dataclasses import dataclass
from datetime import datetime

# dataclass 的 slots 形参自 Python 3.10 起才存在。目标部署环境 (树莓派 dc-pi 与
# gpu220) 均为 Python 3.8 / Ubuntu 20.04，硬写 slots=True 会在 import 期抛
# TypeError: dataclass() got an unexpected keyword argument 'slots'，
# 令整个守护进程无法启动。Settings 是不可变值对象，slots 只省内存、不改语义，
# 故在旧解释器上退化为普通 frozen dataclass。
_DATACLASS_SLOTS = {"slots": True} if sys.version_info >= (3, 10) else {}

# nau_core / nau_auth 位于仓库根目录; 兼容两种落位: 仓库内 linux/ 子目录运行,
# 或安装后与 linux/ 同级的平铺布局。两种布局都把仓库根加进 sys.path。
_HERE = Path(__file__).resolve().parent
for _p in (_HERE.parent, _HERE):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

# 并行开发期核心模块可能短暂缺失: import 失败只记录原因, 由调用点给出明确错误,
# 绝不在本文件内自带任何替代实现 (认证与判活必须全项目单点)。
try:
    import nau_core
    CORE_IMPORT_ERROR = None
except ImportError as _core_exc:
    nau_core = None
    CORE_IMPORT_ERROR = _core_exc

try:
    import nau_auth
    AUTH_IMPORT_ERROR = None
except ImportError as _auth_exc:
    nau_auth = None
    AUTH_IMPORT_ERROR = _auth_exc

# 门户端点默认值与 nau_core 契约保持一致; 核心层缺失时用同值兜底, 保持配置可解析
DEFAULT_PORTAL_IP: Final = getattr(nau_core, "DEFAULT_PORTAL_IP", "10.255.252.12")
DEFAULT_PORTAL_API: Final = getattr(
    nau_core, "DEFAULT_PORTAL_API", "http://10.255.252.12:803/eportal/portal/")
DEFAULT_AC_IP: Final = getattr(nau_core, "DEFAULT_AC_IP", "10.255.255.22")
DEFAULT_AC_NAME: Final = getattr(nau_core, "DEFAULT_AC_NAME", "bras")

DEFAULT_DETECT_URL: Final = "http://connect.rom.miui.com/generate_204"
# 2026-11-19 实测: IPv4 上游出现 12%~14% 丢包、200ms+ RTT, 而 IPv6 0 丢包 16ms。
# v4 探针失败时补测 v6, 避免把"v4 路径劣化"误判成"断网"从而触发多余登录。
DEFAULT_DETECT_URL_V6: Final = "http://cp.cloudflare.com/generate_204"
# 传输层异常元组: 探针与判活的"网络失败"必须被显式捕获并转成可读原因,
# 绝不能让 nau_core.TransportError 逃逸成周期异常。nau_core 缺失时退化为内置异常类。
_TRANSPORT_ERRORS: Final = ((nau_core.TransportError,) if nau_core is not None else ()) + (
    urllib.error.URLError, http.client.HTTPException, OSError, TimeoutError)

DEFAULT_CHECK_INTERVAL: Final = 30
MIN_CHECK_INTERVAL: Final = 5
MAX_BACKOFF_SECONDS: Final = 300
PROBE_TIMEOUT: Final = 8
HEARTBEAT_EVERY: Final = 20  # 保活稳态下每隔多少周期输出一次心跳日志 (避免刷屏 journal)


class MissingCredentialError(RuntimeError):
    """NAU_USERNAME / NAU_PASSWORD 未配置 (拒绝以空凭据启动)"""


class CycleResult(enum.Enum):
    """单轮保活结果"""
    ONLINE = "online"            # 外网探测通过 (或门户确认在线), 链路健康
    LOGIN_OK = "login_ok"        # 本轮触发了登录且成功
    ALREADY_ONLINE = "already_online"  # 门户侧本就在线, 无需登录 (等价健康)
    LOGIN_FAIL = "login_fail"    # 触发登录但失败
    NO_LINK = "no_link"          # 无到门户的路由 (wlan 未连上/链路未就绪)


@dataclass(frozen=True, **_DATACLASS_SLOTS)
class Settings:
    """运行配置 (config.ini 策略参数 + .env 凭据, 解析后不可变)"""
    portal_ip: str
    check_interval: int
    detect_url: str
    username: str
    password: str
    portal_api: str = DEFAULT_PORTAL_API
    detect_url_v6: str = DEFAULT_DETECT_URL_V6
    # 需求 1: 默认关闭代理 (本机 Clash 监听 127.0.0.1:7890, 内网门户不应走代理)
    use_proxy: bool = False
    # 需求 2: 验证码重试上限 (每次重试都重取 execution/salt, 见 nau_auth)
    max_captcha_retry: int = 15


def log(level, msg):
    """stdout 日志 (journald 接管轮转); flush 保证 systemd 下实时可见"""
    print(f"[{datetime.now():%Y-%m-%d %H:%M:%S}] [{level}] {msg}", flush=True)


# ==================== 配置与凭据加载 ====================

def _strip_env_value(raw):
    """剥除 .env 值的首尾引号或行内注释 (与 Windows 版 load_env 同规则)"""
    if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in ("\"", "'"):
        return raw[1:-1]
    return raw.split("#", 1)[0].strip()


def _parse_bool(raw, default=False):
    """解析布尔串: 1/true/yes/on 为真, 0/false/no/off 为假, 其余回落默认值。
    与 nau_auth 对 NAU_USE_PROXY 的解析规则保持一致, 避免两处结论打架。"""
    token = str(raw or "").strip().lower()
    if token in ("1", "true", "yes", "on"):
        return True
    if token in ("0", "false", "no", "off"):
        return False
    return default


def load_env():
    """加载 .env: 脚本目录 -> 仓库根 -> ~/.nau-autologin, 首个命中即止;
    已存在的环境变量优先, 不覆盖 (与 Windows 版一致)。"""
    candidates = [_HERE / ".env", _HERE.parent / ".env",
                  Path.home() / ".nau-autologin" / ".env"]
    for path in candidates:
        if not path.is_file():
            continue
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, value = line.partition("=")
            key, value = key.strip(), _strip_env_value(value.strip())
            if key and key not in os.environ:
                os.environ[key] = value
        return


def load_settings(config_path=None):
    """config.ini ([portal] + [cas]) + 环境变量 -> Settings; 缺凭据抛 MissingCredentialError。

    环境变量 NAU_PORTAL_IP / NAU_DETECT_URL / NAU_DETECT_URL_V6 / NAU_USE_PROXY 可覆盖配置,
    便于 install.sh 与临时排障时不改配置文件。
    """
    load_env()
    cfg = configparser.ConfigParser()
    # 兼容 str 传入 (手动调用/单元测试), 内部统一用 Path
    if config_path is not None and not isinstance(config_path, Path):
        config_path = Path(config_path)
    paths = [config_path] if config_path else [
        _HERE / "config.ini", Path.home() / ".nau-autologin" / "config.ini"]
    for path in paths:
        if path is not None and path.is_file():
            cfg.read(path, encoding="utf-8")
            break

    portal_ip = (os.environ.get("NAU_PORTAL_IP", "").strip()
                 or cfg.get("portal", "portal_ip", fallback="").strip()
                 or DEFAULT_PORTAL_IP)
    portal_api = (os.environ.get("NAU_PORTAL_API", "").strip()
                  or cfg.get("portal", "portal_api", fallback="").strip()
                  or DEFAULT_PORTAL_API)
    detect_url = (os.environ.get("NAU_DETECT_URL", "").strip()
                  or cfg.get("portal", "detect_url", fallback="").strip()
                  or DEFAULT_DETECT_URL)
    detect_url_v6 = (os.environ.get("NAU_DETECT_URL_V6", "").strip()
                     or cfg.get("portal", "detect_url_v6", fallback="").strip()
                     or DEFAULT_DETECT_URL_V6)
    interval = cfg.getint("portal", "check_interval", fallback=DEFAULT_CHECK_INTERVAL)

    # NAU_USE_PROXY 环境变量优先, 否则读 [cas] use_proxy (需求 1)
    use_proxy = _parse_bool(
        os.environ.get("NAU_USE_PROXY", ""),
        cfg.getboolean("cas", "use_proxy", fallback=False))
    max_captcha_retry = cfg.getint("cas", "max_captcha_retry", fallback=15)
    if max_captcha_retry < 1:
        max_captcha_retry = 15

    username = os.environ.get("NAU_USERNAME", "").strip()
    password = os.environ.get("NAU_PASSWORD", "").strip()
    if not username or not password:
        raise MissingCredentialError(
            "NAU_USERNAME / NAU_PASSWORD 未配置: 请复制 .env.example 为 .env 填写学号密码")
    return Settings(
        portal_ip=portal_ip,
        check_interval=max(MIN_CHECK_INTERVAL, interval),  # 防配置手误造成请求风暴
        detect_url=detect_url,
        username=username,
        password=password,
        portal_api=portal_api,
        detect_url_v6=detect_url_v6,
        use_proxy=use_proxy,
        max_captcha_retry=max_captcha_retry,
    )


# ==================== 链路探测 / 外网探针 / 认证 / 核验 ====================
# 平台差异只允许出现在这一段: 本机出口 IP 探测、外网探针 (含 IPv6 补测)。
# 判活一律走 nau_core.is_online, 认证一律走 nau_auth.login。

def detect_local_ip(portal_ip):
    """UDP connect 探测到门户的本机出口 IP (不发包); 无路由返回 None。
    委托 nau_core.local_ip_for, 与 Windows 守护共用同一套实现。"""
    if nau_core is None:
        log("ERROR", f"nau_core 不可用, 无法探测本机出口 IP: {CORE_IMPORT_ERROR}")
        return None
    try:
        local_ip = nau_core.local_ip_for(portal_ip)
    except Exception as e:  # 任何异常都按"无链路"处理, 绝不能打断守护
        log("WARN", f"获取本机出口 IP 失败: {e}")
        return None
    if not local_ip:
        log("WARN", "获取本机出口 IP 失败 (wlan 未连上或无到门户的路由)")
        return None
    return local_ip


def _ipv6_opener():
    """构造强制 IPv6 的 opener: getaddrinfo 限定 AF_INET6, 不依赖解析器排序。
    仅支持 http:// 探针 (与 detect_url 默认一致); https 探针走系统默认解析。"""
    class _V6HTTPConnection(http.client.HTTPConnection):
        def connect(self):
            # 无 AAAA 时 getaddrinfo 抛 gaierror (OSError 子类), 外层已捕获
            family, socktype, proto, _canon, sockaddr = socket.getaddrinfo(
                self.host, self.port or 80, socket.AF_INET6, socket.SOCK_STREAM)[0]
            sock = socket.socket(family, socktype, proto)
            sock.settimeout(self.timeout)
            sock.connect(sockaddr)
            self.sock = sock

    class _V6HTTPHandler(urllib.request.HTTPHandler):
        def http_open(self, req):
            return self.do_open(_V6HTTPConnection, req)

    return urllib.request.build_opener(urllib.request.ProxyHandler({}), _V6HTTPHandler())


def probe_internet(detect_url, portal_ip, *, timeout=PROBE_TIMEOUT,
                   detect_url_v6="", source_ip=None):
    """外网连通探测 (带重定向拦截): 204=通; 200 且正文无门户特征=通; 302/超时=不通。
    v4 优先; v4 失败且配置了 v6 探针时补测一次 IPv6。
    2026-11-19 实测 v4 上游 12%~14% 丢包而 v6 0 丢包, 单测 v4 会把
    路径劣化误判成掉线, 触发多余的门户登录。

    返回 (ok, reason)。探针失败只是"疑似掉线", 调用方必须再用 online_list 复核。
    """
    def _once(url, force_v6):
        try:
            if force_v6:
                req = urllib.request.Request(url, headers={"User-Agent": "NAU-AutoLogin/2.0"})
                with _ipv6_opener().open(req, timeout=timeout) as resp:
                    status = resp.getcode()
                    body = resp.read().decode("utf-8", errors="replace")
                    final_url = resp.geturl()
            elif nau_core is not None:
                status, body, final_url = nau_core.http_get(
                    url, source_ip=source_ip, timeout=timeout)
            else:
                return False, f"nau_core 不可用, 无法探测: {CORE_IMPORT_ERROR}"
        except urllib.error.HTTPError as e:
            return False, f"HTTP {e.code} (302 劫持到门户?)"
        except _TRANSPORT_ERRORS as e:
            # 覆盖 nau_core.TransportError (核心层的统一网络失败异常) 与内置 urllib/socket 异常
            return False, f"探测不可达: {e}"
        if status == 204:
            return True, "probe 204 OK"
        # 正文与跳转终址都参与判定: 门户劫持既可能表现为 302, 也可能落到 200 的登录页
        haystack = f"{body} {final_url or ''}".lower()
        if status == 200 and portal_ip not in haystack and "portal" not in haystack:
            return True, "probe 200 OK"
        return False, f"captive portal 页面特征 (HTTP {status})"

    ok, reason = _once(detect_url, False)
    if ok or not detect_url_v6:
        return ok, reason
    ok6, reason6 = _once(detect_url_v6, True)
    if ok6:
        return True, f"IPv4 不通 [{reason}] / IPv6 正常 [{reason6}]"
    return False, f"{reason}; IPv6 亦不通 [{reason6}]"


def build_auth_config(settings, portal_ip=None):
    """把 Settings 组装成 nau_auth.AuthConfig。
    portal_ip 显式传入时以传入值为准 (守护按实际出口 IP 认证)。"""
    if nau_auth is None:
        raise RuntimeError(f"nau_auth 不可用: {AUTH_IMPORT_ERROR}")
    return nau_auth.AuthConfig(
        username=settings.username,
        password=settings.password,
        portal_ip=portal_ip or settings.portal_ip,
        ac_ip=DEFAULT_AC_IP,
        ac_name=DEFAULT_AC_NAME,
        max_captcha_retry=settings.max_captcha_retry,
        use_proxy=settings.use_proxy,
    )


def portal_login(settings, local_ip):
    """门户登录唯一入口: 进程内调用 nau_auth.login(cfg, source_ip=local_ip)。

    source_ip 必须传 local_ip: 认证要在本机这个 IP 上完成 (门户按来源 IP 关联会话)。
    返回 (ok, msg, already_online)。任何异常一律转成 (False, 原因, False), 不外抛。
    """
    if nau_auth is None:
        return False, f"CAS 认证模块不可用 (缺 nau_auth 或第三方依赖): {AUTH_IMPORT_ERROR}", False
    if not local_ip:
        return False, "未取得本机源 IP, 无法定向认证", False
    try:
        cfg = build_auth_config(settings)
    except Exception as e:
        return False, f"构建认证配置失败: {e}", False
    try:
        result = nau_auth.login(cfg, source_ip=local_ip)
    except Exception as e:  # nau_auth.login 自身已兜底, 这里再兜一层保证守护存活
        return False, f"CAS 认证调用异常: {e}", False

    ok = bool(getattr(result, "ok", False))
    msg = str(getattr(result, "msg", "") or "")
    detail = getattr(result, "detail", {}) or {}
    verified = detail.get("verified")
    verify_reason = detail.get("verify_reason", "")
    attempts = detail.get("attempts") or []

    if ok:
        # already = 一次验证码都没提交就拿票且门户已确认在线 => 本来就在线, 不是本轮登录的功劳
        already = verified is True and not attempts
        if verified is True:
            return True, f"{msg}; 门户 online_list 已确认在线", already
        if verified is False:
            return True, f"{msg}; CAS 已取票但门户判活仍为离线 ({verify_reason})", False
        return True, f"{msg}; 门户判活未确认 ({verify_reason or '查询失败'})", False

    last_reason = ""
    if attempts:
        last_reason = str(attempts[-1].get("reason", ""))
    suffix = f"; 末次原因: {last_reason}" if last_reason else ""
    return False, f"{msg}{suffix}", False


def verify_portal_session(settings, local_ip):
    """核验本机在门户侧的真实状态: 基于 nau_core.is_online (online_list), 不读静态页标记。
    仅用于输出诊断信息; 任何异常只写进返回值, 不外抛。"""
    if nau_core is None:
        return f"在线核验跳过: nau_core 不可用 ({CORE_IMPORT_ERROR})"
    try:
        online, row, reason = nau_core.is_online(
            local_ip, api_base=settings.portal_api, source_ip=local_ip)
    except Exception as e:
        return f"在线核验查询失败 (不影响登录结果): {e}"
    if online:
        sid = (row or {}).get("online_session", "?")
        return f"门户 online_list 已确认本机在线: ip={local_ip} session={sid} ({reason})"
    return f"门户 online_list 暂未出现 {local_ip} (可能有同步延迟, 以下一周期为准): {reason}"


def probe_internet_reason(settings, local_ip):
    """按 Settings 发起一次外网探针, 返回 (ok, reason)。"""
    return probe_internet(settings.detect_url, settings.portal_ip,
                          detect_url_v6=settings.detect_url_v6, source_ip=local_ip)


# ==================== 守护主循环 ====================

def run_cycle(settings):
    """单轮保活: 链路探测 -> 外网探针 -> 门户复核 -> (确认掉线才) 登录。

    关键顺序 (需求 8): 探针失败**不等于**掉线。探针被上游丢包打偏时,
    若直接登录会在门户侧制造一次无意义的重认证, 甚至把正常会话踢掉。
    因此探针失败后必须先用 online_list 复核, 确认不在线才登录。
    复核过程中若查询本身失败 (TransportError), 同样按"未确认在线"处理,
    但仍会走登录流程, 因为此时外网探针已经明确不通。

    返回 CycleResult。
    """
    local_ip = detect_local_ip(settings.portal_ip)
    if local_ip is None:
        return CycleResult.NO_LINK

    ok, reason = probe_internet_reason(settings, local_ip)
    if ok:
        return CycleResult.ONLINE

    # 探针失败: 先用 online_list 复核, 避免把上游劣化误判成掉线
    portal_online = False
    if nau_core is None:
        log("WARN", f"外网探测失败 [{reason}] (ip={local_ip}), 且 nau_core 不可用, 无法复核门户状态")
    else:
        try:
            portal_online, _row, check_reason = nau_core.is_online(
                local_ip, api_base=settings.portal_api, source_ip=local_ip)
        except Exception as e:
            # 复核失败不等价于掉线; 记录后继续走登录分支 (外网确实不通)
            log("WARN", f"门户复核查询失败 [{e}], 按疑似掉线处理")
            portal_online = False
        else:
            if portal_online:
                log("INFO", f"探针失败但门户仍在线 ({check_reason}); "
                            f"判为上游劣化, 本轮不登录 (ip={local_ip})")
                return CycleResult.ONLINE

    log("WARN", f"外网探测失败 [{reason}] (ip={local_ip}), 门户确认不在线, 尝试门户登录...")
    login_ok, login_msg, already = portal_login(settings, local_ip)
    if not login_ok:
        log("ERROR", f"门户登录失败: {login_msg}")
        return CycleResult.LOGIN_FAIL
    if already:
        log("INFO", f"门户判定已在线, 跳过登录: {login_msg}")
        return CycleResult.ALREADY_ONLINE
    log("INFO", f"门户登录成功: {login_msg}")
    log("INFO", verify_portal_session(settings, local_ip))
    return CycleResult.LOGIN_OK


def run_daemon(settings):
    """守护循环: 正常按 check_interval 保活; 登录失败指数退避 (上限 300s);
    无链路 (wlan 未关联) 以 5s 快速重查。"""
    interval = settings.check_interval
    backoff = interval
    cycles = 0
    log("INFO", "=" * 52)
    log("INFO", f"NAU-AutoLogin keepalive started (Linux) portal={settings.portal_ip} user={settings.username}")
    log("INFO", f"probe={settings.detect_url} probe_v6={settings.detect_url_v6} interval={interval}s")
    log("INFO", f"auth=CAS OAuth (nau_auth) use_proxy={settings.use_proxy} "
                f"max_captcha_retry={settings.max_captcha_retry}")
    if nau_core is None:
        log("ERROR", f"nau_core 不可用, 判活与链路探测将全部失败: {CORE_IMPORT_ERROR}")
    if nau_auth is None:
        log("ERROR", f"nau_auth 不可用, 自动登录将不可用: {AUTH_IMPORT_ERROR}")
    log("INFO", "=" * 52)
    while True:
        result = None
        try:
            result = run_cycle(settings)
        except Exception as exc:  # 顶层兜底: 守护进程须存活, Restart=always 是最后防线
            log("ERROR", f"保活周期异常: {exc!r}")
        if result is CycleResult.ONLINE:
            backoff = interval
            cycles += 1
            if cycles % HEARTBEAT_EVERY == 1:
                log("INFO", f"外网连通, 保活中 (第 {cycles} 周期)")
        elif result in (CycleResult.LOGIN_OK, CycleResult.ALREADY_ONLINE):
            backoff = interval
            cycles = 0
        elif result is CycleResult.NO_LINK:
            backoff = MIN_CHECK_INTERVAL  # wlan 未就绪, 快速轮询等待关联
            log("WARN", f"无到门户的路由, {backoff}s 后重查链路")
        else:  # LOGIN_FAIL / 未知异常: 指数退避
            backoff = min(max(backoff, interval) * 2, MAX_BACKOFF_SECONDS)
            log("WARN", f"{backoff}s 后重试")
        time.sleep(backoff)


def main(argv=None):
    """入口: --once 单轮运行 (健康检查/手动测试), 默认守护常驻"""
    parser = argparse.ArgumentParser(description="NAU campus portal keepalive daemon (Linux)")
    parser.add_argument("--once", action="store_true",
                        help="run a single keepalive cycle then exit (install.sh health check)")
    parser.add_argument("--config", type=Path, default=None,
                        help="config.ini 路径 (默认: 脚本目录或 ~/.nau-autologin/config.ini)")
    args = parser.parse_args(argv)
    try:
        settings = load_settings(args.config)
    except MissingCredentialError as e:
        log("ERROR", str(e))
        return 2
    if args.once:
        try:
            result = run_cycle(settings)
        except Exception as exc:  # 单轮模式不允许抛栈: install.sh 只看退出码与日志
            log("ERROR", f"单轮检测异常: {exc!r}")
            return 1
        if result is CycleResult.ONLINE:
            log("INFO", "单轮检测通过: 外网连通, 无需登录")
        elif result is CycleResult.NO_LINK:
            log("ERROR", "单轮检测未通过: 无到门户的路由 (wlan 未关联?)")
        # LOGIN_OK / ALREADY_ONLINE / LOGIN_FAIL 已在 run_cycle 内输出结论
        ok_results = (CycleResult.ONLINE, CycleResult.LOGIN_OK, CycleResult.ALREADY_ONLINE)
        return 0 if result in ok_results else 1
    run_daemon(settings)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
