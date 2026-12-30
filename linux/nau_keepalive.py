#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
南京审计大学校园网门户保活守护 (Linux, 单/双通道)
Project: NAU-AutoLogin
Location: linux/nau_keepalive.py

场景: 树莓派 dc-pi 等设备，可运行单无线链路，也可配置有线/无线双通道故障转移；
双通道模式联动默认路由 metric，并支持登录前错峰复核。AP 优选与 Win32 单实例
互斥体为 Windows 专属，此处不涉及；单实例由 systemd 保证。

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
import ipaddress
import random
import re
import socket
import struct
import subprocess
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


def _inject_vendor_paths(base_dirs=None, sys_path=None):
    """前置注入两种布局下的 vendor；保留显式 PYTHONPATH 且不重复插入。"""
    paths = sys.path if sys_path is None else sys_path
    injected = []
    for base_dir in (base_dirs or [_HERE.parent, _HERE]):
        vendor = Path(base_dir) / "vendor"
        value = str(vendor)
        if vendor.is_dir() and value not in paths:
            paths.insert(0, value)
            injected.append(value)
    return injected


_inject_vendor_paths()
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

DEFAULT_DETECT_URL: Final = getattr(
    nau_core, "DEFAULT_DETECT_URL", "http://connect.rom.miui.com/generate_204")
DEFAULT_DETECT_URLS: Final = tuple(getattr(
    nau_core, "DEFAULT_DETECT_URLS",
    ("http://connect.rom.miui.com/generate_204", "http://cp.cloudflare.com/generate_204")))
# 2026-11-19 实测: IPv4 上游出现 12%~14% 丢包、200ms+ RTT, 而 IPv6 0 丢包 16ms。
# v4 探针失败时补测 v6, 避免把"v4 路径劣化"误判成"断网"从而触发多余登录。
DEFAULT_DETECT_URL_V6: Final = "http://cp.cloudflare.com/generate_204"
DEFAULT_PROBE_FAIL_THRESHOLD: Final = 3
DEFAULT_LOGIN_WINDOW_SECONDS: Final = 600
DEFAULT_MAX_LOGINS_PER_WINDOW: Final = 4
DEFAULT_MAX_SWITCHES_PER_WINDOW: Final = 2
DEFAULT_CIRCUIT_OPEN_SECONDS: Final = 600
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
    DEGRADED = "degraded"        # 连续探测失败尚未达到防抖阈值, 暂不触发认证
    CIRCUIT_OPEN = "circuit_open"  # 熔断冷却中, 停止自动重认证与切网


@dataclass(frozen=True, **_DATACLASS_SLOTS)
class LoginOutcome:
    """CAS 登录结果与门户复核结论；verified=None 表示未能确认。"""
    ok: bool = False
    message: str = ""
    skipped: bool = False
    verified: object = None
    verify_reason: str = ""


@dataclass(frozen=True, **_DATACLASS_SLOTS)
class FailoverSettings:
    """双通道策略；enabled=False 时完整退回原有单通道逻辑。"""
    enabled: bool = False
    primary_iface: str = ""
    backup_iface: str = ""
    check_interval: int = DEFAULT_CHECK_INTERVAL
    fail_threshold: int = 2
    link_fail_threshold: int = 2
    auth_fail_threshold: int = 2
    probe_fail_threshold: int = DEFAULT_PROBE_FAIL_THRESHOLD
    wired_stable_cycles: int = 2
    auto_failback: bool = True
    cooldown_seconds: int = 120
    max_cooldown_seconds: int = 600
    ban_cooldown_seconds: int = 900
    max_ban_cooldown_seconds: int = 3600
    login_window_seconds: int = DEFAULT_LOGIN_WINDOW_SECONDS
    max_logins_per_window: int = DEFAULT_MAX_LOGINS_PER_WINDOW
    max_switches_per_window: int = DEFAULT_MAX_SWITCHES_PER_WINDOW
    circuit_open_seconds: int = DEFAULT_CIRCUIT_OPEN_SECONDS
    manage_route_metric: bool = True
    primary_route_metric: int = 100
    backup_route_metric: int = 600
    degraded_route_metric: int = 700
    login_jitter_seconds: float = 0.0
    release_backup_session_on_failback: bool = True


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
    iface: str = ""
    # 需求 1: 默认关闭代理 (本机 Clash 监听 127.0.0.1:7890, 内网门户不应走代理)
    use_proxy: bool = False
    # 需求 2: 验证码重试上限 (每次重试都重取 execution/salt, 见 nau_auth)
    max_captcha_retry: int = 15
    failover: FailoverSettings = FailoverSettings()
    detect_urls: tuple = ()
    probe_fail_threshold: int = DEFAULT_PROBE_FAIL_THRESHOLD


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
    """加载 .env: 显式配置目录 -> systemd 目录 -> 脚本目录 -> 安全 HOME, 首个命中即止;
    已存在的环境变量优先, 不覆盖 (与 Windows 版一致)。"""
    candidates = _env_candidates()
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


def _home_config_dir():
    """DynamicUser/ProtectHome 下 Path.home 可能抛 RuntimeError，必须安全降级。"""
    try:
        return Path.home() / ".nau-autologin"
    except (RuntimeError, OSError):
        return None


def _configured_dirs(keys):
    dirs = []
    for key in keys:
        value = os.environ.get(key, "").strip()
        if value:
            path = Path(value)
            if path not in dirs:
                dirs.append(path)
    return dirs


def _config_candidates(filename):
    home = _home_config_dir()
    paths = _configured_dirs(("NAU_CONFIG_DIR", "CONFIGURATION_DIRECTORY"))
    paths += [_HERE, _HERE.parent]
    if home is not None:
        paths.append(home)
    candidates = []
    for directory in paths:
        path = directory / filename
        if path not in candidates:
            candidates.append(path)
    return candidates


def _env_candidates():
    home = _home_config_dir()
    paths = _configured_dirs(("NAU_CONFIG_DIR", "CONFIGURATION_DIRECTORY",
                              "CREDENTIALS_DIRECTORY"))
    paths += [_HERE, _HERE.parent]
    if home is not None:
        paths.append(home)
    candidates = []
    for directory in paths:
        path = directory / ".env"
        if path not in candidates:
            candidates.append(path)
    return candidates


def _parse_detect_urls(raw_urls=None, legacy_url=""):
    """解析多点探针 URL 列表；优先委托 nau_core.parse_detect_urls。"""
    parser = getattr(nau_core, "parse_detect_urls", None)
    if parser is not None:
        return parser(raw_urls, legacy_url=legacy_url, default_urls=DEFAULT_DETECT_URLS)
    candidates = []
    if isinstance(raw_urls, (list, tuple, set)):
        items = raw_urls
    elif raw_urls is not None:
        items = [raw_urls]
    else:
        items = []
    for item in items:
        for part in re.split(r"[,;\r\n]+", str(item or "")):
            cleaned = part.strip()
            if cleaned and cleaned not in candidates:
                candidates.append(cleaned)
    if candidates:
        return tuple(candidates)
    single = str(legacy_url or "").strip()
    if single:
        return (single,)
    return DEFAULT_DETECT_URLS


def load_settings(config_path=None):
    """config.ini ([portal] + [cas]) + 环境变量 -> Settings; 缺凭据抛 MissingCredentialError。

    环境变量 NAU_PORTAL_IP / NAU_DETECT_URLS / NAU_DETECT_URL / NAU_DETECT_URL_V6 / NAU_USE_PROXY
    可覆盖配置, 便于 install.sh 与临时排障时不改配置文件。
    """
    load_env()
    cfg = configparser.ConfigParser()
    # 兼容 str 传入 (手动调用/单元测试), 内部统一用 Path
    if config_path is not None and not isinstance(config_path, Path):
        config_path = Path(config_path)
    paths = [config_path] if config_path else _config_candidates("config.ini")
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
    raw_detect_urls = (os.environ.get("NAU_DETECT_URLS", "").strip()
                       or cfg.get("portal", "detect_urls", fallback="").strip())
    explicit_detect_url = (os.environ.get("NAU_DETECT_URL", "").strip()
                           or cfg.get("portal", "detect_url", fallback="").strip())
    detect_urls = _parse_detect_urls(raw_detect_urls, legacy_url=explicit_detect_url)
    detect_url = detect_urls[0]
    detect_url_v6 = (os.environ.get("NAU_DETECT_URL_V6", "").strip()
                     or cfg.get("portal", "detect_url_v6", fallback="").strip()
                     or DEFAULT_DETECT_URL_V6)
    iface = (os.environ.get("NAU_IFACE", "").strip()
             or cfg.get("portal", "iface", fallback="").strip())
    interval = cfg.getint("portal", "check_interval", fallback=DEFAULT_CHECK_INTERVAL)

    raw_probe_fail = (os.environ.get("NAU_FAILOVER_PROBE_FAIL_THRESHOLD", "").strip()
                      or os.environ.get("NAU_PROBE_FAIL_THRESHOLD", "").strip()
                      or cfg.get("failover", "probe_fail_threshold", fallback="").strip()
                      or cfg.get("portal", "probe_fail_threshold", fallback="").strip())
    try:
        probe_fail_threshold = max(1, int(raw_probe_fail)) if raw_probe_fail else DEFAULT_PROBE_FAIL_THRESHOLD
    except (TypeError, ValueError):
        log("WARN", f"probe_fail_threshold 非法值 {raw_probe_fail!r}，回退默认值 {DEFAULT_PROBE_FAIL_THRESHOLD}")
        probe_fail_threshold = DEFAULT_PROBE_FAIL_THRESHOLD

    # NAU_USE_PROXY 环境变量优先, 否则读 [cas] use_proxy (需求 1)
    use_proxy = _parse_bool(
        os.environ.get("NAU_USE_PROXY", ""),
        cfg.getboolean("cas", "use_proxy", fallback=False))
    max_captcha_retry = cfg.getint("cas", "max_captcha_retry", fallback=15)
    if max_captcha_retry < 1:
        max_captcha_retry = 15

    failover = _load_failover_settings(
        cfg, iface, use_proxy, max(MIN_CHECK_INTERVAL, interval),
        default_probe_fail_threshold=probe_fail_threshold)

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
        iface=iface,
        use_proxy=use_proxy,
        max_captcha_retry=max_captcha_retry,
        failover=failover,
        detect_urls=detect_urls,
        probe_fail_threshold=failover.probe_fail_threshold,
    )


def _load_failover_settings(cfg, iface, use_proxy, check_interval,
                            default_probe_fail_threshold=DEFAULT_PROBE_FAIL_THRESHOLD):
    """解析可选 [failover] 与环境变量；非法配置安全关闭双通道。"""
    invalid = []

    def raw(key, default=""):
        return os.environ.get("NAU_FAILOVER_" + key.upper(), "").strip() or \
            cfg.get("failover", key, fallback=default).strip()

    def number(key, default, minimum=1):
        value = raw(key, str(default))
        try:
            parsed = int(value)
        except (TypeError, ValueError):
            invalid.append(key)
            log("WARN", f"failover.{key} 非法值 {value!r}，双通道安全关闭")
            return default
        return max(minimum, parsed)

    def seconds(key, default):
        value = raw(key, str(default))
        try:
            return max(0.0, float(value))
        except (TypeError, ValueError):
            invalid.append(key)
            log("WARN", f"failover.{key} 非法值 {value!r}，双通道安全关闭")
            return default

    enabled = _parse_bool(raw("enabled", "false"))
    primary = raw("primary_iface", "") or iface
    backup = raw("backup_iface", "")
    settings = FailoverSettings(
        enabled=enabled,
        primary_iface=primary,
        backup_iface=backup,
        check_interval=number("check_interval", check_interval, MIN_CHECK_INTERVAL),
        fail_threshold=number("fail_threshold", 2),
        link_fail_threshold=number("link_fail_threshold", 2),
        auth_fail_threshold=number("auth_fail_threshold", 2),
        probe_fail_threshold=number("probe_fail_threshold", default_probe_fail_threshold),
        wired_stable_cycles=number("wired_stable_cycles", 2),
        auto_failback=_parse_bool(raw("auto_failback", "true"), True),
        cooldown_seconds=number("cooldown_seconds", 120),
        max_cooldown_seconds=max(number("cooldown_seconds", 120),
                                 number("max_cooldown_seconds", 600)),
        ban_cooldown_seconds=number("ban_cooldown_seconds", 900),
        max_ban_cooldown_seconds=max(number("ban_cooldown_seconds", 900),
                                     number("max_ban_cooldown_seconds", 3600)),
        login_window_seconds=number("login_window_seconds", DEFAULT_LOGIN_WINDOW_SECONDS),
        max_logins_per_window=number("max_logins_per_window", DEFAULT_MAX_LOGINS_PER_WINDOW),
        max_switches_per_window=number("max_switches_per_window", DEFAULT_MAX_SWITCHES_PER_WINDOW),
        circuit_open_seconds=number("circuit_open_seconds", DEFAULT_CIRCUIT_OPEN_SECONDS),
        manage_route_metric=_parse_bool(raw("manage_route_metric", "true"), True),
        primary_route_metric=number("primary_route_metric", 100),
        backup_route_metric=number("backup_route_metric", 600),
        degraded_route_metric=number("degraded_route_metric", 700),
        login_jitter_seconds=seconds("login_jitter_seconds", 0),
        release_backup_session_on_failback=_parse_bool(
            raw("release_backup_session_on_failback", "true"), True),
    )
    for key in ("disconnect_wlan_when_wired_healthy", "allow_override_other_ssid"):
        if cfg.has_option("failover", key):
            log("WARN", f"[failover] {key} 是 Windows 特有配置，Linux 已忽略")
    reason = ""
    if not cfg.has_section("failover"):
        reason = "[failover] 缺失"
    elif not settings.enabled:
        reason = "enabled=false"
    elif not primary or not backup:
        reason = "primary_iface/backup_iface 缺失 (主通道可继承 NAU_IFACE)"
    elif primary == backup:
        reason = "primary_iface 与 backup_iface 相同"
    elif use_proxy:
        reason = "use_proxy=true，双通道禁止经代理绑定源 IP"
    elif invalid:
        reason = "存在非法配置: " + ", ".join(invalid)
    if reason:
        if enabled or use_proxy:
            level = "ERROR" if use_proxy else "WARN"
            log(level, f"双通道安全回退到单通道: {reason}")
        return FailoverSettings(
            enabled=False, primary_iface=primary, backup_iface=backup,
            check_interval=settings.check_interval,
            probe_fail_threshold=settings.probe_fail_threshold,
            login_window_seconds=settings.login_window_seconds,
            max_logins_per_window=settings.max_logins_per_window,
            max_switches_per_window=settings.max_switches_per_window,
            circuit_open_seconds=settings.circuit_open_seconds,
            login_jitter_seconds=settings.login_jitter_seconds)
    log("INFO", f"双通道已启用: primary={primary} backup={backup}")
    return settings


# ==================== 链路探测 / 外网探针 / 认证 / 核验 ====================
# 平台差异只允许出现在这一段: 本机出口 IP 探测、外网探针 (含 IPv6 补测)。
# 判活一律走 nau_core.is_online, 认证一律走 nau_auth.login。

_AUTH_DEPENDENCIES = (
    "requests", "Crypto.Cipher.AES", "PIL.Image", "ddddocr", "onnxruntime", "cv2")


def check_auth_dependencies(import_fn=None):
    """逐项检查真实认证依赖，返回 (模块名, 是否可用, 原因) 列表。"""
    importer = import_fn or __import__
    status = []
    for name in _AUTH_DEPENDENCIES:
        try:
            importer(name)
        except Exception as exc:
            status.append((name, False, "%s: %s" % (type(exc).__name__, exc)))
        else:
            status.append((name, True, ""))
    return status


def report_auth_dependencies(status=None):
    """输出启动依赖摘要；返回是否全部可用，不阻断纯标准库模块导入。"""
    status = check_auth_dependencies() if status is None else status
    for name, ok, reason in status:
        if ok:
            log("INFO", "认证依赖就绪: %s" % name)
        else:
            log("ERROR", "认证依赖缺失: %s (%s)" % (name, reason))
    missing = [name for name, ok, _reason in status if not ok]
    if missing:
        log("WARN", "认证依赖不完整，自动登录不可用: %s；请执行 --check-deps 或补装 requirements.txt"
            % ", ".join(missing))
        return False
    log("INFO", "认证依赖自检通过: %s" % ", ".join(_AUTH_DEPENDENCIES))
    return True

_VIRTUAL_IP_NETS: Final = (
    ipaddress.ip_network("198.18.0.0/15"),   # RFC 2544 / Clash·Mihomo TUN & Fake-IP
    ipaddress.ip_network("100.64.0.0/10"),   # RFC 6598 CGNAT / Tailscale
    ipaddress.ip_network("127.0.0.0/8"),     # Loopback
    ipaddress.ip_network("169.254.0.0/16"),  # Link-local
)
_VIRTUAL_IFACE_PREFIXES: Final = (
    "lo", "tun", "tap", "utun", "wg", "tailscale", "meta", "mihomo", "clash",
    "docker", "br-", "veth", "virbr", "zt", "ham",
)


def _is_virtual_ip(ip_str):
    """判断 IPv4 是否属于 TUN/Fake-IP/Tailscale/回环等虚拟地址。"""
    if not ip_str:
        return True
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    return any(addr in net for net in _VIRTUAL_IP_NETS)


def _iface_ipv4(iface):
    """Linux 下纯标准库通过 ioctl(SIOCGIFADDR) 读取指定网卡的 IPv4 地址。"""
    if not iface:
        return None
    try:
        import fcntl
    except ImportError:
        return None
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        ifreq = struct.pack("256s", iface.encode("utf-8")[:15])
        res = fcntl.ioctl(sock.fileno(), 0x8915, ifreq)  # SIOCGIFADDR
        return socket.inet_ntoa(res[20:24])
    except OSError:
        return None
    finally:
        sock.close()


def _find_physical_ipv4():
    """扫描 /sys/class/net 物理网卡，避开 TUN/VPN 虚拟网卡并优先返回校园网 IP。"""
    net_dir = Path("/sys/class/net")
    if not net_dir.is_dir():
        return None
    candidates = []
    for entry in sorted(net_dir.iterdir()):
        name = entry.name
        lower = name.lower()
        if any(lower == p or lower.startswith(p) for p in _VIRTUAL_IFACE_PREFIXES):
            continue
        # 跳过虚拟设备（/sys/class/net/<iface>/device 不存在通常为虚拟网卡）
        if not (entry / "device").exists():
            continue
        ip = _iface_ipv4(name)
        if not ip or _is_virtual_ip(ip):
            continue
        # 优先级：有线优先于无线，再在同类型内优先 10.x 校园网段。
        prio = (
            0 if lower.startswith(("eth", "enp", "eno", "ens"))
            else (1 if lower.startswith(("wlan", "wlp")) else 2),
            0 if ip.startswith("10.") else 1,
        )
        candidates.append((prio, name, ip))
    if not candidates:
        return None
    candidates.sort(key=lambda item: item[0])
    return candidates[0][2]


def detect_local_ip(portal_ip, iface=""):
    """探测到门户的真实本机出口 IP；自动避开 TUN/VPN (如 198.18.0.1 / 100.64.x.x)。"""
    if iface:
        ip = _iface_ipv4(iface)
        if ip and not _is_virtual_ip(ip):
            return ip
        log("WARN", f"指定网卡 {iface} 未获取到有效物理 IPv4 (ip={ip or '无'})")
        return None

    local_ip = None
    if nau_core is None:
        log("WARN", f"nau_core 不可用 ({CORE_IMPORT_ERROR})，尝试直接读取物理网卡 IP")
    else:
        try:
            local_ip = nau_core.local_ip_for(portal_ip)
        except Exception as e:  # 任何异常都按"无链路"处理, 绝不能打断守护
            log("WARN", f"获取本机出口 IP 失败: {e}")

    if local_ip and not _is_virtual_ip(local_ip):
        return local_ip

    phys_ip = _find_physical_ipv4()
    if phys_ip:
        if local_ip:
            log("WARN", f"路由出口 {local_ip} 属虚拟/TUN 地址，已自动回落物理网卡 IP {phys_ip}")
        return phys_ip

    if local_ip:
        log("WARN", f"路由出口 {local_ip} 属虚拟/TUN 地址且未找到可用物理网卡 IP")
    else:
        log("WARN", "获取本机出口 IP 失败 (wlan 未连上或无到门户的路由)")
    return None


def _ipv6_opener(source_ipv6=""):
    """构造强制 IPv6 的 opener，可显式绑定同网卡全局 IPv6 源地址。
    仅支持 http:// 探针 (与 detect_url 默认一致); https 探针走系统默认解析。"""
    class _V6HTTPConnection(http.client.HTTPConnection):
        def connect(self):
            # 无 AAAA 时 getaddrinfo 抛 gaierror (OSError 子类), 外层已捕获
            family, socktype, proto, _canon, sockaddr = socket.getaddrinfo(
                self.host, self.port or 80, socket.AF_INET6, socket.SOCK_STREAM)[0]
            sock = socket.socket(family, socktype, proto)
            try:
                sock.settimeout(self.timeout)
                if source_ipv6:
                    sock.bind((source_ipv6, 0))
                sock.connect(sockaddr)
            except BaseException:
                sock.close()
                raise
            self.sock = sock

    class _V6HTTPHandler(urllib.request.HTTPHandler):
        def http_open(self, req):
            return self.do_open(_V6HTTPConnection, req)

    return urllib.request.build_opener(urllib.request.ProxyHandler({}), _V6HTTPHandler())


def probe_internet(detect_url, portal_ip, *, timeout=PROBE_TIMEOUT,
                   detect_url_v6="", detect_urls=None, source_ip=None,
                   source_ipv6="", strict_source=False):
    """多点外网连通探测 (强制 ProxyHandler({}) 直连 + 可绑源 IP):
    204=通; 200 且正文/终址无门户特征=通; 302/超时=不通。

    交叉核验策略:
      - 逐个探测独立 IPv4 端点 (detect_urls 或 detect_url), 任一成功即判定外网连通,
        避免单个外部目标抖动导致误重登;
      - 所有独立 IPv4 端点均失败且配置了 detect_url_v6 时补测一次 IPv6
        (2026-11-19 实测 v4 上游丢包而 v6 正常);
      - 全部端点均失败才判定本轮探测失败, 返回包含各端点失败原因的摘要。

    返回 (ok, reason)。探针失败只是"疑似掉线", 调用方必须再用 online_list 复核。
    """
    def _once(url, force_v6, ipv6_source=""):
        try:
            if force_v6:
                req = urllib.request.Request(url, headers={"User-Agent": "NAU-AutoLogin/2.0"})
                with _ipv6_opener(source_ipv6=ipv6_source).open(req, timeout=timeout) as resp:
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

    if detect_urls is not None:
        urls = _parse_detect_urls(detect_urls, legacy_url=detect_url)
    elif str(detect_url or "").strip():
        urls = (str(detect_url).strip(),)
    else:
        urls = DEFAULT_DETECT_URLS

    failures = []
    for url in urls:
        ok, reason = _once(url, False)
        if ok:
            if failures:
                return True, f"{reason} ({url}); 前序端点失败: {'; '.join(failures)}"
            return True, reason if len(urls) == 1 else f"{reason} ({url})"
        failures.append(f"{url}: {reason}" if len(urls) > 1 else reason)

    v4_summary = "; ".join(failures)
    if not detect_url_v6:
        return False, v4_summary
    if strict_source:
        if not source_ipv6:
            if nau_core is None:
                return False, f"{v4_summary}; 严格源模式跳过 IPv6 补测 (nau_core 不可用)"
            try:
                source_ipv6 = nau_core.local_ipv6_for(source_ip) or ""
            except Exception as exc:
                source_ipv6 = ""
                log("WARN", f"查询源 IPv4 {source_ip} 的同网卡 IPv6 失败: {exc}")
        if not source_ipv6:
            return False, f"{v4_summary}; 严格源模式跳过 IPv6 补测 (源 {source_ip} 无同网卡 IPv6)"
    ok6, reason6 = _once(detect_url_v6, True, source_ipv6)
    if ok6:
        return True, f"IPv4 不通 [{v4_summary}] / IPv6 正常 [{reason6}]"
    return False, f"{v4_summary}; IPv6 亦不通 [{reason6}]"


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


def portal_login_ex(settings, local_ip, *, sleep_fn=None):
    """结构化登录入口；所有认证与配置异常均转为 LoginOutcome。"""
    def failed(message):
        return LoginOutcome(ok=False, message=message)

    if nau_auth is None:
        return failed(f"CAS 认证模块不可用 (缺 nau_auth 或第三方依赖): {AUTH_IMPORT_ERROR}")
    if not local_ip:
        return failed("未取得本机源 IP, 无法定向认证")
    try:
        cfg = build_auth_config(settings)
    except Exception as e:
        return failed(f"构建认证配置失败: {e}")
    try:
        result = nau_auth.login(cfg, source_ip=local_ip)
    except Exception as e:
        return failed(f"CAS 认证调用异常: {e}")

    ok = bool(getattr(result, "ok", False))
    msg = str(getattr(result, "msg", "") or "")
    detail = getattr(result, "detail", {}) or {}
    verified = detail.get("verified")
    verify_reason = str(detail.get("verify_reason", "") or "")
    attempts = detail.get("attempts") or []
    if ok:
        if verified is not True:
            (sleep_fn or time.sleep)(1.5)
            verify_reason = ""
            try:
                probe_ok, probe_reason = probe_internet_reason(
                    settings, local_ip, strict_source=True)
                if probe_ok:
                    verified = True
                    verify_reason = f"延迟绑源外网复核通过 ({probe_reason})"
                else:
                    verify_reason = f"延迟绑源外网复核未通过 ({probe_reason})"
            except Exception as exc:
                verify_reason = f"延迟绑源外网复核异常 ({exc})"
            if verified is not True and nau_core is not None:
                try:
                    portal_ok, _row, portal_reason = nau_core.is_online(
                        local_ip, api_base=settings.portal_api, source_ip=local_ip,
                        account=settings.username)
                    if portal_ok:
                        verified = True
                        verify_reason = f"延迟门户复核通过 ({portal_reason})"
                    else:
                        verify_reason += f"; 门户仍未在线 ({portal_reason})"
                except Exception as exc:
                    verify_reason += f"; 延迟门户复核异常 ({exc})"
            verified = verified is True
        if verified is True:
            message = f"{msg}; 门户 online_list 已确认在线"
        elif verified is False:
            message = f"{msg}; CAS 已取票但门户判活仍为离线 ({verify_reason})"
        else:
            message = f"{msg}; 门户判活未确认 ({verify_reason or '查询失败'})"
        return LoginOutcome(ok=True, message=message, verified=verified,
                            skipped=verified is True and not attempts,
                            verify_reason=verify_reason)
    last_reason = ""
    if attempts:
        last_reason = str(attempts[-1].get("reason", ""))
    suffix = f"; 末次原因: {last_reason}" if last_reason else ""
    return LoginOutcome(ok=False, message=f"{msg}{suffix}", verified=False,
                        verify_reason=last_reason or verify_reason)


def portal_login(settings, local_ip):
    """兼容包装：保留原有 (ok, msg, already_online) 三元组签名。"""
    outcome = portal_login_ex(settings, local_ip)
    return outcome.ok, outcome.message, outcome.skipped


def verify_portal_session(settings, local_ip):
    """核验本机在门户侧的真实状态: 基于 nau_core.is_online (online_list), 不读静态页标记。
    仅用于输出诊断信息; 任何异常只写进返回值, 不外抛。"""
    if nau_core is None:
        return f"在线核验跳过: nau_core 不可用 ({CORE_IMPORT_ERROR})"
    try:
        online, row, reason = nau_core.is_online(
            local_ip, api_base=settings.portal_api, source_ip=local_ip,
            account=settings.username)
    except Exception as e:
        return f"在线核验查询失败 (不影响登录结果): {e}"
    if online:
        sid = (row or {}).get("online_session", "?")
        return f"门户 online_list 已确认本机在线: ip={local_ip} session={sid} ({reason})"
    return f"门户 online_list 暂未出现 {local_ip} (可能有同步延迟, 以下一周期为准): {reason}"


def probe_internet_reason(settings, local_ip, *, source_ipv6="", strict_source=False):
    """按 Settings 发起一次多点外网探针, 返回 (ok, reason)。"""
    configured_urls = getattr(settings, "detect_urls", ()) or ()
    kwargs = {
        "detect_url_v6": settings.detect_url_v6,
        "source_ip": local_ip,
        "source_ipv6": source_ipv6,
        "strict_source": strict_source,
    }
    if configured_urls:
        kwargs["detect_urls"] = configured_urls
    return probe_internet(settings.detect_url, settings.portal_ip, **kwargs)


def _login_with_jitter(settings, local_ip, *, sleep_fn=None, random_fn=None):
    """登录前错峰并复核 204；另一台已登录时不消耗登录配额。"""
    jitter = settings.failover.login_jitter_seconds
    if jitter <= 0:
        return portal_login_ex(settings, local_ip)
    delay = (random_fn or random.uniform)(0, jitter)
    log("INFO", f"登录错峰退避 {delay:.2f}s: ip={local_ip}")
    (sleep_fn or time.sleep)(delay)
    ok, reason = probe_internet_reason(settings, local_ip)
    if ok:
        return LoginOutcome(ok=True, verified=True, skipped=True,
                            message=f"错峰复核已外网连通，跳过登录 ({reason})")
    return portal_login_ex(settings, local_ip)


# ==================== 双通道故障转移 ====================

def _run_route_command(cmd):
    """执行只读/替换默认路由命令；失败转为可记录的 RuntimeError。"""
    completed = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               text=True, timeout=5, check=False)
    if completed.returncode:
        raise RuntimeError((completed.stderr or completed.stdout or "ip 命令失败").strip())
    return completed.stdout or ""


def _is_route_permission_error(exc):
    text = str(exc).lower()
    return ("operation not permitted" in text or "eperm" in text
            or "permission denied" in text)


def _route_degradation_warning(iface, exc):
    log("WARN", "网卡 %s 路由 metric 调整失败: %s；缺少 CAP_NET_ADMIN 权限，"
                "整机默认出口未切换，仅降级为按源 IP 绑定探测/认证"
        % (iface, exc))


def apply_route_metrics(active_iface, standby_iface, *, active_metric, standby_metric):
    """替换受管网卡默认路由 metric，保留每网卡最低 metric 网关并检测竞争。"""
    try:
        output = _run_route_command(["ip", "route", "show", "default"])
    except Exception as exc:
        log("WARN", f"读取默认路由失败，保持系统路由不变: {exc}")
        return False

    routes_by_iface = {}
    for line in output.splitlines():
        dev = re.search(r"(?:^|\s)dev\s+(\S+)", line)
        if not dev:
            continue
        gateway = re.search(r"(?:^|\s)via\s+(\S+)", line)
        old_m = re.search(r"(?:^|\s)metric\s+(\d+)", line)
        routes_by_iface.setdefault(dev.group(1), []).append(
            (gateway.group(1) if gateway else None, int(old_m.group(1)) if old_m else 0))

    managed = {active_iface, standby_iface}
    for iface, routes in routes_by_iface.items():
        if iface in managed:
            continue
        for gateway, metric in routes:
            gw_desc = gateway or "direct"
            if metric <= active_metric:
                log("WARN", "全局出口竞争风险: 非受管网卡 %s gateway=%s metric=%s "
                            "不高于期望主通道 %s metric=%s，可能接管整机默认出口（请核对路由/策略，勿盲目删除正常 VPN 路由）"
                    % (iface, gw_desc, metric, active_iface, active_metric))
            elif standby_iface and metric <= standby_metric:
                log("WARN", "备通道出口竞争风险: 非受管网卡 %s gateway=%s metric=%s "
                            "高于当前 %s metric=%s 但不高于备通道 %s metric=%s，切备后可能优先接管出口"
                    % (iface, gw_desc, metric, active_iface, active_metric,
                       standby_iface, standby_metric))

    ok = True
    for iface, metric in ((active_iface, active_metric), (standby_iface, standby_metric)):
        if not iface:
            continue
        routes = routes_by_iface.get(iface)
        if not routes:
            log("WARN", f"网卡 {iface} 无 IPv4 默认路由，跳过路由 metric 调整")
            continue
        gateway = min(routes, key=lambda item: item[1])[0]
        target_m = str(metric)
        replace_cmd = ["ip", "route", "replace", "default"]
        if gateway:
            replace_cmd.extend(["via", gateway])
        replace_cmd.extend(["dev", iface, "metric", target_m])
        try:
            _run_route_command(replace_cmd)
        except Exception as exc:
            ok = False
            if _is_route_permission_error(exc):
                _route_degradation_warning(iface, exc)
            else:
                log("WARN", f"调整网卡 {iface} 路由 metric 失败: {exc}")
            continue
        # replace 已覆盖同 metric 条目，仅去重清理其他 metric 的旧 default 路由。
        seen_cleanup = set()
        for prev_gateway, prev_m in routes:
            if prev_m == metric:
                continue
            key = (prev_gateway, prev_m)
            if key in seen_cleanup:
                continue
            seen_cleanup.add(key)
            command = ["ip", "route", "del", "default"]
            if prev_gateway and prev_gateway != gateway:
                command.extend(["via", prev_gateway])
            command.extend(["dev", iface, "metric", str(prev_m)])
            try:
                _run_route_command(command)
            except Exception as exc:
                if "no such process" in str(exc).lower():
                    continue
                ok = False
                log("WARN", f"清理网卡 {iface} 旧默认路由 metric {prev_m} 失败: {exc}")
        log("INFO", f"路由 metric 已更新: {iface}={metric}")
    return ok


class ChannelState(enum.Enum):
    DOWN = "down"
    STANDBY = "standby"
    PROBING = "probing"
    ACTIVE = "active"
    COOLDOWN = "cooldown"
    BANNED = "banned"


@dataclass(**_DATACLASS_SLOTS)
class Channel:
    role: str
    iface: str
    ip: str = ""
    state: ChannelState = ChannelState.STANDBY
    fail_streak: int = 0
    link_fail_streak: int = 0
    auth_fail_streak: int = 0
    cooldown_streak: int = 0
    ban_streak: int = 0
    cooldown_until: float = 0.0
    ban_until: float = 0.0
    stable_cycles: int = 0
    portal_reachable: bool = False


class FailoverController:
    """纯内存双通道控制器；不读写 HOME 状态文件。"""

    LOGIN_WINDOW_SECONDS = DEFAULT_LOGIN_WINDOW_SECONDS
    MAX_LOGINS_PER_WINDOW = DEFAULT_MAX_LOGINS_PER_WINDOW
    MAX_SWITCHES_PER_WINDOW = DEFAULT_MAX_SWITCHES_PER_WINDOW
    CIRCUIT_OPEN_SECONDS = DEFAULT_CIRCUIT_OPEN_SECONDS

    def __init__(self, settings, now_fn=time.monotonic, route_fn=apply_route_metrics,
                 sleep_fn=time.sleep, random_fn=random.uniform):
        self.settings = settings
        self.policy = settings.failover
        self.now_fn = now_fn
        self.route_fn = route_fn
        self.sleep_fn = sleep_fn
        self.random_fn = random_fn
        self.now = float(now_fn())
        self.login_times = []
        self.switch_times = []
        self.circuit_open = False
        self.circuit_open_until = 0.0
        self.circuit_open_reason = ""
        self._recovery_probe_pending = False
        self._last_ips = {}
        self.channels = {
            "primary": Channel("primary", self.policy.primary_iface,
                                state=ChannelState.PROBING),
            "backup": Channel("backup", self.policy.backup_iface),
        }
        self.active_role = "primary"
        self._applied_route_signature = None
        self._released_backup_ip = None
        self.needs_quick_recheck = False

    def _window_seconds(self):
        return max(1, int(getattr(self.policy, "login_window_seconds", self.LOGIN_WINDOW_SECONDS)
                          or self.LOGIN_WINDOW_SECONDS))

    def _max_logins(self):
        return max(1, int(getattr(self.policy, "max_logins_per_window", self.MAX_LOGINS_PER_WINDOW)
                          or self.MAX_LOGINS_PER_WINDOW))

    def _max_switches(self):
        return max(1, int(getattr(self.policy, "max_switches_per_window", self.MAX_SWITCHES_PER_WINDOW)
                          or self.MAX_SWITCHES_PER_WINDOW))

    def _circuit_cooldown(self):
        return max(1, int(getattr(self.policy, "circuit_open_seconds", self.CIRCUIT_OPEN_SECONDS)
                          or self.CIRCUIT_OPEN_SECONDS))

    def _prune_windows(self):
        cutoff = self.now - self._window_seconds()
        self.login_times = [stamp for stamp in self.login_times if stamp > cutoff]
        self.switch_times = [stamp for stamp in self.switch_times if stamp > cutoff]

    def _open_circuit(self, reason):
        self._prune_windows()
        cooldown = self._circuit_cooldown()
        self.circuit_open = True
        self.circuit_open_until = self.now + cooldown
        self.circuit_open_reason = reason
        self._recovery_probe_pending = False
        self.needs_quick_recheck = False
        log("ERROR",
            f"CIRCUIT_OPEN 熔断已开启: reason={reason} cooldown={cooldown}s "
            f"logins={len(self.login_times)}/{self._max_logins()} "
            f"switches={len(self.switch_times)}/{self._max_switches()} "
            f"window={self._window_seconds()}s (停止自动重认证与切网)")

    def _close_circuit(self, trigger, detail=""):
        self.circuit_open = False
        self.circuit_open_until = 0.0
        self.circuit_open_reason = ""
        self._prune_windows()
        still_saturated = (
            len(self.login_times) >= self._max_logins()
            or len(self.switch_times) >= self._max_switches()
        )
        self._recovery_probe_pending = (trigger == "link_reconnect") or still_saturated
        log("INFO", f"CIRCUIT_OPEN 熔断已解除: trigger={trigger} detail={detail or 'ok'}，执行单次恢复探测")

    def _refresh_ips(self):
        reconnected = []
        for role, channel in self.channels.items():
            raw_ip = _iface_ipv4(channel.iface) or ""
            if raw_ip and not _is_virtual_ip(raw_ip):
                channel.ip = raw_ip
            else:
                if raw_ip:
                    log("WARN", f"通道 {channel.iface} IPv4 {raw_ip} 属虚拟地址，按无链路处理")
                channel.ip = ""
            if role in self._last_ips:
                prev_ip = self._last_ips[role]
                if channel.ip and channel.ip != prev_ip:
                    reconnected.append(f"{channel.iface}:{prev_ip or 'none'}->{channel.ip}")
            self._last_ips[role] = channel.ip
        return reconnected

    def _expire(self, channel):
        if channel.state is ChannelState.COOLDOWN and channel.cooldown_until <= self.now:
            channel.state = ChannelState.STANDBY
        if channel.state is ChannelState.BANNED and channel.ban_until <= self.now:
            channel.state = ChannelState.STANDBY

    def _candidate(self):
        for role in ("backup", "primary"):
            if role == self.active_role:
                continue
            channel = self.channels[role]
            self._expire(channel)
            if channel.ip and channel.state is ChannelState.STANDBY:
                return channel
        return None

    def _enter_cooldown(self, channel, banned=False):
        if banned:
            channel.ban_streak += 1
            delay = min(self.policy.ban_cooldown_seconds * (2 ** (channel.ban_streak - 1)),
                        self.policy.max_ban_cooldown_seconds)
            channel.ban_until = self.now + delay
            channel.state = ChannelState.BANNED
            log("WARN", f"通道 {channel.iface} 判定封禁，退避 {delay}s (连续 {channel.ban_streak} 次)")
        else:
            channel.cooldown_streak += 1
            delay = min(self.policy.cooldown_seconds * (2 ** (channel.cooldown_streak - 1)),
                        self.policy.max_cooldown_seconds)
            channel.cooldown_until = self.now + delay
            channel.state = ChannelState.COOLDOWN
            log("WARN", f"通道 {channel.iface} 进入冷却，退避 {delay}s (连续 {channel.cooldown_streak} 次)")
        channel.stable_cycles = 0

    def _ensure_route_metrics(self, target_channel):
        """在探测/登录目标通道前先切路由；签名相同则零重复调用。"""
        if not self.policy.manage_route_metric or self.route_fn is None:
            return
        standby = self.channels["backup" if target_channel.role == "primary" else "primary"]
        active_metric = (self.policy.primary_route_metric
                         if target_channel.role == "primary"
                         else self.policy.backup_route_metric)
        signature = (target_channel.iface, standby.iface,
                     active_metric, self.policy.degraded_route_metric)
        if signature == self._applied_route_signature:
            return
        try:
            result = self.route_fn(
                target_channel.iface, standby.iface,
                active_metric=active_metric,
                standby_metric=self.policy.degraded_route_metric)
        except Exception as exc:
            if _is_route_permission_error(exc):
                _route_degradation_warning(target_channel.iface, exc)
                self._applied_route_signature = None
            else:
                log("WARN", f"预应用路由 metric 异常，继续使用源 IP 绑定通道: {exc}")
            return
        if result is not False:
            self._applied_route_signature = signature

    def _restore_active_route(self):
        """试切换失败时恢复原活跃通道路由；原通道无 IP 时仅使签名失效。"""
        active = self.channels[self.active_role]
        if active.ip:
            self._ensure_route_metrics(active)
        else:
            self._applied_route_signature = None

    def _release_backup_session(self, backup):
        """主通道回切成功后，定向释放非 NAT 备通道直连会话。"""
        if not self.policy.release_backup_session_on_failback or nau_core is None:
            return False
        if not backup.ip or nau_core._is_nat_private_ip(backup.ip):
            return False
        try:
            mac = nau_core.mac_for_ip(backup.ip)
            if not mac:
                log("WARN", f"备通道 {backup.ip} 无 MAC，跳过会话释放")
                return False
            ok, message = nau_core.logout(
                backup.ip, mac, api_base=self.settings.portal_api,
                account=self.settings.username, verify=False)
            if ok:
                log("INFO", f"已定向释放备通道会话 {backup.ip}: {message}")
                return True
            elif "Radius注销失败" in str(message):
                log("INFO", f"备通道 {backup.ip} 门户无活跃会话，无需释放")
                return True
            else:
                log("WARN", f"备通道会话 {backup.ip} 释放未确认: {message}")
        except Exception as exc:
            log("WARN", f"释放备通道会话异常（不影响回切）: {exc}")
        return False

    def _release_backup_session_once(self, backup):
        if not backup.ip or backup.ip == self._released_backup_ip or nau_core is None:
            return
        if nau_core._is_nat_private_ip(backup.ip):
            return
        if self._release_backup_session(backup):
            self._released_backup_ip = backup.ip

    def _activate(self, channel):
        self._ensure_route_metrics(channel)
        switched = channel.role != self.active_role
        channel.state = ChannelState.ACTIVE
        channel.fail_streak = channel.link_fail_streak = channel.auth_fail_streak = 0
        channel.cooldown_streak = channel.ban_streak = 0
        channel.cooldown_until = channel.ban_until = 0.0
        self.active_role = channel.role
        if switched:
            self._record_switch()
        if channel.role == "backup":
            self._released_backup_ip = None
        log("INFO", f"当前通道切换为 {channel.role}={channel.iface} (ip={channel.ip})")

    def _can_switch(self, target_role):
        self._prune_windows()
        if len(self.switch_times) >= self._max_switches():
            self._open_circuit(
                f"switch_limit_reached ({len(self.switch_times)}/{self._max_switches()} "
                f"in {self._window_seconds()}s, target={target_role})")
            return False
        return True

    def _record_switch(self):
        self._prune_windows()
        self.switch_times.append(self.now)

    def _switch_from_active(self, banned=False):
        old = self.channels[self.active_role]
        self._enter_cooldown(old, banned=banned)
        candidate = self._candidate()
        if candidate is None:
            log("ERROR", f"无可用备用通道，保留 active_role={self.active_role}")
            return False
        if not self._can_switch(candidate.role):
            return False
        self._ensure_route_metrics(candidate)
        event, _reason = self._attempt(candidate, allow_login=True)
        if event in ("ONLINE_OK", "LOGIN_OK"):
            self._activate(candidate)
            return True
        self._enter_cooldown(candidate, banned=event == "LOGIN_BANNED")
        self._restore_active_route()
        return False

    def _check_route(self, channel):
        if nau_core is None:
            return
        dev = nau_core.route_dev_for(self.settings.portal_ip, source_ip=channel.ip)
        if dev and dev != channel.iface:
            log("WARN", f"通道 {channel.iface} 源 IP {channel.ip} 的路由网卡为 {dev}，"
                        "可能串通道；所有请求仍显式绑定源 IP")

    def _login(self, channel):
        self._prune_windows()
        is_recovery = self._recovery_probe_pending
        if not is_recovery and len(self.login_times) >= self._max_logins():
            self._open_circuit(
                f"login_limit_reached ({len(self.login_times)}/{self._max_logins()} "
                f"in {self._window_seconds()}s)")
            return LoginOutcome(ok=False, skipped=True, verified=False,
                                message="CIRCUIT_OPEN 全局登录窗口熔断")
        outcome = _login_with_jitter(
            self.settings, channel.ip, sleep_fn=self.sleep_fn, random_fn=self.random_fn)
        if not outcome.skipped:
            self.login_times.append(self.now)
            if is_recovery:
                self._recovery_probe_pending = False
                if not outcome.ok or outcome.verified is not True:
                    self._open_circuit("recovery_login_failed")
            elif (not outcome.ok or outcome.verified is not True) and len(self.login_times) >= self._max_logins():
                self._open_circuit(
                    f"login_limit_reached ({len(self.login_times)}/{self._max_logins()} "
                    f"in {self._window_seconds()}s)")
        return outcome

    def _attempt(self, channel, allow_login):
        """返回观测类别与原因；只有 PROBING/ACTIVE 允许执行 CAS 登录。"""
        if not channel.ip:
            return "LINK_DOWN", "无有效物理 IPv4"
        channel.portal_reachable = False
        self._check_route(channel)
        ok, reason = probe_internet_reason(
            self.settings, channel.ip, strict_source=True)
        if ok:
            channel.fail_streak = channel.link_fail_streak = channel.auth_fail_streak = 0
            log("INFO", f"外网连通: {channel.iface} ip={channel.ip} ({reason})")
            return "ONLINE_OK", reason

        portal_online = False
        if nau_core is None:
            log("WARN", f"外网探测失败且 nau_core 不可用，无法复核: {reason}")
        else:
            try:
                portal_online, _row, check_reason = nau_core.is_online(
                    channel.ip, api_base=self.settings.portal_api, source_ip=channel.ip,
                    account=self.settings.username)
            except Exception as exc:
                if nau_core._is_nat_private_ip(channel.ip):
                    channel.fail_streak += 1
                    channel.link_fail_streak = channel.auth_fail_streak = 0
                    log("WARN", f"PORTAL_UNREACHABLE 路由器上游不可达: {channel.iface} 门户查询失败 [{exc}]，"
                                f"跳过无效登录；失败 {channel.fail_streak}/{self.policy.fail_threshold}")
                    return "UPSTREAM_DEGRADED", str(exc)
                log("WARN", f"门户复核查询失败 [{exc}]，按疑似掉线处理")
            else:
                channel.portal_reachable = True
                if portal_online:
                    channel.fail_streak += 1
                    channel.link_fail_streak = channel.auth_fail_streak = 0
                    log("INFO", f"UPSTREAM_DEGRADED 上游劣化: {channel.iface} 门户仍在线"
                                f" ({check_reason})，本轮不重复登录；失败 {channel.fail_streak}/"
                                f"{self.policy.fail_threshold}")
                    return "UPSTREAM_DEGRADED", check_reason
        if not allow_login:
            return "NEED_LOGIN", reason
        outcome = self._login(channel)
        if outcome.ok and outcome.verified is True:
            channel.fail_streak = channel.link_fail_streak = channel.auth_fail_streak = 0
            if outcome.skipped:
                log("INFO", f"外网连通，门户判定已在线，跳过登录: {outcome.message}")
                return "ONLINE_OK", outcome.message
            else:
                log("INFO", f"门户登录成功: {outcome.message}")
            return "LOGIN_OK", outcome.message
        channel.fail_streak = channel.link_fail_streak = 0
        channel.auth_fail_streak += 1
        log("ERROR", f"门户登录未确认成功: {outcome.message}；认证失败 "
                     f"{channel.auth_fail_streak}/{self.policy.auth_fail_threshold}")
        if outcome.ok and outcome.verified is False:
            if channel.auth_fail_streak >= self.policy.auth_fail_threshold:
                return "LOGIN_BANNED", outcome.verify_reason or outcome.message
        elif channel.auth_fail_streak >= self.policy.auth_fail_threshold:
            return "LOGIN_FAIL", outcome.message
        return "AUTH_FAIL", outcome.message

    def run_once(self):
        self.needs_quick_recheck = False
        self.now = float(self.now_fn())
        self._prune_windows()
        reconnected = self._refresh_ips()

        if self.circuit_open:
            if self.now >= self.circuit_open_until:
                self._close_circuit("cooldown_expired", self.circuit_open_reason)
                for ch in self.channels.values():
                    if ch.state in (ChannelState.COOLDOWN, ChannelState.BANNED):
                        ch.state = ChannelState.STANDBY
                        ch.cooldown_until = ch.ban_until = 0.0
                if self.channels[self.active_role].state is ChannelState.STANDBY:
                    self.channels[self.active_role].state = ChannelState.PROBING
            elif reconnected:
                self._close_circuit("link_reconnect", ", ".join(reconnected))
                for ch in self.channels.values():
                    if ch.state in (ChannelState.COOLDOWN, ChannelState.BANNED):
                        ch.state = ChannelState.STANDBY
                        ch.cooldown_until = ch.ban_until = 0.0
                if self.channels[self.active_role].state is ChannelState.STANDBY:
                    self.channels[self.active_role].state = ChannelState.PROBING
            else:
                remaining = max(0, int(round(self.circuit_open_until - self.now)))
                log("WARN",
                    f"CIRCUIT_OPEN 熔断冷却中: reason={self.circuit_open_reason} "
                    f"remaining={remaining}s "
                    f"logins={len(self.login_times)}/{self._max_logins()} "
                    f"switches={len(self.switch_times)}/{self._max_switches()} "
                    f"(跳过自动重认证与切网)")
                return False

        active = self.channels[self.active_role]
        was_waiting = active.state in (ChannelState.COOLDOWN, ChannelState.BANNED)
        self._expire(active)
        if active.state in (ChannelState.COOLDOWN, ChannelState.BANNED):
            candidate = self._candidate()
            if candidate is not None:
                if not self._can_switch(candidate.role):
                    return False
                self._record_switch()
                self._ensure_route_metrics(candidate)
                event, _reason = self._attempt(candidate, allow_login=True)
                if event in ("ONLINE_OK", "LOGIN_OK"):
                    self._recovery_probe_pending = False
                    self._activate(candidate)
                    return True
                self._enter_cooldown(candidate, banned=event == "LOGIN_BANNED")
                self._restore_active_route()
            return False
        if was_waiting and active.state is ChannelState.STANDBY:
            active.state = ChannelState.PROBING

        # 备通道工作时独立评估主通道，健康达到防抖周期后才试切换。
        primary = self.channels["primary"]
        self._expire(primary)
        if self.active_role == "backup" and primary.state is ChannelState.STANDBY and primary.ip:
            event, _reason = self._attempt(primary, allow_login=False)
            portal_recovered = (event == "NEED_LOGIN" and primary.portal_reachable
                                and nau_core is not None
                                and nau_core._is_nat_private_ip(primary.ip))
            if event == "ONLINE_OK" or portal_recovered:
                primary.stable_cycles += 1
                if self.policy.auto_failback:
                    if primary.stable_cycles < self.policy.wired_stable_cycles:
                        log("INFO", f"主通道健康防抖 {primary.stable_cycles}/"
                                    f"{self.policy.wired_stable_cycles}，保持备通道 ACTIVE")
                    else:
                        if not self._can_switch("primary"):
                            return False
                        self._ensure_route_metrics(primary)
                        event, _reason = self._attempt(primary, allow_login=True)
                        if event in ("ONLINE_OK", "LOGIN_OK"):
                            self._recovery_probe_pending = False
                            self._activate(primary)
                            backup = self.channels["backup"]
                            backup.state = ChannelState.STANDBY
                            backup.stable_cycles = 0
                            self._release_backup_session_once(backup)
                            return True
                        self._enter_cooldown(primary, banned=event == "LOGIN_BANNED")
                        self._restore_active_route()
                        log("WARN", "主通道试切换失败，备通道保持 ACTIVE")
                else:
                    primary.stable_cycles = 0
            else:
                primary.stable_cycles = 0

        allow_login = active.state in (ChannelState.PROBING, ChannelState.ACTIVE)
        event, reason = self._attempt(active, allow_login=allow_login)
        if event in ("ONLINE_OK", "LOGIN_OK"):
            self._recovery_probe_pending = False
            if active.state is not ChannelState.ACTIVE:
                self._activate(active)
            else:
                active.cooldown_streak = active.ban_streak = 0
                active.cooldown_until = active.ban_until = 0.0
            if active.role == "primary" and active.state is ChannelState.ACTIVE:
                self._release_backup_session_once(self.channels["backup"])
            return True
        if self.circuit_open:
            return False
        if self._recovery_probe_pending:
            self._recovery_probe_pending = False
        if event == "LINK_DOWN":
            active.link_fail_streak += 1
            if active.link_fail_streak < self.policy.link_fail_threshold:
                self.needs_quick_recheck = active.link_fail_streak == 1
                log("WARN", f"LINK_DOWN {active.iface} 断链 {active.link_fail_streak}/"
                            f"{self.policy.link_fail_threshold}，保持当前通道")
                return False
        elif event == "UPSTREAM_DEGRADED":
            if active.fail_streak < self.policy.fail_threshold:
                self.needs_quick_recheck = active.fail_streak == 1
                return False
        elif event == "AUTH_FAIL":
            return False
        if event in ("LINK_DOWN", "UPSTREAM_DEGRADED"):
            log("WARN", f"通道 {active.iface} 达到故障阈值 ({event}: {reason})，切换备通道")
        return self._switch_from_active(banned=event == "LOGIN_BANNED")


def run_failover_once(settings):
    """双通道单轮检测；任一通道健康或登录成功返回 True。"""
    if nau_core is None or nau_auth is None:
        log("ERROR", f"双通道依赖缺失: core={CORE_IMPORT_ERROR} auth={AUTH_IMPORT_ERROR}")
        return False
    return FailoverController(settings).run_once()


def run_failover_daemon(settings):
    interval = settings.failover.check_interval
    controller = FailoverController(settings)
    report_auth_dependencies()
    log("INFO", f"双通道守护启动: primary={settings.failover.primary_iface} "
                f"backup={settings.failover.backup_iface} interval={interval}s")
    while True:
        try:
            healthy = controller.run_once()
        except Exception as exc:
            log("ERROR", f"双通道周期异常: {exc!r}")
            healthy = False
        time.sleep(MIN_CHECK_INTERVAL if controller.needs_quick_recheck else interval)


# ==================== 守护主循环 ====================

class SingleChannelGuard:
    """单通道保活防抖与 CIRCUIT_OPEN 熔断护栏（供守护循环使用，--once 不受影响）。"""

    def __init__(self, fail_threshold=DEFAULT_PROBE_FAIL_THRESHOLD,
                 login_window_seconds=DEFAULT_LOGIN_WINDOW_SECONDS,
                 max_logins_per_window=DEFAULT_MAX_LOGINS_PER_WINDOW,
                 circuit_open_seconds=DEFAULT_CIRCUIT_OPEN_SECONDS,
                 now_fn=time.monotonic):
        self.fail_threshold = max(1, int(fail_threshold or DEFAULT_PROBE_FAIL_THRESHOLD))
        self.login_window_seconds = max(1, int(login_window_seconds or DEFAULT_LOGIN_WINDOW_SECONDS))
        self.max_logins_per_window = max(1, int(max_logins_per_window or DEFAULT_MAX_LOGINS_PER_WINDOW))
        self.circuit_open_seconds = max(1, int(circuit_open_seconds or DEFAULT_CIRCUIT_OPEN_SECONDS))
        self.now_fn = now_fn
        self.fail_streak = 0
        self.login_times = []
        self.circuit_open = False
        self.circuit_open_until = 0.0
        self.circuit_open_reason = ""
        self._recovery_probe_pending = False
        self._last_ip = None

    def _prune(self, now):
        cutoff = now - self.login_window_seconds
        self.login_times = [stamp for stamp in self.login_times if stamp > cutoff]

    def _open_circuit(self, now, reason):
        self._prune(now)
        self.circuit_open = True
        self.circuit_open_until = now + self.circuit_open_seconds
        self.circuit_open_reason = reason
        self._recovery_probe_pending = False
        self.fail_streak = 0
        log("ERROR",
            f"CIRCUIT_OPEN 熔断已开启: reason={reason} cooldown={self.circuit_open_seconds}s "
            f"logins={len(self.login_times)}/{self.max_logins_per_window} "
            f"window={self.login_window_seconds}s (停止自动重认证)")

    def check_entry(self, local_ip):
        """返回 (allow_cycle, reconnected_detail)。"""
        now = float(self.now_fn())
        self._prune(now)
        curr_ip = str(local_ip or "")
        reconnected = ""
        if self._last_ip is not None and curr_ip and curr_ip != self._last_ip:
            reconnected = f"{self._last_ip or 'none'}->{curr_ip}"
        self._last_ip = curr_ip

        if not self.circuit_open:
            return True, reconnected

        if now >= self.circuit_open_until:
            reason = self.circuit_open_reason
            self.circuit_open = False
            self.circuit_open_until = 0.0
            self.circuit_open_reason = ""
            self._prune(now)
            self._recovery_probe_pending = len(self.login_times) >= self.max_logins_per_window
            log("INFO", f"CIRCUIT_OPEN 熔断已解除: trigger=cooldown_expired detail={reason}，执行单次恢复探测")
            return True, reconnected
        if reconnected:
            self.circuit_open = False
            self.circuit_open_until = 0.0
            self.circuit_open_reason = ""
            self._recovery_probe_pending = True
            log("INFO", f"CIRCUIT_OPEN 熔断已解除: trigger=link_reconnect detail={reconnected}，执行单次恢复探测")
            return True, reconnected

        remaining = max(0, int(round(self.circuit_open_until - now)))
        log("WARN",
            f"CIRCUIT_OPEN 熔断冷却中: reason={self.circuit_open_reason} "
            f"remaining={remaining}s logins={len(self.login_times)}/{self.max_logins_per_window} "
            f"(跳过自动重认证)")
        return False, reconnected

    def mark_healthy(self):
        self.fail_streak = 0
        self._recovery_probe_pending = False

    def should_login_on_failure(self):
        """返回 (should_login, reason)；连续失败未达防抖阈值时暂不认证。"""
        if self._recovery_probe_pending:
            return True, "recovery_probe"
        self.fail_streak += 1
        if self.fail_streak < self.fail_threshold:
            return False, f"连续探测失败 {self.fail_streak}/{self.fail_threshold}"
        return True, f"连续探测失败 {self.fail_streak}/{self.fail_threshold}"

    def can_attempt_login(self):
        now = float(self.now_fn())
        self._prune(now)
        if self._recovery_probe_pending:
            return True
        if len(self.login_times) >= self.max_logins_per_window:
            self._open_circuit(
                now,
                f"login_limit_reached ({len(self.login_times)}/{self.max_logins_per_window} "
                f"in {self.login_window_seconds}s)")
            return False
        return True

    def record_login(self, succeeded):
        now = float(self.now_fn())
        self._prune(now)
        self.login_times.append(now)
        if self._recovery_probe_pending:
            self._recovery_probe_pending = False
            if not succeeded:
                self._open_circuit(now, "recovery_login_failed")
            else:
                self.fail_streak = 0
            return
        if succeeded:
            self.fail_streak = 0
        elif len(self.login_times) >= self.max_logins_per_window:
            self._open_circuit(
                now,
                f"login_limit_reached ({len(self.login_times)}/{self.max_logins_per_window} "
                f"in {self.login_window_seconds}s)")


def run_cycle(settings, guard=None):
    """单轮保活: 链路探测 -> 多点外网探针 -> 门户复核 -> (确认掉线才) 登录。

    关键顺序 (需求 8): 探针失败**不等于**掉线。探针被上游丢包打偏时,
    若直接登录会在门户侧制造一次无意义的重认证, 甚至把正常会话踢掉。
    因此探针失败后必须先用 online_list 复核, 确认不在线才登录。
    复核过程中若查询本身失败 (TransportError), 同样按"未确认在线"处理,
    但仍会走登录流程, 因为此时外网探针已经明确不通。

    guard 为 None 时保持单次即触发登录契约（供 --once 与既有单测使用）；
    守护常驻模式传入 SingleChannelGuard 启用连续失败防抖与 CIRCUIT_OPEN 熔断冷却。

    返回 CycleResult。
    """
    local_ip = detect_local_ip(settings.portal_ip, iface=settings.iface)
    if guard is not None:
        allow, _reconnected = guard.check_entry(local_ip)
        if not allow:
            return CycleResult.CIRCUIT_OPEN
    if local_ip is None:
        return CycleResult.NO_LINK

    ok, reason = probe_internet_reason(settings, local_ip)
    if ok:
        if guard is not None:
            guard.mark_healthy()
        return CycleResult.ONLINE

    # 探针失败: 先用 online_list 复核, 避免把上游劣化误判成掉线
    portal_online = False
    if nau_core is None:
        log("WARN", f"外网探测失败 [{reason}] (ip={local_ip}), 且 nau_core 不可用, 无法复核门户状态")
    else:
        try:
            portal_online, _row, check_reason = nau_core.is_online(
                local_ip, api_base=settings.portal_api, source_ip=local_ip,
                account=settings.username)
        except Exception as e:
            # 复核失败不等价于掉线; 记录后继续走登录分支 (外网确实不通)
            log("WARN", f"门户复核查询失败 [{e}], 按疑似掉线处理")
            portal_online = False
        else:
            if portal_online:
                if guard is not None:
                    guard.mark_healthy()
                log("INFO", f"探针失败但门户仍在线 ({check_reason}); "
                            f"判为上游劣化, 本轮不登录 (ip={local_ip})")
                return CycleResult.ONLINE

    if guard is not None:
        should_login, debounce_reason = guard.should_login_on_failure()
        if not should_login:
            log("WARN", f"外网探测失败 [{reason}] (ip={local_ip}), {debounce_reason}，暂不触发认证")
            return CycleResult.DEGRADED
        if not guard.can_attempt_login():
            return CycleResult.CIRCUIT_OPEN

    log("WARN", f"外网探测失败 [{reason}] (ip={local_ip}), 门户确认不在线, 尝试门户登录...")
    outcome = _login_with_jitter(settings, local_ip)
    login_ok, login_msg, already = outcome.ok, outcome.message, outcome.skipped
    if not login_ok or outcome.verified is False:
        if guard is not None and not already:
            guard.record_login(False)
            if guard.circuit_open:
                log("ERROR", f"门户登录失败: {login_msg}")
                return CycleResult.CIRCUIT_OPEN
        log("ERROR", f"门户登录失败: {login_msg}")
        return CycleResult.LOGIN_FAIL
    if already:
        if guard is not None:
            guard.mark_healthy()
        log("INFO", f"外网连通，门户判定已在线, 跳过登录: {login_msg}")
        return CycleResult.ONLINE
    if guard is not None:
        guard.record_login(True)
    log("INFO", f"门户登录成功: {login_msg}")
    log("INFO", verify_portal_session(settings, local_ip))
    return CycleResult.LOGIN_OK


def run_daemon(settings):
    """按配置分派单通道或双通道守护循环。"""
    if settings.failover.enabled:
        return run_failover_daemon(settings)
    # 单通道: 正常按 check_interval 保活，登录失败指数退避，无链路快速重查。
    interval = settings.check_interval
    backoff = interval
    cycles = 0
    probes_display = ", ".join(settings.detect_urls or (settings.detect_url,))
    guard = SingleChannelGuard(
        fail_threshold=settings.probe_fail_threshold,
        login_window_seconds=settings.failover.login_window_seconds,
        max_logins_per_window=settings.failover.max_logins_per_window,
        circuit_open_seconds=settings.failover.circuit_open_seconds,
    )
    log("INFO", "=" * 52)
    log("INFO", f"NAU-AutoLogin keepalive started (Linux) portal={settings.portal_ip} user={settings.username}")
    log("INFO", f"probes=[{probes_display}] probe_v6={settings.detect_url_v6} interval={interval}s")
    log("INFO", f"guard: probe_fail_threshold={guard.fail_threshold} "
                f"max_logins={guard.max_logins_per_window}/{guard.login_window_seconds}s "
                f"circuit_open={guard.circuit_open_seconds}s")
    log("INFO", f"auth=CAS OAuth (nau_auth) use_proxy={settings.use_proxy} "
                f"max_captcha_retry={settings.max_captcha_retry}")
    report_auth_dependencies()
    if nau_core is None:
        log("ERROR", f"nau_core 不可用, 判活与链路探测将全部失败: {CORE_IMPORT_ERROR}")
    if nau_auth is None:
        log("ERROR", f"nau_auth 不可用, 自动登录将不可用: {AUTH_IMPORT_ERROR}")
    log("INFO", "=" * 52)
    while True:
        result = None
        try:
            result = run_cycle(settings, guard=guard)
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
        elif result is CycleResult.DEGRADED:
            backoff = MIN_CHECK_INTERVAL
        elif result is CycleResult.CIRCUIT_OPEN:
            backoff = interval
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
                        help="config.ini 路径 (优先级: --config > NAU_CONFIG_DIR > "
                             "CONFIGURATION_DIRECTORY > 脚本目录 > ~/.nau-autologin)")
    parser.add_argument("--check-deps", action="store_true",
                        help="检查 CAS 认证依赖后退出，不读取账号配置")
    args = parser.parse_args(argv)
    if args.check_deps:
        return 0 if report_auth_dependencies() else 1
    try:
        settings = load_settings(args.config)
    except MissingCredentialError as e:
        log("ERROR", str(e))
        return 2
    if args.once:
        try:
            if settings.failover.enabled:
                ok = run_failover_once(settings)
                log("INFO" if ok else "ERROR",
                    "单轮双通道检测通过: 至少一条通道健康或登录成功" if ok
                    else "单轮双通道检测未通过: 全部通道失败")
                return 0 if ok else 1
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
