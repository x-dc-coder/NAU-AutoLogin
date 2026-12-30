#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
南京审计大学校园网自动登录与智能主备保活守护进程 (Windows 版)
Project: NAU-AutoLogin
Location: /home/dc/projects/NAU-AutoLogin

核心功能与架构保障:
1. 环境变量与安全凭据隔离:
   - 敏感认证信息 (学号/密码/门户IP) 独立由 .env 环境变量文件加载，严禁明文硬编码
   - 运行策略参数由 config.ini 控制，支持解耦管理
2. 有线优先与平滑故障转移:
   - 链路优先级: 有线网卡 (以太网 2) > 无线网卡 (WLAN / i-NAU)
   - 后台独立绑定有线源 IP 探测，有线恢复且稳定健康后自动平滑切回
   - 断开无线后执行毫秒级立即复核，失败瞬间瞬间回滚无线
3. 无线 AP 智能优选 (打破 Windows AP 粘连):
   - 实时采集当前 AP 信号 (Signal%)、信道、速率与网关首跳延迟 (RTT)
   - 弱信号/高延迟持续触发去抖门限后，扫描同 SSID 周围 AP 拓扑
   - 满足滞回余量 (Hysteresis) 且度过冷却期后，安全触发断开重连，促使系统优选强 AP
   - 重选后自动复核外网连通性与门户会话，必要时无缝重新登录
4. 零黑框零闪屏静默运行:
   - 适配器/IP 状态基于 Win32 iphlpapi.dll 内存直读 (ctypes)，0 外部子进程开销
   - 外部 netsh 命令显式注入 CREATE_NO_WINDOW (0x08000000) 与 SW_HIDE
   - 基于 Local 命名互斥体实现单实例锁
   - 自动日志轮转与异常安全流重定向

分层约定 (2026-12 重构，见 docs/FIX_SPEC_2026-12.md):
  nau_core.py  平台无关核心层: HTTP / 门户协议 / 判活 / 单条会话注销 / MAC·IPv6 解析
  nau_auth.py  唯一认证实现 (CAS OAuth)
  本文件只保留 Windows 专属职责: Win32 网卡直读、WLAN 控制、AP 优选、双网卡调度。

判活与登录必须绑定源 IP (需求 4): 双网卡机器上不绑源时 online_list 会从错误的网卡出口
发出，服务端按来源 IP 反查 (F1/F10) 后必然判定未在线，进而触发登录风暴。
"""

import sys
import os
import time
import subprocess
import logging
import logging.handlers
import ipaddress
from datetime import date
import ctypes
from ctypes import wintypes
import configparser
import re
import random

# ==================== 平台无关核心层 / 唯一认证实现 ====================
# 多人并行开发期模块可能短暂缺失，因此 import 失败不允许让守护进程崩在启动阶段:
# 记录失败原因，调用点返回明确错误信息 (判活 -> QUERY_ERROR，登录 -> False + 原因)。

_HELPER_DIR = os.path.dirname(os.path.abspath(__file__))
if _HELPER_DIR not in sys.path:
    sys.path.insert(0, _HELPER_DIR)

try:
    import nau_core
    CORE_IMPORT_ERROR = None
except Exception as _core_exc:  # 含 ImportError 及其依赖缺失
    nau_core = None
    CORE_IMPORT_ERROR = _core_exc

try:
    from nau_core import (
        DEFAULT_PORTAL_IP,
        DEFAULT_PORTAL_API,
        DEFAULT_AC_IP,
        DEFAULT_AC_NAME,
        DEFAULT_DETECT_URL,
        DEFAULT_DETECT_URLS,
        PortalError,
        TransportError,
        PortalRejected,
    )
except Exception:  # nau_core 缺失时用契约默认值兜底，保证本模块始终可导入
    DEFAULT_PORTAL_IP = "10.255.252.12"
    DEFAULT_PORTAL_API = "http://10.255.252.12:803/eportal/portal/"
    DEFAULT_AC_IP = "10.255.255.22"
    DEFAULT_AC_NAME = "bras"
    DEFAULT_DETECT_URL = "http://connect.rom.miui.com/generate_204"
    DEFAULT_DETECT_URLS = (
        "http://connect.rom.miui.com/generate_204",
        "http://cp.cloudflare.com/generate_204",
    )

    class PortalError(Exception):
        """nau_core 缺失时的占位异常基类 (仅用于保持 except 子句语法有效)"""

    class TransportError(PortalError):
        """占位: 网络/解析失败 (真实实现在 nau_core)"""

    class PortalRejected(PortalError):
        """占位: 门户返回 result != 1 (真实实现在 nau_core)"""

try:
    import nau_auth
    AUTH_IMPORT_ERROR = None
except Exception as _auth_exc:
    nau_auth = None
    AUTH_IMPORT_ERROR = _auth_exc

# 传输层异常元组: check_portal_online 必须把这类失败映射为 QUERY_ERROR。
# nau_core 缺失时元组里是占位类，语法与行为保持一致，不会因缺模块而改变三态语义。
_TRANSPORT_ERRORS = (TransportError,)

# CAS 端点默认值: 优先取 nau_auth 的契约常量，缺失时用同一默认值，避免 settings 出现空串
_CAS_DEFAULT_BASE = getattr(nau_auth, "DEFAULT_CAS_BASE", "https://cas.nau.edu.cn")
_CAS_DEFAULT_CLIENT_ID = getattr(nau_auth, "DEFAULT_CLIENT_ID", "1567822621675417600")
_CAS_DEFAULT_OAUTH_CB = getattr(
    nau_auth, "DEFAULT_OAUTH_CB",
    "http://10.255.252.12:801/eportal/portal/oauth/login")

# ==================== Win32 单实例互斥体 ====================

ERROR_ALREADY_EXISTS = 183
MUTEX_HANDLE = None

def acquire_single_instance_mutex(mutex_name="Local\\NAUAutoLoginMutex"):
    """创建或获取命名互斥体，确保单实例运行"""
    global MUTEX_HANDLE
    try:
        kernel32 = ctypes.windll.kernel32
        MUTEX_HANDLE = kernel32.CreateMutexW(None, False, mutex_name)
        last_err = kernel32.GetLastError()
        if last_err == ERROR_ALREADY_EXISTS:
            return False
        return True
    except Exception:
        return True

# ==================== 环境变量与配置文件安全加载 ====================

def get_script_dir():
    """获取脚本所在目录"""
    return os.path.dirname(os.path.abspath(__file__))

def get_default_user_dir():
    """获取用户家目录下部署配置目录"""
    user_home = os.environ.get("USERPROFILE") or os.path.expanduser("~")
    user_dir = os.path.join(user_home, ".nau-autologin")
    try:
        os.makedirs(user_dir, exist_ok=True)
    except Exception:
        pass
    return user_dir

def load_env():
    """
    加载 .env 环境变量文件。
    加载优先级: 1. 脚本同目录下的 .env; 2. %USERPROFILE%/.nau-autologin/.env
    """
    env_paths = [
        os.path.join(get_script_dir(), ".env"),
        os.path.join(get_default_user_dir(), ".env")
    ]

    target_env = None
    for p in env_paths:
        if os.path.exists(p):
            target_env = p
            break

    if target_env:
        try:
            with open(target_env, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#") or "=" not in line:
                        continue
                    k, v = line.split("=", 1)
                    k = k.strip()
                    v = v.strip()
                    # 剥离可能的行内注释与首尾引号
                    if (v.startswith('"') and v.endswith('"')) or (v.startswith("'") and v.endswith("'")):
                        v = v[1:-1]
                    else:
                        v = v.split("#", 1)[0].strip()
                    if k and k not in os.environ:
                        os.environ[k] = v
        except Exception:
            pass

def env_bool(name, default=False):
    """
    读取布尔型环境变量。
    真值: 1/true/yes/on; 假值: 0/false/no/off; 其它 (含未设置) 回落 default。
    与 nau_auth 对 NAU_USE_PROXY 的解析保持一致，避免两处解析规则打架。
    """
    raw = os.environ.get(name)
    if raw is None:
        return default
    token = str(raw).strip().lower()
    if token in ("1", "true", "yes", "on"):
        return True
    if token in ("0", "false", "no", "off"):
        return False
    return default

VALID_WIRED_AUTH_MODES = ("auto", "standby", "primary", "passive")


def _mask_account(account):
    """脱敏校园网账号标识，优先委托 nau_core.mask_account。"""
    helper = getattr(nau_core, "mask_account", None)
    if helper is not None:
        return helper(account)
    text = str(account or "").strip()
    if not text:
        return "<未配置>"
    if len(text) <= 2:
        return "***"
    if len(text) <= 4:
        return text[0] + "***"
    return text[:2] + "***" + text[-2:]


def _resolve_channel_credentials(settings, channel="default"):
    """按通道解析 (username, password, is_dedicated, warning)。"""
    cfg = settings or {}
    p_user = str(cfg.get("USERNAME") or "").strip()
    p_pass = str(cfg.get("PASSWORD") or "").strip()
    w_user = str(cfg.get("WLAN_USERNAME") or "").strip()
    w_pass = str(cfg.get("WLAN_PASSWORD") or "").strip()
    helper = getattr(nau_core, "resolve_channel_credentials", None)
    if helper is not None:
        return helper(p_user, p_pass, w_user, w_pass, channel=channel)
    ch = str(channel or "default").strip().lower()
    if ch not in ("wlan", "wifi"):
        return p_user, p_pass, False, ""
    if w_user and w_pass:
        return w_user, w_pass, True, ""
    if bool(w_user) != bool(w_pass):
        return (
            p_user,
            p_pass,
            False,
            "检测到无线独立凭据配置不完整（仅配置了 NAU_WLAN_USERNAME 或 NAU_WLAN_PASSWORD 之一），"
            "已安全回退主账号，绝不混用账号与密码",
        )
    return p_user, p_pass, False, ""


def channel_settings(settings, channel="default"):
    """返回绑定指定通道账号与密码的 settings 视图（不修改原 dict）。"""
    base = dict(settings or {})
    user, password, is_dedicated, warning = _resolve_channel_credentials(base, channel=channel)
    base["USERNAME"] = user
    base["PASSWORD"] = password
    base["_CHANNEL"] = str(channel or "default").strip().lower()
    base["_CHANNEL_DEDICATED_ACCOUNT"] = bool(is_dedicated)
    if warning:
        base["_CHANNEL_CRED_WARNING"] = warning
    return base


def _normalize_wired_auth_mode(raw_mode):
    mode = str(raw_mode or "auto").strip().lower()
    if mode in VALID_WIRED_AUTH_MODES:
        return mode
    return "auto"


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


def load_settings():
    """
    加载 config.ini 配置项，并结合环境变量中的敏感认证凭据。

    2026-12 配置清理 (需求 12):
      - 删除已无意义的 DOMAIN (项目内已无明文 legacy 登录)
      - 新增 STATE_PATH (会话交接状态文件) / CAS_USE_PROXY / MAX_CAPTCHA_RETRY
      - 新增多点外网探针 DETECT_URLS 与 CIRCUIT_OPEN 熔断/切换上限配置
      - PORTAL_API / WLAN_AC_IP 默认值统一取自 nau_core 契约常量，避免多处硬编码漂移
    """
    load_env()

    config_paths = [
        os.path.join(get_script_dir(), "config.ini"),
        os.path.join(get_default_user_dir(), "config.ini")
    ]

    cfg = configparser.ConfigParser()
    target_cfg = None
    for p in config_paths:
        if os.path.exists(p):
            target_cfg = p
            break

    if target_cfg:
        try:
            cfg.read(target_cfg, encoding="utf-8")
        except Exception:
            pass

    raw_detect_urls = (os.environ.get("NAU_DETECT_URLS", "").strip()
                       or cfg.get("portal", "detect_urls", fallback="").strip()
                       or cfg.get("failover", "detect_urls", fallback="").strip())
    explicit_detect_url = (os.environ.get("NAU_DETECT_URL", "").strip()
                           or cfg.get("portal", "detect_url", fallback="").strip()
                           or cfg.get("failover", "detect_url", fallback="").strip())
    detect_urls = _parse_detect_urls(raw_detect_urls, legacy_url=explicit_detect_url)

    def _env_int(env_name, section, key, default, minimum=1):
        raw = os.environ.get(env_name, "").strip()
        if raw:
            try:
                return max(minimum, int(raw))
            except ValueError:
                pass
        try:
            return max(minimum, cfg.getint(section, key, fallback=default))
        except ValueError:
            return default

    # 提取合并配置
    raw_wired_mode = cfg.get("failover", "wired_auth_mode", fallback="auto").strip().lower()
    wired_auth_mode = _normalize_wired_auth_mode(raw_wired_mode)
    primary_user = os.environ.get("NAU_USERNAME", "").strip()
    primary_pass = os.environ.get("NAU_PASSWORD", "").strip()
    wlan_user = os.environ.get("NAU_WLAN_USERNAME", "").strip()
    wlan_pass = os.environ.get("NAU_WLAN_PASSWORD", "").strip()
    settings = {
        # 认证凭据 (优先从环境变量读取；无线通道可独立配置 NAU_WLAN_USERNAME / NAU_WLAN_PASSWORD)
        "USERNAME": primary_user,
        "PASSWORD": primary_pass,
        "WLAN_USERNAME": wlan_user,
        "WLAN_PASSWORD": wlan_pass,
        "PORTAL_IP": (os.environ.get("NAU_PORTAL_IP", "").strip() or DEFAULT_PORTAL_IP),
        # 深澜 eportal API 基址（2026-12-01 实测：门户从 10.255.254.23 迁到 10.255.252.12:803）
        "PORTAL_API": (os.environ.get("NAU_PORTAL_API", "").strip() or DEFAULT_PORTAL_API),
        # 认证服务器（AC）IP/名称，出现在 a79.htm 的 wlanacip 参数里
        "WLAN_AC_IP": (os.environ.get("NAU_WLAN_AC_IP", "").strip() or DEFAULT_AC_IP),
        "WLAN_AC_NAME": (os.environ.get("NAU_WLAN_AC_NAME", "").strip() or DEFAULT_AC_NAME),
        "DETECT_URLS": detect_urls,
        "DETECT_URL": detect_urls[0],

        # CAS OAuth 认证参数 (仅环境变量可覆盖，非敏感项)
        "CAS_BASE": (os.environ.get("NAU_CAS_BASE", "").strip() or _CAS_DEFAULT_BASE),
        "OAUTH_CLIENT_ID": (os.environ.get("NAU_OAUTH_CLIENT_ID", "").strip() or _CAS_DEFAULT_CLIENT_ID),
        "OAUTH_CALLBACK": (os.environ.get("NAU_OAUTH_CALLBACK", "").strip() or _CAS_DEFAULT_OAUTH_CB),
        "COOKIE_FILE": os.environ.get("NAU_COOKIE_FILE", "").strip(),

        # 网卡配置
        "ETH_NAME": cfg.get("adapter", "eth_name", fallback="以太网 2").strip(),
        "WLAN_NAME": cfg.get("adapter", "wlan_name", fallback="WLAN").strip(),
        "WLAN_PROFILE": cfg.get("adapter", "wlan_profile", fallback="i-NAU").strip(),

        # 故障转移
        "CHECK_INTERVAL": cfg.getint("failover", "check_interval", fallback=30),
        "DISCONNECT_WLAN_WHEN_WIRED_HEALTHY": cfg.getboolean("failover", "disconnect_wlan_when_wired_healthy", fallback=False),
        "WIRED_STABLE_CYCLES": cfg.getint("failover", "wired_stable_cycles", fallback=2),
        "FAIL_THRESHOLD": cfg.getint("failover", "fail_threshold", fallback=2),
        "PROBE_FAIL_THRESHOLD": _env_int("NAU_FAILOVER_PROBE_FAIL_THRESHOLD", "failover", "probe_fail_threshold", 2),
        "NO_SESSION_RECHECK_SECONDS": cfg.getfloat("failover", "no_session_recheck_seconds", fallback=3),
        "WIRED_AUTH_MODE": wired_auth_mode,
        "STANDBY_DEFER_CYCLES": cfg.getint("failover", "standby_defer_cycles", fallback=2),
        "LOGIN_JITTER_SECONDS": cfg.getfloat("failover", "login_jitter_seconds", fallback=3.0),
        "LOGIN_WINDOW_SECONDS": _env_int("NAU_FAILOVER_LOGIN_WINDOW_SECONDS", "failover", "login_window_seconds", 600),
        "MAX_LOGINS_PER_WINDOW": _env_int("NAU_FAILOVER_MAX_LOGINS_PER_WINDOW", "failover", "max_logins_per_window", 3),
        "MAX_SWITCHES_PER_WINDOW": _env_int("NAU_FAILOVER_MAX_SWITCHES_PER_WINDOW", "failover", "max_switches_per_window", 2),
        "CIRCUIT_OPEN_SECONDS": _env_int("NAU_FAILOVER_CIRCUIT_OPEN_SECONDS", "failover", "circuit_open_seconds", 600),
        "RELEASE_WLAN_SESSION_ON_WIRED_HEALTHY": cfg.getboolean("failover", "release_wlan_session_on_wired_healthy", fallback=True),
        "ALLOW_OVERRIDE_OTHER_SSID": cfg.getboolean("failover", "allow_override_other_ssid", fallback=False),
        "MANAGE_ROUTE_METRIC": cfg.getboolean("failover", "manage_route_metric", fallback=True),

        # AP 优选
        "ENABLE_AP_OPTIMIZE": cfg.getboolean("ap_optimization", "enable_ap_optimize", fallback=False),
        "WEAK_SIGNAL_THRESHOLD": cfg.getint("ap_optimization", "weak_signal_threshold", fallback=45),
        "HIGH_RTT_THRESHOLD_MS": cfg.getint("ap_optimization", "high_rtt_threshold_ms", fallback=150),
        "DEBOUNCE_CYCLES": cfg.getint("ap_optimization", "debounce_cycles", fallback=2),
        "HYSTERESIS_MARGIN": cfg.getint("ap_optimization", "hysteresis_margin", fallback=15),
        "COOLDOWN_SECONDS": cfg.getint("ap_optimization", "cooldown_seconds", fallback=300),
        "MAX_DAILY_REASSOCIATIONS": cfg.getint("ap_optimization", "max_daily_reassociations", fallback=15),

        # 会话管理 (IP 交接清理, 替代白名单方案)
        "ENABLE_SESSION_CLEANUP": cfg.getboolean("session_mgmt", "enable_session_cleanup", fallback=True),
        "RECENT_IPS_MAX": cfg.getint("session_mgmt", "recent_ips_max", fallback=5),

        # CAS 认证行为 (需求 1 + 需求 2)
        # NAU_USE_PROXY 环境变量优先 (与 nau_auth.load_config 同源)，否则读 [cas] use_proxy
        "CAS_USE_PROXY": env_bool(
            "NAU_USE_PROXY",
            cfg.getboolean("cas", "use_proxy", fallback=False)),
        "MAX_CAPTCHA_RETRY": cfg.getint("cas", "max_captcha_retry", fallback=15),

        # 日志
        "LOG_PATH": cfg.get("logging", "log_path", fallback="").strip(),
        "LOG_MAX_BYTES": cfg.getint("logging", "log_max_bytes", fallback=5242880),
        "LOG_BACKUP_COUNT": cfg.getint("logging", "log_backup_count", fallback=3),
    }

    # 会话交接状态文件: 配置为空时落到用户部署目录，供 nau_core.cleanup_stale 读写
    state_path = cfg.get("session_mgmt", "state_path", fallback="").strip()
    settings["STATE_PATH"] = state_path or os.path.join(get_default_user_dir(), "state.json")

    if not settings["LOG_PATH"]:
        settings["LOG_PATH"] = os.path.join(get_default_user_dir(), "autologin.log")

    if raw_wired_mode and raw_wired_mode not in VALID_WIRED_AUTH_MODES:
        settings["WIRED_AUTH_MODE_WARNING"] = (
            "未知 wired_auth_mode=%r，已回落为 auto（可选: %s）"
            % (raw_wired_mode, " | ".join(VALID_WIRED_AUTH_MODES))
        )

    eff_wu, eff_wp, is_ded, cred_warn = _resolve_channel_credentials(settings, channel="wlan")
    settings["WLAN_EFFECTIVE_USERNAME"] = eff_wu
    settings["WLAN_EFFECTIVE_PASSWORD"] = eff_wp
    settings["WLAN_USES_DEDICATED_ACCOUNT"] = is_ded
    settings["WLAN_CRED_WARNING"] = cred_warn

    return settings

# ==================== 运行时日志记录 ====================

app_logger = None

def init_logging(log_path, max_bytes=5242880, backup_count=3):
    """初始化日志，配置轮转，并保护 sys.stdout/stderr"""
    global app_logger
    logger = logging.getLogger("nau_autologin")
    logger.setLevel(logging.INFO)
    logger.handlers.clear()

    log_dir = os.path.dirname(os.path.abspath(log_path))
    if log_dir and not os.path.exists(log_dir):
        try:
            os.makedirs(log_dir, exist_ok=True)
        except Exception:
            pass

    try:
        rfh = logging.handlers.RotatingFileHandler(
            log_path,
            maxBytes=max_bytes,
            backupCount=backup_count,
            encoding="utf-8"
        )
        formatter = logging.Formatter("[%(asctime)s] [%(levelname)s] %(message)s", datefmt="%Y-%m-%d %H:%M:%S")
        rfh.setFormatter(formatter)
        logger.addHandler(rfh)
    except Exception:
        pass

    app_logger = logger

    class SafeLogStream:
        def __init__(self, lg, level_func):
            self.lg = lg
            self.level_func = level_func
        def write(self, s):
            s = s.strip()
            if s:
                try:
                    self.level_func(s)
                except Exception:
                    pass
        def flush(self):
            pass

    if sys.stdout is None or getattr(sys.stdout, "name", None) is None:
        sys.stdout = SafeLogStream(logger, logger.info)
    if sys.stderr is None or getattr(sys.stderr, "name", None) is None:
        sys.stderr = SafeLogStream(logger, logger.error)

def log(level, msg):
    """安全日志记录函数"""
    global app_logger
    if not app_logger:
        return
    try:
        lvl = level.upper()
        if lvl == "DEBUG":
            app_logger.debug(msg)
        elif lvl in ("WARN", "WARNING"):
            app_logger.warning(msg)
        elif lvl == "ERROR":
            app_logger.error(msg)
        else:
            app_logger.info(msg)
    except Exception:
        pass

class CoreLoggerBridge:
    """
    nau_core.cleanup_stale(logger=...) 的日志适配器。

    核心层约定 logger 为可调用对象，但不同实现可能按 logger(level, msg) 调用，
    也可能只传一条消息。这里两种签名都接受，避免因签名不一致让清理静默失效。
    """

    def __call__(self, *args):
        try:
            if len(args) >= 2:
                log(str(args[0]), str(args[1]))
            elif len(args) == 1:
                log("INFO", str(args[0]))
        except Exception:
            pass

# ==================== Win32 内存级网卡查询 ====================

# ==================== Win32 内存级网卡查询 ====================

GAA_FLAG_INCLUDE_GATEWAYS = 0x0080
GAA_FLAG_SKIP_MULTICAST = 0x0004
GAA_FLAG_SKIP_DNS_SERVER = 0x0008

iphlpapi = ctypes.WinDLL("iphlpapi.dll")

class SOCKET_ADDRESS(ctypes.Structure):
    _fields_ = [
        ("lpSockaddr", ctypes.c_void_p),
        ("iSockaddrLength", wintypes.INT)
    ]

class sockaddr_in(ctypes.Structure):
    _fields_ = [
        ("sin_family", wintypes.SHORT),
        ("sin_port", wintypes.USHORT),
        ("sin_addr", ctypes.c_ubyte * 4),
        ("sin_zero", wintypes.CHAR * 8)
    ]

class IP_ADAPTER_UNICAST_ADDRESS(ctypes.Structure):
    pass

IP_ADAPTER_UNICAST_ADDRESS._fields_ = [
    ("Length", wintypes.ULONG),
    ("Flags", wintypes.DWORD),
    ("Next", ctypes.POINTER(IP_ADAPTER_UNICAST_ADDRESS)),
    ("Address", SOCKET_ADDRESS)
]

class IP_ADAPTER_GATEWAY_ADDRESS(ctypes.Structure):
    pass

IP_ADAPTER_GATEWAY_ADDRESS._fields_ = [
    ("Length", wintypes.ULONG),
    ("Reserved", wintypes.DWORD),
    ("Next", ctypes.POINTER(IP_ADAPTER_GATEWAY_ADDRESS)),
    ("Address", SOCKET_ADDRESS)
]

class IP_ADAPTER_ADDRESSES(ctypes.Structure):
    pass

IP_ADAPTER_ADDRESSES._fields_ = [
    ("Length", wintypes.ULONG),
    ("IfIndex", wintypes.DWORD),
    ("Next", ctypes.POINTER(IP_ADAPTER_ADDRESSES)),
    ("AdapterName", ctypes.c_char_p),
    ("FirstUnicastAddress", ctypes.POINTER(IP_ADAPTER_UNICAST_ADDRESS)),
    ("FirstAnycastAddress", ctypes.c_void_p),
    ("FirstMulticastAddress", ctypes.c_void_p),
    ("FirstDnsServerAddress", ctypes.c_void_p),
    ("DnsSuffix", wintypes.LPWSTR),
    ("Description", wintypes.LPWSTR),
    ("FriendlyName", wintypes.LPWSTR),
    ("PhysicalAddress", wintypes.BYTE * 8),
    ("PhysicalAddressLength", wintypes.DWORD),
    ("Flags", wintypes.DWORD),
    ("Mtu", wintypes.DWORD),
    ("IfType", wintypes.DWORD),
    ("OperStatus", wintypes.DWORD),
    ("Ipv6IfIndex", wintypes.DWORD),
    ("ZoneIndices", wintypes.DWORD * 16),
    ("FirstPrefix", ctypes.c_void_p),
    ("TransmitLinkSpeed", ctypes.c_uint64),
    ("ReceiveLinkSpeed", ctypes.c_uint64),
    ("FirstWinsServerAddress", ctypes.c_void_p),
    ("FirstGatewayAddress", ctypes.POINTER(IP_ADAPTER_GATEWAY_ADDRESS))
]

def get_all_adapters():
    """Win32 内存级直接读取适配器信息 (耗时 < 5ms，0 进程开销，0 闪屏)"""
    buf_len = wintypes.ULONG(15000)
    buf = ctypes.create_string_buffer(buf_len.value)
    flags = GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER
    
    ret = iphlpapi.GetAdaptersAddresses(2, flags, None, ctypes.byref(buf), ctypes.byref(buf_len)) # 2 = AF_INET
    if ret == 111: # ERROR_BUFFER_OVERFLOW
        buf = ctypes.create_string_buffer(buf_len.value)
        ret = iphlpapi.GetAdaptersAddresses(2, flags, None, ctypes.byref(buf), ctypes.byref(buf_len))
        
    if ret != 0:
        return {}
        
    adapters = {}
    p = ctypes.cast(buf, ctypes.POINTER(IP_ADAPTER_ADDRESSES))
    while p:
        addr = p.contents
        name = addr.FriendlyName
        oper_status = addr.OperStatus
        
        ips = []
        u = addr.FirstUnicastAddress
        while u:
            sa_ptr = u.contents.Address.lpSockaddr
            if sa_ptr:
                sa = ctypes.cast(sa_ptr, ctypes.POINTER(sockaddr_in)).contents
                ip_str = ".".join(str(b) for b in sa.sin_addr)
                if not ip_str.startswith("169.254.") and not ip_str.startswith("127."):
                    ips.append(ip_str)
            u = u.contents.Next
            
        gws = []
        g = addr.FirstGatewayAddress
        while g:
            sa_ptr = g.contents.Address.lpSockaddr
            if sa_ptr:
                sa = ctypes.cast(sa_ptr, ctypes.POINTER(sockaddr_in)).contents
                gw_str = ".".join(str(b) for b in sa.sin_addr)
                if not gw_str.startswith("169.254."):
                    gws.append(gw_str)
            g = g.contents.Next
            
        # 物理地址：PhysicalAddressLength 有效时取前 N 字节。
        # 注意 wintypes.BYTE 是有符号的，直接用会读出负数（实测得到 "-18-64..."），
        # 必须与 0xFF 按位与转成无符号。
        mac_hex = ""
        try:
            pal = int(addr.PhysicalAddressLength)
            if 0 < pal <= 8:
                mac_hex = "".join("%02x" % (addr.PhysicalAddress[b] & 0xFF) for b in range(pal))
        except Exception:
            mac_hex = ""

        adapters[name] = {
            "state": "connected" if oper_status == 1 else "disconnected",
            "ip": ips[0] if ips else None,
            "all_ips": ips,
            "mac": mac_hex,
            "gateway": gws[0] if gws else None
        }
        p = addr.Next
        
    return adapters

# ==================== 静默执行与 WLAN 接口控制 ====================

CREATE_NO_WINDOW = 0x08000000
_INTERFACE_METRIC_STATE = {}


def set_interface_metric(iface_name, metric, *, command_fn=None):
    """设置 IPv4 接口 metric；成功值按接口去抖，权限/执行失败仅告警。"""
    iface_name = str(iface_name or "").strip()
    try:
        metric = int(metric)
    except (TypeError, ValueError):
        log("WARN", f"非法接口 metric: iface={iface_name!r} metric={metric!r}")
        return False
    if not iface_name or not 1 <= metric <= 9999:
        log("WARN", f"非法接口 metric: iface={iface_name!r} metric={metric}")
        return False
    if _INTERFACE_METRIC_STATE.get(iface_name) == metric:
        return True
    escaped_alias = iface_name.replace("'", "''")
    script = (f"Set-NetIPInterface -InterfaceAlias '{escaped_alias}' "
              f"-AddressFamily IPv4 -AutomaticMetric Disabled -InterfaceMetric {metric} -ErrorAction Stop | Out-Null")
    try:
        runner = command_fn or run_silent_cmd
        rc, out = runner(["powershell", "-NoProfile", "-NonInteractive", "-Command", script])
    except Exception as exc:
        log("WARN", f"设置接口 metric 失败: iface={iface_name} metric={metric}: {exc}")
        return False
    if rc != 0:
        log("WARN", f"设置接口 metric 失败: iface={iface_name} metric={metric}: {out}")
        return False
    _INTERFACE_METRIC_STATE[iface_name] = metric
    return True


def sync_adapter_metric(iface_name, adapter_info, metric, *, command_fn=None):
    """仅对已连接且持有 IPv4 的网卡下发 metric；掉线时清理去抖缓存。"""
    iface_name = str(iface_name or "").strip()
    info = adapter_info or {}
    if info.get("state") != "connected" or not info.get("ip"):
        _INTERFACE_METRIC_STATE.pop(iface_name, None)
        return False
    return set_interface_metric(iface_name, metric, command_fn=command_fn)


def run_silent_cmd(cmd_list, timeout=8):
    """静默执行外部命令，杜绝控制台弹窗"""
    try:
        startupinfo = subprocess.STARTUPINFO()
        startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        startupinfo.wShowWindow = 0 # SW_HIDE
        
        p = subprocess.run(
            cmd_list,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            creationflags=CREATE_NO_WINDOW,
            startupinfo=startupinfo
        )
        def decode(raw):
            for enc in ["utf-8", "gbk", "cp936"]:
                try:
                    return raw.decode(enc)
                except UnicodeDecodeError:
                    continue
            return raw.decode("utf-8", errors="replace")

        stdout = decode(p.stdout or b"")
        stderr = decode(p.stderr or b"")
        if p.returncode != 0 and stderr.strip():
            return p.returncode, (stdout + ("\n" if stdout.strip() else "") + stderr).strip()
        return p.returncode, stdout
    except Exception as e:
        return -1, str(e)

# Windows 对重复保存的校园网 Profile 自动追加数字后缀（如 i-NAU 2 / i-NAU 3）。
# 名称都未知时才用校园网直连无线网段辅助识别，避免把第三方热点误判为校园网。
CAMPUS_WLAN_NETWORK = ipaddress.ip_network("10.200.0.0/16")
DISCONNECT_RETRY_BASE_SECONDS = 30
DISCONNECT_RETRY_MAX_SECONDS = 300


def is_campus_wlan_ip(wlan_ip):
    """判断 WLAN IPv4 是否落在校园网直连无线网段 10.200.0.0/16。"""
    if not wlan_ip:
        return False
    try:
        addr = ipaddress.ip_address(str(wlan_ip).strip())
    except ValueError:
        return False
    return addr.version == 4 and addr in CAMPUS_WLAN_NETWORK


def _matches_campus_wlan_name(name, target):
    if not name or not target:
        return False
    if name == target:
        return True
    return re.match(rf"^{re.escape(target)}\s+\d+$", name) is not None


def is_campus_wlan(wlan_detail, wlan_profile, wlan_ip=None):
    """判断当前 WLAN 关联是否属于目标校园网配置。

    名称匹配兼容 Windows 数字后缀（精确相等或 `<profile> <纯数字>`），
    不匹配 i-NAU-Guest、i-NAU-2、i-NAU 2abc 等相似第三方 SSID；
    SSID 与 Profile 均为空时才允许用校园网无线网段辅助识别。
    """
    detail = wlan_detail or {}
    target = str(wlan_profile or "").strip()
    ssid = str(detail.get("ssid") or "").strip()
    profile = str(detail.get("profile") or "").strip()
    if _matches_campus_wlan_name(ssid, target):
        return True
    if _matches_campus_wlan_name(profile, target):
        return True
    if not ssid and not profile:
        return is_campus_wlan_ip(wlan_ip)
    return False


def get_wlan_detail(wlan_name="WLAN"):
    """解析当前连接无线网卡的详细状态、BSSID、信道、信号及协商速率"""
    res = {
        "connected": False,
        "ssid": None,
        "profile": None,
        "bssid": None,
        "band": None,
        "channel": None,
        "signal": 0,
        "rx_rate": 0.0,
        "tx_rate": 0.0
    }
    explicit_disconnected = False
    rc, out = run_silent_cmd(["netsh", "wlan", "show", "interfaces"])
    if rc == 0:
        for line in out.splitlines():
            line = line.strip()
            if not line or ":" not in line:
                continue
            k, v = [x.strip() for x in line.split(":", 1)]
            k_lower = k.lower()
            
            if k_lower in ("state", "状态"):
                state_text = v.strip().lower()
                disconnected = ("disconnected" in state_text or "未连接" in state_text
                                or "已断开" in state_text)
                explicit_disconnected = disconnected
                res["connected"] = (not disconnected
                                    and ("connected" in state_text or "已连接" in state_text))
            elif k_lower in ("ssid",):
                res["ssid"] = v
            elif k_lower in ("profile", "配置文件"):
                res["profile"] = v
            elif "bssid" in k_lower:
                res["bssid"] = v.lower()
            elif any(w in k_lower for w in ("band", "波段", "频带", "频段")):
                res["band"] = v
            elif any(w in k_lower for w in ("channel", "通道", "频道", "信道")) and not any(w in k_lower for w in ("利用率", "utilization")):
                m = re.search(r"(\d+)", v)
                if m:
                    res["channel"] = int(m.group(1))
            elif any(w in k_lower for w in ("signal", "信号")):
                m = re.search(r"(\d+)", v)
                if m:
                    res["signal"] = int(m.group(1))
            elif "receive" in k_lower or "接收" in k_lower:
                m = re.search(r"([\d\.]+)", v)
                if m:
                    res["rx_rate"] = float(m.group(1))
            elif "transmit" in k_lower or "传输" in k_lower:
                m = re.search(r"([\d\.]+)", v)
                if m:
                    res["tx_rate"] = float(m.group(1))

    # Windows 11 非管理员或未开启位置服务时 netsh wlan show interfaces 可能会受限 (错误码 5)
    if not explicit_disconnected and (not res["connected"] or not res["ssid"]):
        try:
            safe_name = str(wlan_name or "WLAN").replace("'", "''")
            rc2, out2 = run_silent_cmd(["powershell", "-NoProfile", "-Command", "(Get-NetConnectionProfile -InterfaceAlias '%s' -ErrorAction SilentlyContinue).Name" % safe_name], timeout=4)
            if rc2 == 0 and out2.strip():
                name = out2.strip()
                res["connected"] = True
                res["ssid"] = name
                res["profile"] = name
                if res["signal"] == 0:
                    res["signal"] = 80
        except Exception:
            pass

    return res

def scan_candidate_aps(target_ssid="i-NAU"):
    """
    扫描环境中属于 target_ssid 的所有可见 AP/BSSID，解析信道、信号强度及频段
    返回按信号强度从高到低排序的 AP 列表
    """
    candidates = []
    rc, out = run_silent_cmd(["netsh", "wlan", "show", "networks", "mode=bssid"], timeout=10)
    if rc != 0:
        return candidates
        
    current_ssid = None
    current_ap = None
    
    for line in out.splitlines():
        line = line.strip()
        if not line or ":" not in line:
            continue
            
        k, v = [x.strip() for x in line.split(":", 1)]
        k_lower = k.lower()
        
        if k_lower.startswith("ssid"):
            current_ssid = v
            continue
            
        if current_ssid != target_ssid:
            continue
            
        if k_lower.startswith("bssid"):
            if current_ap and "bssid" in current_ap:
                candidates.append(current_ap)
            current_ap = {
                "bssid": v.lower(),
                "signal": 0,
                "channel": 0,
                "band": "2.4 GHz",
                "utilization": 0
            }
        elif current_ap:
            if any(w in k_lower for w in ("signal", "信号")):
                m = re.search(r"(\d+)", v)
                if m:
                    current_ap["signal"] = int(m.group(1))
            elif any(w in k_lower for w in ("channel", "通道", "频道", "信道")) and not any(w in k_lower for w in ("utilization", "利用率")):
                m = re.search(r"(\d+)", v)
                if m:
                    current_ap["channel"] = int(m.group(1))
            elif any(w in k_lower for w in ("band", "波段", "频带", "频段")):
                current_ap["band"] = v
            elif any(w in k_lower for w in ("utilization", "利用率")):
                m = re.search(r"(\d+)\s*%", v)
                if m:
                    current_ap["utilization"] = int(m.group(1))
                
    if current_ap and "bssid" in current_ap:
        candidates.append(current_ap)
        
    candidates.sort(key=lambda x: x["signal"], reverse=True)
    return candidates

def measure_gateway_rtt(gateway_ip):
    """单次快速探测首跳网关延迟 (ms)"""
    if not gateway_ip:
        return None
    rc, out = run_silent_cmd(["ping", "-n", "1", "-w", "1000", gateway_ip], timeout=3)
    if rc == 0:
        m = re.search(r"(?:时间|time)[=<](\d+)ms", out, re.IGNORECASE)
        if m:
            return float(m.group(1))
        if "<1ms" in out:
            return 1.0
    return None

def ensure_wlan_profile(profile_name):
    """确保目标无线 Profile 存在于系统，若被用户'忘记网络'则自动重建为自动连接模式"""
    xml_content = f"""<?xml version="1.0"?>
<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
    <name>{profile_name}</name>
    <SSIDConfig>
        <SSID>
            <name>{profile_name}</name>
        </SSID>
    </SSIDConfig>
    <connectionType>ESS</connectionType>
    <connectionMode>auto</connectionMode>
    <MSM>
        <security>
            <authEncryption>
                <authentication>open</authentication>
                <encryption>none</encryption>
                <useOneX>false</useOneX>
            </authEncryption>
        </security>
    </MSM>
</WLANProfile>"""
    try:
        temp_dir = os.environ.get("TEMP") or "."
        profile_path = os.path.join(temp_dir, f"{profile_name}_autogen.xml")
        with open(profile_path, "w", encoding="ascii") as f:
            f.write(xml_content)
        rc, out = run_silent_cmd(["netsh", "wlan", "add", "profile", f"filename={profile_path}", "user=all"])
        return rc == 0
    except Exception:
        return False

def connect_wlan(profile_name):
    """连接指定无线 Profile，若 Profile 丢失则自动恢复"""
    rc, out = run_silent_cmd(["netsh", "wlan", "connect", f"name={profile_name}"])
    if rc != 0 or any(w in out for w in ("not found", "找不到", "不存在")):
        ensure_wlan_profile(profile_name)
        rc, out = run_silent_cmd(["netsh", "wlan", "connect", f"name={profile_name}"])
    return rc == 0

def disconnect_wlan():
    """断开无线连接"""
    rc, out = run_silent_cmd(["netsh", "wlan", "disconnect"])
    return rc == 0

def trigger_ap_reassociate(profile_name):
    """
    断开并重连，触发 Windows WLAN AutoConfig 重新打分并连接当前最优 AP
    """
    disconnect_wlan()
    time.sleep(2)
    connect_wlan(profile_name)

# ==================== 门户判活 / 登录 / 外网探针 ====================
# 本段只做"参数组装 + 结果语义映射"，不含任何协议实现：
#   HTTP 与 JSONP、online_list 反查、单条注销 -> nau_core（唯一实现）
#   CAS OAuth 认证（含验证码、绑源适配器）   -> nau_auth（唯一实现）
# 守护进程只需要把 nau_core 的返回值翻译成主循环依赖的三态语义。

# 判活三态（主循环依赖，语义不可变）
SESSION_ACTIVE = 1      # 确认本机在门户在线
NO_SESSION = 0          # 确认本机不在线（需要登录）
QUERY_ERROR = -1        # 查询本身失败（网络抖动/解析失败），不等于掉线

# 守护进程启动时注入，供未显式传 settings 的调用点取用
_RUNTIME_SETTINGS = {}

def portal_api_base(settings):
    """取 eportal API 基址；settings 缺失时回落 nau_core 的契约默认值。"""
    if not settings:
        return DEFAULT_PORTAL_API
    base = (settings.get("PORTAL_API") or DEFAULT_PORTAL_API).strip()
    return base.rstrip("/") + "/"

def get_local_mac(adapter_name=None):
    """
    读取指定网卡的 MAC（12 位小写十六进制，无分隔符）。

    不能用 uuid.getnode()：它只返回一块网卡，双网卡机器上会取错那一块
    （实测本机取到的是 WLAN 的 c85ea97c0d13，而有线是 e89c257b390e，F12）。
    这里直接按 FriendlyName 从 GetAdaptersAddresses 精确取。
    网卡名缺失或该网卡无 MAC 时返回空串，由调用方显式记录 "(unknown)"，
    绝不猜测、也不退回 uuid.getnode()。
    """
    if not adapter_name:
        return ""
    try:
        info = get_all_adapters().get(adapter_name)
        if info and info.get("mac"):
            return info["mac"]
    except Exception:
        pass
    return ""

def get_adapter_mac_overview(settings):
    """
    按配置的两张网卡分别输出 MAC，用于启动日志核对是否取对了网卡。
    返回形如 '以太网 2=e89c257b390e, WLAN=c85ea97c0d12' 的字符串。
    """
    parts = []
    for key in ("ETH_NAME", "WLAN_NAME"):
        alias = (settings.get(key) or "").strip()
        if not alias:
            continue
        mac = get_local_mac(alias) or "(unknown)"
        parts.append("%s=%s" % (alias, mac))
    return ", ".join(parts) if parts else "(unknown)"

def check_portal_online(portal_ip, local_ip, bind_source=True, settings=None):
    """
    统一判活入口：判断 local_ip 是否真的在门户在线（需求 8）。

    bind_source 默认 True（需求 4）。双网卡机器上必须把查询绑定到 local_ip：
    online_list 由服务端按**请求来源 IP** 反查（F1/F10），不绑源时内核会按路由表
    选出口，WLAN 的查询可能从有线发出，必然返回"未在线"，进而触发登录风暴。
    bind_source 仅为兼容旧签名而保留，正常路径一律保持 True。

    返回 (SESSION_ACTIVE | NO_SESSION | QUERY_ERROR, row_or_None, reason)。

    关键：nau_core 抛 TransportError 时必须映射为 QUERY_ERROR。
    若误映射成 NO_SESSION，一次网络抖动就会被当成掉线并立刻发起登录。
    """
    global _RUNTIME_SETTINGS
    if settings is None:
        settings = _RUNTIME_SETTINGS
    if nau_core is None:
        return QUERY_ERROR, None, "nau_core 不可用（判活核心缺失）: %s" % (CORE_IMPORT_ERROR,)
    if not local_ip:
        return QUERY_ERROR, None, "local_ip 为空，无法判活"

    api_base = portal_api_base(settings)
    src = local_ip if bind_source else None
    account = str((settings or {}).get("USERNAME") or "").strip() or None

    try:
        online, row, reason = nau_core.is_online(
            local_ip, api_base=api_base, source_ip=src, account=account)
    except _TRANSPORT_ERRORS as exc:
        # 传输层失败：明确标记为"查询失败"，交给主循环的容错分支处理
        return QUERY_ERROR, None, "online_list 传输失败: %s" % exc
    except PortalError as exc:
        return QUERY_ERROR, None, "online_list 门户错误: %s" % exc
    except Exception as exc:
        return QUERY_ERROR, None, "online_list 调用异常: %s" % exc

    if online:
        return SESSION_ACTIVE, row, reason or "online"
    return NO_SESSION, row, reason or "not online"

def check_external_probe(probe_url, source_ip=None, timeout=8):
    """
    外网连通探针（204/200 判定），可用于判断"门户在线但实际无出口"的场景。

    走 nau_core.http_get，保持全项目只有一层 HTTP 实现。门户劫持会表现为
    302/200 且落在门户页面，因此同时校验状态码、跳转终址与正文特征。
    """
    if nau_core is None:
        return False, "nau_core 不可用（探针无法发起）: %s" % (CORE_IMPORT_ERROR,)
    try:
        status, body, final_url = nau_core.http_get(probe_url, source_ip=source_ip, timeout=timeout)
    except Exception as exc:
        return False, "external probe unreachable: %s" % exc

    if status == 204:
        return True, "external probe 204 OK"
    if 300 <= status < 400:
        return False, "captive portal redirect detected (status=%s -> %s)" % (status, final_url)
    if status != 200:
        return False, "external probe unexpected status=%s" % status

    text = body or ""
    # 门户/劫持页特征：正文或跳转终址命中任一，即说明被劫持到内网登录页
    hints = ("10.255.252.12", "10.255.254.23", "eportal", "drcom", "portal")
    haystack = (text + " " + (final_url or "")).lower()
    if any(h in haystack for h in hints):
        return False, "captive portal page detected (status=200, final=%s)" % final_url
    return True, "external probe 200 OK"


def check_external_probes(probe_urls, source_ip=None, timeout=8, probe_fn=None):
    """多点独立外网真实探针交叉核验（强制绕开代理直连 + 绑定物理源 IP）。

    任一端点成功即判定外网连通；所有端点均失败才判定失败并返回完整失败摘要。
    """
    urls = _parse_detect_urls(probe_urls, legacy_url="") if probe_urls else ()
    if not urls:
        return False, "external probe urls empty"
    probe = probe_fn or check_external_probe
    failures = []
    for url in urls:
        try:
            ok, msg = probe(url, source_ip=source_ip, timeout=timeout)
        except TypeError:
            ok, msg = probe(url, source_ip=source_ip)
        except Exception as exc:
            ok, msg = False, "external probe error: %s" % exc
        if ok:
            if failures:
                return True, "%s (%s); 前序端点失败: %s" % (msg, url, "; ".join(failures))
            return True, msg if len(urls) == 1 else "%s (%s)" % (msg, url)
        failures.append("%s: %s" % (url, msg) if len(urls) > 1 else str(msg or ""))
    return False, "; ".join(failures)


def _effective_detect_urls(detect_url, settings):
    if isinstance(detect_url, (list, tuple)):
        return _parse_detect_urls(detect_url, legacy_url="")
    configured = (settings or {}).get("DETECT_URLS") if isinstance(settings, dict) else None
    if configured:
        parsed = _parse_detect_urls(configured, legacy_url="")
        single = str(detect_url or "").strip()
        if not single or single == parsed[0]:
            return parsed
    single = str(detect_url or "").strip()
    return (single,) if single else DEFAULT_DETECT_URLS


LINK_HEALTHY = "HEALTHY"
LINK_NEED_LOGIN = "NEED_LOGIN"
LINK_DNS_DEGRADED = "DNS_DEGRADED"
LINK_UPSTREAM_DEGRADED = "UPSTREAM_DEGRADED"
LINK_PORTAL_UNREACHABLE = "PORTAL_UNREACHABLE"


def evaluate_link_state(portal_ip, local_ip, detect_url, settings, *, probe_fn=None,
                        portal_check_fn=None, tcp_probe_fn=None, sleep_fn=time.sleep):
    """多点探针优先判活；门户在线但外网不通时只报告劣化，绝不直接触发重登。"""
    probe = probe_fn or check_external_probe
    portal_check = portal_check_fn or check_portal_online
    if tcp_probe_fn is None:
        tcp_probe_fn = getattr(nau_core, "tcp_ping_probe", None)
    urls = _effective_detect_urls(detect_url, settings)

    def probe_once():
        if len(urls) == 1:
            try:
                ok, message = probe(urls[0], source_ip=local_ip)
                return bool(ok), str(message or "")
            except Exception as exc:
                return False, "external probe error: %s" % exc
        try:
            ok, message = check_external_probes(urls, source_ip=local_ip, probe_fn=probe)
            return bool(ok), str(message or "")
        except Exception as exc:
            return False, "external probe error: %s" % exc

    def portal_once():
        try:
            return portal_check(portal_ip, local_ip, bind_source=True, settings=settings)
        except Exception as exc:
            return QUERY_ERROR, None, "portal check error: %s" % exc

    probe_ok, probe_msg = probe_once()
    if probe_ok:
        return LINK_HEALTHY, probe_msg

    state, _row, reason = portal_once()
    if state == SESSION_ACTIVE:
        try:
            tcp_ok, tcp_msg = tcp_probe_fn(source_ip=local_ip) if tcp_probe_fn else (False, "TCP 探针不可用")
        except Exception as exc:
            tcp_ok, tcp_msg = False, "tcp probe error: %s" % exc
        if tcp_ok:
            return LINK_DNS_DEGRADED, "门户在线但外网 HTTP 探针失败，纯 IP TCP 可达: %s" % tcp_msg
        return LINK_UPSTREAM_DEGRADED, "门户在线但外网探针与 TCP 均不通: %s" % reason
    if state == QUERY_ERROR:
        return LINK_PORTAL_UNREACHABLE, reason
    if state != NO_SESSION:
        return LINK_PORTAL_UNREACHABLE, reason

    try:
        recheck_seconds = float(settings.get("NO_SESSION_RECHECK_SECONDS", 3) or 0)
    except (TypeError, ValueError):
        recheck_seconds = 3.0
    if recheck_seconds > 0:
        sleep_fn(recheck_seconds)

    probe_ok, probe_msg = probe_once()
    if probe_ok:
        return LINK_HEALTHY, "二次探针恢复: %s" % probe_msg
    state, _row, reason = portal_once()
    if state == SESSION_ACTIVE:
        return LINK_UPSTREAM_DEGRADED, "二次复核门户在线但外网仍不通: %s" % reason
    if state == QUERY_ERROR:
        return LINK_PORTAL_UNREACHABLE, "二次复核门户不可达: %s" % reason
    return LINK_NEED_LOGIN, "连续两次确认未在线: %s" % reason


class WindowsLoginGuard:
    """纯内存登录与切网护栏：滑动窗口硬熔断 + 显式 CIRCUIT_OPEN 冷却 + 分通道退避 + NAT 错峰。"""

    def __init__(self, login_window_seconds=600, max_logins_per_window=3, *,
                 max_switches_per_window=2, circuit_open_seconds=600,
                 now_fn=None, sleep_fn=None, random_fn=None, logger=None):
        self.login_window_seconds = max(1, int(login_window_seconds))
        self.max_logins_per_window = max(1, int(max_logins_per_window))
        self.max_switches_per_window = max(1, int(max_switches_per_window))
        self.circuit_open_seconds = max(1, int(circuit_open_seconds))
        self.now_fn = now_fn or time.monotonic
        self.sleep_fn = sleep_fn or time.sleep
        self.random_fn = random_fn or random.uniform
        self.logger = logger or log
        self.login_times = []
        self.switch_times = []
        self.failure_streaks = {}
        self.cooldown_until = {}
        self.defer_cycles = {}
        self.circuit_open = False
        self.circuit_open_until = 0.0
        self.circuit_open_reason = ""
        self.recovery_probe_pending = False

    def _prune(self):
        cutoff = self.now_fn() - self.login_window_seconds
        self.login_times = [stamp for stamp in self.login_times if stamp > cutoff]
        self.switch_times = [stamp for stamp in self.switch_times if stamp > cutoff]

    def _open_circuit(self, reason):
        self._prune()
        now = self.now_fn()
        self.circuit_open = True
        self.circuit_open_until = now + self.circuit_open_seconds
        self.circuit_open_reason = reason
        self.recovery_probe_pending = False
        self.logger(
            "ERROR",
            "CIRCUIT_OPEN 熔断已开启: reason=%s cooldown=%ds logins=%d/%d switches=%d/%d window=%ds (停止自动重认证与切网)"
            % (reason, self.circuit_open_seconds, len(self.login_times),
               self.max_logins_per_window, len(self.switch_times),
               self.max_switches_per_window, self.login_window_seconds),
        )

    def is_circuit_open(self):
        """返回 (是否熔断中, 剩余冷却秒数, 熔断原因)；到期自动解除并置位单次恢复探测。"""
        if not self.circuit_open:
            return False, 0, ""
        now = self.now_fn()
        if now >= self.circuit_open_until:
            reason = self.circuit_open_reason
            self.circuit_open = False
            self.circuit_open_until = 0.0
            self.circuit_open_reason = ""
            self._prune()
            self.recovery_probe_pending = (
                len(self.login_times) >= self.max_logins_per_window
                or len(self.switch_times) >= self.max_switches_per_window
            )
            self.logger(
                "INFO",
                "CIRCUIT_OPEN 熔断已解除: trigger=cooldown_expired detail=%s，执行单次恢复探测" % reason,
            )
            return False, 0, ""
        remaining = max(0, int(round(self.circuit_open_until - now)))
        return True, remaining, self.circuit_open_reason

    def notify_link_reconnected(self, channel, old_ip, new_ip):
        """检测到物理链路/IP 恢复事件时，提前解除 CIRCUIT_OPEN 并允许单次恢复探测。"""
        if not self.circuit_open:
            return False
        self.circuit_open = False
        self.circuit_open_until = 0.0
        self.circuit_open_reason = ""
        self.recovery_probe_pending = True
        self.logger(
            "INFO",
            "CIRCUIT_OPEN 熔断已解除: trigger=link_reconnect channel=%s ip=%s->%s，执行单次恢复探测"
            % (channel, old_ip or "none", new_ip),
        )
        return True

    def can_switch(self, target_channel=""):
        open_now, remaining, reason = self.is_circuit_open()
        if open_now:
            return False, "CIRCUIT_OPEN 熔断冷却中 (%ds): %s" % (remaining, reason)
        self._prune()
        if len(self.switch_times) >= self.max_switches_per_window:
            reason = "switch_limit_reached (%d/%d in %ds, target=%s)" % (
                len(self.switch_times), self.max_switches_per_window,
                self.login_window_seconds, target_channel or "?")
            self._open_circuit(reason)
            return False, "CIRCUIT_OPEN 切换频次达上限: %s" % reason
        return True, ""

    def record_switch(self):
        self._prune()
        self.switch_times.append(self.now_fn())

    def can_login(self, channel):
        open_now, remaining, reason = self.is_circuit_open()
        if open_now:
            return False, "CIRCUIT_OPEN 熔断冷却中 (%ds): %s" % (remaining, reason)
        self._prune()
        if self.now_fn() < self.cooldown_until.get(channel, 0):
            return False, "通道 %s 冷却中至 %.1f" % (
                channel, self.cooldown_until.get(channel, 0))
        if not self.recovery_probe_pending and len(self.login_times) >= self.max_logins_per_window:
            reason = "login_limit_reached (%d/%d in %ds)" % (
                len(self.login_times), self.max_logins_per_window, self.login_window_seconds)
            self._open_circuit(reason)
            return False, "CIRCUIT_OPEN %s 秒登录窗口已达 %d 次，硬熔断" % (
                self.login_window_seconds, self.max_logins_per_window)
        return True, ""

    def record_login(self, channel):
        self._prune()
        self.login_times.append(self.now_fn())

    def record_failure(self, channel):
        streak = self.failure_streaks.get(channel, 0) + 1
        self.failure_streaks[channel] = streak
        delay = (60, 180, 600)[min(streak - 1, 2)]
        self.cooldown_until[channel] = self.now_fn() + delay
        self.logger("WARN", "通道 %s 登录失败，进入 %ds 冷却（连续 %d 次）" % (
            channel, delay, streak))
        self._prune()
        if self.recovery_probe_pending:
            self.recovery_probe_pending = False
            self._open_circuit("recovery_login_failed")
        elif len(self.login_times) >= self.max_logins_per_window:
            self._open_circuit("login_limit_reached (%d/%d in %ds)" % (
                len(self.login_times), self.max_logins_per_window, self.login_window_seconds))

    def mark_healthy(self, channel):
        self.failure_streaks.pop(channel, None)
        self.cooldown_until.pop(channel, None)
        self.defer_cycles.pop(channel, None)
        self.recovery_probe_pending = False

    def before_login(self, channel, local_ip, settings, *, probe_fn=None):
        """返回 (允许登录, 原因, 已由其他设备恢复在线)。"""
        allowed, reason = self.can_login(channel)
        if not allowed:
            return False, reason, False

        is_nat = bool(nau_core and nau_core._is_nat_private_ip(local_ip))
        mode = str(settings.get("WIRED_AUTH_MODE", "auto") or "auto").strip().lower()
        if channel == "wired" and mode == "passive":
            return False, "有线被动观察模式 (passive)，禁止在有线口发起门户认证", False
        if channel == "wired" and is_nat and mode == "standby":
            count = self.defer_cycles.get(channel, 0) + 1
            self.defer_cycles[channel] = count
            limit = max(0, int(settings.get("STANDBY_DEFER_CYCLES", 2) or 0))
            if count <= limit:
                return False, "有线 NAT 备用模式礼让路由器内设备（%d/%d）" % (count, limit), False

        try:
            jitter = float(settings.get("LOGIN_JITTER_SECONDS", 3.0) or 0)
        except (TypeError, ValueError):
            jitter = 3.0
        if channel == "wired" and is_nat and jitter > 0:
            delay = max(0.0, float(self.random_fn(0, jitter)))
            self.sleep_fn(delay)
            probe = probe_fn or check_external_probe
            urls = _effective_detect_urls(settings.get("DETECT_URL", ""), settings)
            if len(urls) == 1:
                try:
                    ok, message = probe(urls[0], source_ip=local_ip)
                except Exception as exc:
                    ok, message = False, str(exc)
            else:
                ok, message = check_external_probes(urls, source_ip=local_ip, probe_fn=probe)
            if ok:
                self.mark_healthy(channel)
                return False, "错峰复核已恢复在线，跳过登录: %s" % message, True
        return True, "", False


def build_auth_config(portal_ip, settings):
    """
    把 settings 组装成 nau_auth.AuthConfig。

    只做字段映射，不含任何认证逻辑；use_proxy 与 max_captcha_retry 来自
    [cas] 段或 NAU_USE_PROXY 环境变量（需求 1/需求 2）。
    """
    if nau_auth is None:
        raise RuntimeError("nau_auth 不可用: %s" % (AUTH_IMPORT_ERROR,))
    return nau_auth.AuthConfig(
        username=(settings.get("USERNAME") or "").strip(),
        password=(settings.get("PASSWORD") or "").strip(),
        cas_base=(settings.get("CAS_BASE") or _CAS_DEFAULT_BASE),
        client_id=(settings.get("OAUTH_CLIENT_ID") or _CAS_DEFAULT_CLIENT_ID),
        oauth_callback=(settings.get("OAUTH_CALLBACK") or _CAS_DEFAULT_OAUTH_CB),
        portal_ip=portal_ip,
        ac_ip=(settings.get("WLAN_AC_IP") or DEFAULT_AC_IP),
        ac_name=(settings.get("WLAN_AC_NAME") or DEFAULT_AC_NAME),
        max_captcha_retry=int(settings.get("MAX_CAPTCHA_RETRY", 15) or 15),
        use_proxy=bool(settings.get("CAS_USE_PROXY", False)),
        cookie_file=(settings.get("COOKIE_FILE") or ""),
    )

def portal_login(portal_ip, local_ip, settings, bind_source=True, *, sleep_fn=None,
                 probe_fn=None, portal_check_fn=None):
    """
    门户登录：进程内调用 nau_auth.login(cfg, source_ip=local_ip)（需求 5+9）。

    为什么不再 subprocess 调 nau_portal_login.py：
      a) 子进程无法把 CAS 请求绑定到指定源 IP，WLAN 掉线时会从有线出口走，
         结果在**错误的 IP** 上完成认证，本机依旧不通；
      b) 子进程依赖部署目录里存在该脚本，部署不全时登录直接失效。
    进程内调用同时解决这两个问题，并与 Linux 守护共用同一套认证实现。

    注意：无论 bind_source 取值，都恒定传 source_ip=local_ip —— 登录必须针对
    该 IP 完成认证（门户按来源 IP 关联会话，F1/F10）。
    bind_source 保留只为兼容旧调用签名；默认值必须是 True，与
    check_portal_online(bind_source=True) 保持一致，避免将来省略参数时
    静默退化为不绑源（那正是需求 4 要根治的 bug 形态）。

    返回 (ok, msg)。依赖缺失、凭据缺失、异常一律返回 (False, 明确原因)，绝不外抛。
    """
    if nau_auth is None:
        return False, ("CAS 认证模块不可用（缺 nau_auth 或第三方依赖）: %s"
                       % (AUTH_IMPORT_ERROR,))

    account = (settings.get("USERNAME") or "").strip()
    password = (settings.get("PASSWORD") or "").strip()
    if not account or not password:
        return False, "login aborted: NAU_USERNAME or NAU_PASSWORD not configured"
    if not local_ip:
        return False, "login aborted: 未取得本机源 IP，无法定向认证"

    try:
        cfg = build_auth_config(portal_ip, settings)
    except Exception as exc:
        return False, "构建认证配置失败: %s" % exc

    try:
        result = nau_auth.login(cfg, source_ip=local_ip)
    except Exception as exc:
        return False, "CAS 认证调用异常: %s" % exc

    ok = bool(getattr(result, "ok", False))
    msg = str(getattr(result, "msg", "") or "")
    detail = getattr(result, "detail", {}) or {}
    verified = detail.get("verified")
    verify_reason = detail.get("verify_reason", "")
    attempts = detail.get("attempts") or []

    if ok:
        if verified is True:
            return True, "CAS 登录成功: %s；门户已确认在线；尝试 %d 次" % (
                msg, len(attempts) or 1)

        # CAS 取票不等于门户放行。等待一次短同步期，再用绑源外网探针/门户复核。
        (sleep_fn or time.sleep)(1.5)
        probe = probe_fn or check_external_probe
        try:
            probe_ok, probe_msg = probe(
                settings.get("DETECT_URL", ""), source_ip=local_ip, timeout=5)
        except Exception as exc:
            probe_ok, probe_msg = False, str(exc)
        if probe_ok:
            return True, "CAS 登录成功: %s；外网探针已放行（%s）；尝试 %d 次" % (
                msg, probe_msg, len(attempts) or 1)

        portal_check = portal_check_fn or check_portal_online
        try:
            state, _row, portal_msg = portal_check(
                portal_ip, local_ip, bind_source=True, settings=settings)
        except Exception as exc:
            state, portal_msg = QUERY_ERROR, str(exc)
        if state == SESSION_ACTIVE:
            return True, "CAS 登录成功: %s；门户已确认在线（%s）；尝试 %d 次" % (
                msg, portal_msg, len(attempts) or 1)

        detail["verified"] = False
        detail["verify_reason"] = "%s; probe=%s; portal=%s" % (
            verify_reason or "未确认", probe_msg, portal_msg)
        return False, "CAS 已取票但门户未放行且外网探针不通: %s" % detail["verify_reason"]

    last_reason = ""
    if attempts:
        last_reason = str(attempts[-1].get("reason", ""))
    return False, "CAS 登录失败: %s%s" % (msg, ("；末次原因: %s" % last_reason) if last_reason else "")

class WindowsFailoverController:
    """Windows 双通道状态机：有线优先、劣化防抖、无线兜底与单会话收敛。"""

    def __init__(self, *, guard=None, now_fn=None, sleep_fn=None, random_fn=None,
                 adapter_fn=None, wlan_detail_fn=None, evaluate_fn=None,
                 login_fn=None, probe_fn=None, portal_check_fn=None,
                 metric_fn=None, cleanup_fn=None, connect_fn=None,
                 disconnect_fn=None, mac_fn=None, logger=None):
        self._auto_guard = guard is None
        self.guard = guard or WindowsLoginGuard(
            now_fn=now_fn, sleep_fn=sleep_fn, random_fn=random_fn, logger=logger)
        self.now_fn = now_fn or time.monotonic
        self.sleep_fn = sleep_fn or time.sleep
        self.random_fn = random_fn or random.uniform
        self.adapter_fn = adapter_fn
        self.wlan_detail_fn = wlan_detail_fn
        self.evaluate_fn = evaluate_fn
        self.login_fn = login_fn
        self.probe_fn = probe_fn
        self.portal_check_fn = portal_check_fn
        self.metric_fn = metric_fn
        self.cleanup_fn = cleanup_fn
        self.connect_fn = connect_fn
        self.disconnect_fn = disconnect_fn
        self.mac_fn = mac_fn
        self.logger = logger or log
        self.settings = {}
        self.wired_is_healthy = False
        self.wired_healthy_cycles = 0
        self.wired_fail_cycles = 0
        self.released_wlan_ip = None
        self._last_wlan_ip = None
        self._last_eth_ip = None
        self._active_channel = None
        self.disconnect_fail_count = 0
        self.disconnect_retry_at = None
        self.wlan_degraded_cycles = 0
        self.last_reassociate_time = 0
        self.daily_reassociate_count = 0
        self.current_day = date.today()
        self._wlan_dhcp_retries = 0
        self._waiting_wlan_dhcp = False
        self._degraded_pending = False
        self._last_step_healthy = False
        self._failure_streak = 0
        self._last_wlan_cred_warning = ""
        self._passive_cleanup_skip_logged = False

    def _adapters(self):
        return (self.adapter_fn or get_all_adapters)()

    def _wlan_detail(self):
        if self.wlan_detail_fn is not None:
            return self.wlan_detail_fn()
        return get_wlan_detail(self.settings.get("WLAN_NAME", "WLAN"))

    def _reset_disconnect_backoff(self):
        self.disconnect_fail_count = 0
        self.disconnect_retry_at = None

    def _disconnect_in_backoff(self):
        return (self.disconnect_retry_at is not None
                and self.now_fn() < self.disconnect_retry_at)

    def _record_disconnect_failure(self, reason):
        self.disconnect_fail_count += 1
        delay = min(
            DISCONNECT_RETRY_BASE_SECONDS * (2 ** max(0, self.disconnect_fail_count - 1)),
            DISCONNECT_RETRY_MAX_SECONDS)
        self.disconnect_retry_at = self.now_fn() + delay
        self.logger("WARN", "%s，进入退避重试（第 %d 次失败，%ds 后重试）" % (
            reason, self.disconnect_fail_count, delay))

    def _wlan_still_connected(self, wlan_name):
        """复核 WLAN 断开结果：任一可用来源显式报 connected 即视为未断开。

        单测可能只注入 adapter_fn 或只注入 wlan_detail_fn；此时只使用已注入来源，
        避免调用未 mock 的真实系统探测污染结果。
        """
        adapter_connected = False
        detail_connected = False
        injected = self.adapter_fn is not None or self.wlan_detail_fn is not None
        if self.adapter_fn is not None or not injected:
            try:
                wlan_info = (self._adapters() or {}).get(wlan_name) or {}
                adapter_connected = wlan_info.get("state") == "connected"
            except Exception as exc:
                # 读取异常不能当作已确认断开，按仍连接进入退避重试
                self.logger("WARN", "复核 WLAN 适配器状态异常: %s" % exc)
                adapter_connected = True
        if self.wlan_detail_fn is not None or not injected:
            try:
                detail = self._wlan_detail() or {}
                detail_connected = detail.get("connected") is True
            except Exception as exc:
                self.logger("WARN", "复核 WLAN 详情异常: %s" % exc)
                detail_connected = True
        return adapter_connected or detail_connected

    def _disconnect_wlan_when_wired_healthy(self, wlan_name, wlan_profile,
                                            eth_ip, detect_url):
        if self._disconnect_in_backoff():
            self.logger("INFO", "WLAN 断开处于退避期，本轮跳过重复执行")
            return
        if not bool((self.disconnect_fn or disconnect_wlan)()):
            self._record_disconnect_failure("WLAN 断开命令失败")
            return
        self.sleep_fn(1)
        if self._wlan_still_connected(wlan_name):
            self._record_disconnect_failure("WLAN 断开命令返回成功但接口仍保持连接")
            return
        self._reset_disconnect_backoff()
        self.logger("INFO", "WLAN 已确认断开")
        probe = self.probe_fn or check_external_probe
        urls = _effective_detect_urls(detect_url, self.settings)
        if len(urls) == 1:
            probe_ok, probe_msg = probe(urls[0], source_ip=eth_ip, timeout=5)
        else:
            probe_ok, probe_msg = check_external_probes(urls, source_ip=eth_ip, timeout=5, probe_fn=probe)
        if probe_ok:
            self.logger("INFO", "WLAN 断开后有线路由外网探针正常: %s" % probe_msg)
            return
        self.logger("WARN", "WLAN 断开后有线路由外网探针失败，回滚重连 %s: %s" % (
            wlan_profile, probe_msg))
        (self.connect_fn or connect_wlan)(wlan_profile)
        self.wired_healthy_cycles = 0

    def _probe_wired_passive(self, eth_ip, detect_url, settings):
        """passive 模式专用：仅执行多点外网真实探针（绑定有线源 IP），绝不调用 online_list。"""
        probe = self.probe_fn or check_external_probe
        urls = _effective_detect_urls(detect_url, settings)
        if len(urls) == 1:
            try:
                ok, message = probe(urls[0], source_ip=eth_ip)
                return bool(ok), str(message or "")
            except Exception as exc:
                return False, "external probe error: %s" % exc
        try:
            ok, message = check_external_probes(urls, source_ip=eth_ip, probe_fn=probe)
            return bool(ok), str(message or "")
        except Exception as exc:
            return False, "external probe error: %s" % exc

    def _warn_wlan_credentials_once(self, settings):
        _u, _p, _ded, warning = _resolve_channel_credentials(settings, channel="wlan")
        if warning and warning != self._last_wlan_cred_warning:
            self._last_wlan_cred_warning = warning
            self.logger("WARN", warning)
        elif not warning:
            self._last_wlan_cred_warning = ""

    def _evaluate(self, portal_ip, local_ip, detect_url, settings):
        return (self.evaluate_fn or evaluate_link_state)(
            portal_ip, local_ip, detect_url, settings,
            probe_fn=self.probe_fn, portal_check_fn=self.portal_check_fn,
            tcp_probe_fn=getattr(nau_core, "tcp_ping_probe", None),
            sleep_fn=self.sleep_fn)

    def _metric(self, iface_name, adapter_info, metric):
        return (self.metric_fn or sync_adapter_metric)(iface_name, adapter_info, metric)

    def _cleanup(self, adapter_key, current_ip, settings):
        (self.cleanup_fn or session_cleanup)(adapter_key, current_ip, settings)

    def _login_channel(self, channel, portal_ip, local_ip, settings):
        acct_label = _mask_account(settings.get("USERNAME", ""))
        allowed, reason, already_online = self.guard.before_login(
            channel, local_ip, settings, probe_fn=self.probe_fn)
        if already_online:
            self.guard.mark_healthy(channel)
            return True, reason
        if not allowed:
            self.logger("INFO", "%s 门户登录跳过 (ip=%s, account=%s): %s" % (
                channel, local_ip, acct_label, reason))
            return False, reason
        self.guard.record_login(channel)
        login = self.login_fn or portal_login
        ok, message = login(portal_ip, local_ip, settings, bind_source=True)
        if ok:
            self.guard.mark_healthy(channel)
            self.logger("INFO", "%s 门户登录成功 (ip=%s, account=%s): %s" % (
                channel, local_ip, acct_label, message))
            return True, message
        self.guard.record_failure(channel)
        self.logger("ERROR", "%s 门户登录失败 (ip=%s, account=%s): %s" % (
            channel, local_ip, acct_label, message))
        return False, message

    def _release_wlan_session(self, settings, wlan_name, wlan_info, curr_ssid=None,
                              wlan_detail=None):
        if not settings.get("RELEASE_WLAN_SESSION_ON_WIRED_HEALTHY", True):
            return
        wlan_ip = str((wlan_info or {}).get("ip") or "")
        detail = wlan_detail if isinstance(wlan_detail, dict) else {"ssid": curr_ssid}
        if curr_ssid and not detail.get("ssid"):
            detail = dict(detail, ssid=curr_ssid)
        if not is_campus_wlan(detail, settings.get("WLAN_PROFILE", ""), wlan_ip):
            return
        if not wlan_ip or nau_core is None or nau_core._is_nat_private_ip(wlan_ip):
            return
        if wlan_ip == self.released_wlan_ip:
            return
        wlan_settings = channel_settings(settings, "wlan")
        wlan_account = wlan_settings.get("USERNAME", "")
        acct_label = _mask_account(wlan_account)
        portal_check = self.portal_check_fn or check_portal_online
        state, row, reason = portal_check(
            settings["PORTAL_IP"], wlan_ip, bind_source=True, settings=wlan_settings)
        if state == NO_SESSION:
            self.released_wlan_ip = wlan_ip
            self.logger("INFO", "无线直连会话复核已下线: channel=wlan, ip=%s, account=%s" % (
                wlan_ip, acct_label))
            return
        if state != SESSION_ACTIVE:
            self.logger("WARN", "无线直连会话释放前复核失败 (channel=wlan, ip=%s, account=%s)，暂不注销: %s" % (
                wlan_ip, acct_label, reason))
            return
        mac = (self.mac_fn or get_local_mac)(wlan_name) or (row or {}).get("online_mac", "")
        if not mac:
            self.logger("WARN", "无线直连会话 %s (account=%s) 无 MAC，拒绝注销" % (wlan_ip, acct_label))
            return
        try:
            ok, message = nau_core.logout(
                wlan_ip, mac, api_base=portal_api_base(settings),
                account=wlan_account)
        except Exception as exc:
            self.logger("WARN", "释放无线直连会话异常 (channel=wlan, ip=%s, account=%s): %s" % (
                wlan_ip, acct_label, exc))
            return
        if ok:
            self.released_wlan_ip = wlan_ip
            self.logger("INFO", "已定向释放无线直连会话 (channel=wlan, ip=%s, account=%s): %s" % (
                wlan_ip, acct_label, message))
        else:
            self.logger("WARN", "无线直连会话释放未确认 (channel=wlan, ip=%s, account=%s): %s" % (
                wlan_ip, acct_label, message))

    def _maybe_optimize_ap(self, settings, wlan_info):
        if not settings.get("ENABLE_AP_OPTIMIZE", False):
            return
        today = date.today()
        if today != self.current_day:
            self.current_day = today
            self.daily_reassociate_count = 0
        status = self._wlan_detail()
        signal = status.get("signal", 0)
        rtt = measure_gateway_rtt((wlan_info or {}).get("gateway"))
        degraded = ((signal > 0 and signal <= settings["WEAK_SIGNAL_THRESHOLD"])
                    or (rtt is not None and rtt >= settings["HIGH_RTT_THRESHOLD_MS"]))
        self.wlan_degraded_cycles = self.wlan_degraded_cycles + 1 if degraded else 0
        if self.wlan_degraded_cycles < settings["DEBOUNCE_CYCLES"]:
            return
        now = time.time()
        if (now - self.last_reassociate_time < settings["COOLDOWN_SECONDS"]
                or self.daily_reassociate_count >= settings["MAX_DAILY_REASSOCIATIONS"]):
            return
        candidates = scan_candidate_aps(settings["WLAN_PROFILE"])
        if not candidates:
            self.wlan_degraded_cycles = 0
            return
        best = candidates[0]
        if best["signal"] < signal + settings["HYSTERESIS_MARGIN"]:
            self.wlan_degraded_cycles = 0
            return
        trigger_ap_reassociate(settings["WLAN_PROFILE"])
        self.last_reassociate_time = now
        self.daily_reassociate_count += 1
        self.wlan_degraded_cycles = 0
        self.sleep_fn(3)
        new_ip = (self._adapters().get(settings["WLAN_NAME"]) or {}).get("ip")
        if new_ip:
            wlan_settings = channel_settings(settings, "wlan")
            state, _msg = self._evaluate(
                settings["PORTAL_IP"], new_ip, settings["DETECT_URL"], wlan_settings)
            if state == LINK_NEED_LOGIN:
                self._login_channel("wlan", settings["PORTAL_IP"], new_ip, wlan_settings)
            self._cleanup(settings["WLAN_NAME"], new_ip, wlan_settings)

    def step(self, settings):
        """执行一个完整调度周期；任一通道可用返回 True。"""
        self.settings = settings
        self._failure_streak = 0 if self._last_step_healthy else self._failure_streak + 1
        self._waiting_wlan_dhcp = False
        self._degraded_pending = False
        if self._auto_guard:
            self.guard.login_window_seconds = max(
                1, int(settings.get("LOGIN_WINDOW_SECONDS", 600) or 600))
            self.guard.max_logins_per_window = max(
                1, int(settings.get("MAX_LOGINS_PER_WINDOW", 3) or 3))
            self.guard.max_switches_per_window = max(
                1, int(settings.get("MAX_SWITCHES_PER_WINDOW", 2) or 2))
            self.guard.circuit_open_seconds = max(
                1, int(settings.get("CIRCUIT_OPEN_SECONDS", 600) or 600))
        eth_name = settings["ETH_NAME"]
        wlan_name = settings["WLAN_NAME"]
        wlan_profile = settings["WLAN_PROFILE"]
        portal_ip = settings["PORTAL_IP"]
        detect_url = settings["DETECT_URL"]
        wired_mode = _normalize_wired_auth_mode(settings.get("WIRED_AUTH_MODE", "auto"))
        self._warn_wlan_credentials_once(settings)
        wlan_settings = channel_settings(settings, "wlan")
        wlan_acct_label = _mask_account(wlan_settings.get("USERNAME", ""))
        adapters = self._adapters()
        eth_info = adapters.get(eth_name, {"state": "disconnected", "ip": None})
        wlan_info = adapters.get(wlan_name, {"state": "disconnected", "ip": None})
        current_eth_ip = str((eth_info or {}).get("ip") or "") if eth_info.get("state") == "connected" else ""
        current_wlan_ip = str((wlan_info or {}).get("ip") or "")

        if self._last_eth_ip is not None and current_eth_ip and current_eth_ip != self._last_eth_ip:
            self.guard.notify_link_reconnected("wired", self._last_eth_ip, current_eth_ip)
        self._last_eth_ip = current_eth_ip

        if current_wlan_ip != self._last_wlan_ip:
            if self._last_wlan_ip is not None and current_wlan_ip:
                self.guard.notify_link_reconnected("wlan", self._last_wlan_ip, current_wlan_ip)
            self.released_wlan_ip = None
            self._last_wlan_ip = current_wlan_ip
            self._reset_disconnect_backoff()
        if wlan_info.get("state") != "connected":
            self._reset_disconnect_backoff()

        if hasattr(self.guard, "is_circuit_open"):
            circuit_open, remaining, reason = self.guard.is_circuit_open()
            if circuit_open:
                self.logger(
                    "WARN",
                    "CIRCUIT_OPEN 熔断冷却中: reason=%s remaining=%ds logins=%d/%d switches=%d/%d (跳过自动重认证与切网)"
                    % (reason, remaining, len(getattr(self.guard, "login_times", ())),
                       getattr(self.guard, "max_logins_per_window", 0),
                       len(getattr(self.guard, "switch_times", ())),
                       getattr(self.guard, "max_switches_per_window", 0)),
                )
                return self._step_result(False)

        wired_healthy = False
        degraded_pending = False
        if eth_info.get("state") == "connected" and eth_info.get("ip"):
            if wired_mode == "passive":
                probe_ok, probe_msg = self._probe_wired_passive(
                    eth_info["ip"], detect_url, settings)
                if probe_ok:
                    wired_healthy = True
                else:
                    self.wired_fail_cycles += 1
                    threshold = max(1, int(settings.get("FAIL_THRESHOLD", 2) or 2))
                    if self.wired_is_healthy and self.wired_fail_cycles < threshold:
                        degraded_pending = True
                        wired_healthy = self.wired_is_healthy
                    self.logger(
                        "WARN",
                        "有线被动观察外网探针失败 (%d/%d, mode=passive, ip=%s): %s；不发起有线认证"
                        % (self.wired_fail_cycles, threshold, eth_info["ip"], probe_msg),
                    )
            else:
                state, reason = self._evaluate(portal_ip, eth_info["ip"], detect_url, settings)
                if state == LINK_HEALTHY:
                    wired_healthy = True
                elif state == LINK_NEED_LOGIN:
                    wired_healthy, _reason = self._login_channel(
                        "wired", portal_ip, eth_info["ip"], settings)
                else:
                    self.wired_fail_cycles += 1
                    threshold = max(1, int(settings.get("FAIL_THRESHOLD", 2) or 2))
                    if self.wired_is_healthy and self.wired_fail_cycles < threshold:
                        degraded_pending = True
                        wired_healthy = self.wired_is_healthy
                    self.logger("WARN", "有线通道劣化 (%d/%d): %s; %s" % (
                        self.wired_fail_cycles, threshold, state, reason))
        else:
            self.wired_fail_cycles = 0

        if degraded_pending:
            self._degraded_pending = True
            self.wired_is_healthy = wired_healthy
            return self._step_result(wired_healthy)

        if wired_healthy:
            switching_back = self._active_channel == "wlan"
            if switching_back and hasattr(self.guard, "can_switch"):
                can_sw, sw_reason = self.guard.can_switch("wired")
                if not can_sw:
                    self.logger("WARN", "有线回切被拦截: %s" % sw_reason)
                    return self._step_result(False)
                self.guard.record_switch()
            self._active_channel = "wired"
            self.wired_is_healthy = True
            self.wired_fail_cycles = 0
            self.wired_healthy_cycles += 1
            self.guard.mark_healthy("wired")
            if switching_back:
                self.logger("INFO", "有线恢复并切回主通道: channel=wired, ip=%s, mode=%s, wlan_account=%s" % (
                    eth_info["ip"], wired_mode, wlan_acct_label))
            if settings.get("MANAGE_ROUTE_METRIC", True):
                self._metric(eth_name, eth_info, 25)
                if wlan_info.get("state") == "connected" and wlan_info.get("ip"):
                    self._metric(wlan_name, wlan_info, 45)
            if wired_mode == "passive":
                if not self._passive_cleanup_skip_logged:
                    self._passive_cleanup_skip_logged = True
                    self.logger("INFO", "wired_auth_mode=passive，跳过有线口基于账号的会话清理")
            else:
                self._cleanup(eth_name, eth_info["ip"], settings)
            wlan_detail = self._wlan_detail()
            curr_ssid = wlan_detail.get("ssid")
            wlan_ip = str((wlan_info or {}).get("ip") or "")
            stable_target = max(1, int(settings.get("WIRED_STABLE_CYCLES", 2) or 2))
            if self.wired_healthy_cycles <= stable_target or self.wired_healthy_cycles % 20 == 0:
                self.logger("INFO", "WIRED OK (ip=%s, mode=%s, stable_cycles=%d/%d)" % (
                    eth_info["ip"], wired_mode, self.wired_healthy_cycles, stable_target))
            if self.wired_healthy_cycles >= stable_target:
                self._release_wlan_session(settings, wlan_name, wlan_info, curr_ssid,
                                           wlan_detail=wlan_detail)
                if settings.get("DISCONNECT_WLAN_WHEN_WIRED_HEALTHY", False):
                    may_disconnect = (settings.get("ALLOW_OVERRIDE_OTHER_SSID", False)
                                      or is_campus_wlan(wlan_detail, wlan_profile, wlan_ip))
                    if wlan_info.get("state") == "connected" and may_disconnect:
                        self._disconnect_wlan_when_wired_healthy(
                            wlan_name, wlan_profile, eth_info["ip"], detect_url)
            return self._step_result(True)

        entering_wlan = self._active_channel != "wlan"
        if self._active_channel == "wired" and hasattr(self.guard, "can_switch"):
            can_sw, sw_reason = self.guard.can_switch("wlan")
            if not can_sw:
                self.logger("WARN", "切往无线兜底被拦截: %s" % sw_reason)
                return self._step_result(False)
            self.guard.record_switch()
        self._active_channel = "wlan"
        if entering_wlan:
            self.logger("INFO", "切入无线兜底通道: channel=wlan, wired_mode=%s, wlan_ip=%s, account=%s" % (
                wired_mode, current_wlan_ip or "pending", wlan_acct_label))
        self.wired_is_healthy = False
        self.wired_healthy_cycles = 0
        self._reset_disconnect_backoff()
        if settings.get("MANAGE_ROUTE_METRIC", True):
            if eth_info.get("state") == "connected" and eth_info.get("ip"):
                self._metric(eth_name, eth_info, 80)
            if wlan_info.get("state") == "connected" and wlan_info.get("ip"):
                self._metric(wlan_name, wlan_info, 25)

        wlan_detail = self._wlan_detail()
        curr_ssid = wlan_detail.get("ssid")
        wlan_connected = bool(wlan_detail.get("connected"))
        wlan_ip = str((wlan_info or {}).get("ip") or "")
        is_campus = is_campus_wlan(wlan_detail, wlan_profile, wlan_ip)
        known_name = (str(wlan_detail.get("ssid") or "").strip()
                      or str(wlan_detail.get("profile") or "").strip())
        if (wlan_connected and not is_campus and not known_name
                and not settings.get("ALLOW_OVERRIDE_OTHER_SSID", False)):
            self._wlan_dhcp_retries = 0
            if wlan_info.get("state") == "connected" and wlan_ip:
                probe = self.probe_fn or check_external_probe
                probe_ok, probe_msg = probe(detect_url, source_ip=wlan_ip)
                if probe_ok:
                    self.released_wlan_ip = None
                    self.guard.mark_healthy("wlan")
                    self.logger("INFO", "尊重用户当前 Wi-Fi 未知，外网已连通: %s" % probe_msg)
                    return self._step_result(True)
            self.logger("WARN", "当前 Wi-Fi 已连接但 SSID 未知，仅探测并保持等待")
            return self._step_result(False)

        if (wlan_connected and not is_campus and known_name
                and not settings.get("ALLOW_OVERRIDE_OTHER_SSID", False)):
            self._wlan_dhcp_retries = 0
            if wlan_info.get("state") == "connected" and wlan_ip:
                probe = self.probe_fn or check_external_probe
                probe_ok, probe_msg = probe(detect_url, source_ip=wlan_ip)
                if probe_ok:
                    self.released_wlan_ip = None
                    self.guard.mark_healthy("wlan")
                    self.logger("INFO", "尊重用户当前 Wi-Fi %s，外网已连通: %s" % (
                        known_name, probe_msg))
                    return self._step_result(True)
                if nau_core is not None and nau_core._is_nat_private_ip(wlan_ip):
                    portal_check = self.portal_check_fn or check_portal_online
                    state, _row, reason = portal_check(
                        portal_ip, wlan_ip, bind_source=True, settings=wlan_settings)
                    if state == NO_SESSION:
                        ok, _msg = self._login_channel("wlan", portal_ip, wlan_ip, wlan_settings)
                        return self._step_result(ok)
                self.logger("WARN", "用户当前 Wi-Fi %s 不通且不是可登录的路由器内网，保持等待: %s" % (
                    known_name or "未知", probe_msg))
            return self._step_result(False)

        if not wlan_connected or not is_campus:
            self._wlan_dhcp_retries += 1
            self._waiting_wlan_dhcp = True
            (self.connect_fn or connect_wlan)(wlan_profile)
            for _ in range(5):
                self.sleep_fn(2)
                adapters = self._adapters()
                wlan_info = adapters.get(wlan_name, {"state": "disconnected", "ip": None})
                if wlan_info.get("state") == "connected" and wlan_info.get("ip"):
                    self._wlan_dhcp_retries = 0
                    self._waiting_wlan_dhcp = False
                    break

        wlan_ip = (wlan_info or {}).get("ip")
        if wlan_info.get("state") != "connected" or not wlan_ip:
            self.logger("WARN", "WLAN 正在关联或尚未取得 IPv4，等待下一周期")
            return self._step_result(False)
        if settings.get("MANAGE_ROUTE_METRIC", True):
            self._metric(wlan_name, wlan_info, 25)
        self.released_wlan_ip = None
        state, reason = self._evaluate(portal_ip, wlan_ip, detect_url, wlan_settings)
        if state == LINK_HEALTHY:
            self.guard.mark_healthy("wlan")
        elif state == LINK_NEED_LOGIN:
            ok, _reason = self._login_channel("wlan", portal_ip, wlan_ip, wlan_settings)
            if not ok:
                return self._step_result(False)
        else:
            self.logger("WARN", "无线通道 %s (ip=%s, account=%s): %s；本轮不重复登录" % (
                state, wlan_ip, wlan_acct_label, reason))
            return self._step_result(False)
        self._cleanup(wlan_name, wlan_ip, wlan_settings)
        self._maybe_optimize_ap(settings, wlan_info)
        return self._step_result(True)

    def _step_result(self, healthy):
        self._last_step_healthy = bool(healthy)
        return bool(healthy)

    def next_sleep_seconds(self, settings):
        if self._waiting_wlan_dhcp and self._wlan_dhcp_retries < 2:
            return 5
        if self._degraded_pending:
            return 5
        if self._last_step_healthy:
            return settings["CHECK_INTERVAL"]
        interval = max(1, int(settings.get("CHECK_INTERVAL", 30) or 30))
        return min(interval * (2 ** max(0, self._failure_streak - 1)), 120)


# ==================== 核心守护进程循环 ====================

def session_cleanup(adapter_key, current_ip, settings):
    """
    IP 交接清理（需求 13）：当本机 IP 发生变更时，**定向**注销旧 IP 的那一条会话。

    实现全部委托 nau_core.cleanup_stale：
      - 只对 state 文件里记录的历史 IP 逐条 logout(旧ip, 旧ip的mac)，每条独立复核；
      - 当前 IP 永不进入注销列表（否则会把自己踢下线）；
      - 旧 IP 的 mac 从账号在线列表里查，查不到就跳过，绝不猜测；
      - 绝不发不带 ip+mac 的 logout —— 那种调用会注销整个账号下的全部会话（F3）。
    任何异常只记日志，不影响保活主流程。
    """
    if nau_core is None:
        log("WARN", "[会话交接] nau_core 不可用，本次定向清理跳过: %s" % (CORE_IMPORT_ERROR,))
        return

    try:
        is_dedicated = bool(settings.get("_CHANNEL_DEDICATED_ACCOUNT", False))
        nau_core.cleanup_stale(
            adapter_key,
            current_ip,
            state_path=settings.get("STATE_PATH", ""),
            api_base=portal_api_base(settings),
            account=(settings.get("USERNAME") or "").strip(),
            enabled=bool(settings.get("ENABLE_SESSION_CLEANUP", True)),
            recent_max=int(settings.get("RECENT_IPS_MAX", 5) or 5),
            logger=CoreLoggerBridge(),
            migrate_legacy=(not is_dedicated),
        )
    except Exception as e:
        log("WARN", "[会话交接] 定向清理异常，本次跳过: %s" % e)

def log_startup_banner(settings):
    """输出启动横幅：网卡、门户端点、按网卡分别取到的 MAC、依赖模块状态。"""
    log("INFO", "========================================================")
    log("INFO", "NAU-AutoLogin Daemon started (Windows Desktop)")
    log("INFO", "Config: ETH=%s, WLAN=%s, Profile=%s, wired_auth_mode=%s" % (
        settings["ETH_NAME"], settings["WLAN_NAME"], settings["WLAN_PROFILE"],
        settings.get("WIRED_AUTH_MODE", "auto")))
    if settings.get("WIRED_AUTH_MODE_WARNING"):
        log("WARN", settings["WIRED_AUTH_MODE_WARNING"])
    wlan_user, _wlan_pass, wlan_dedicated, wlan_warn = _resolve_channel_credentials(
        settings, channel="wlan")
    acct_summary = _mask_account(settings.get("USERNAME", ""))
    if wlan_dedicated:
        acct_summary += ", WlanUser=%s(dedicated)" % _mask_account(wlan_user)
    log("INFO", "Portal IP=%s, API=%s, AC=%s, User=%s" % (
        settings["PORTAL_IP"], settings["PORTAL_API"],
        settings["WLAN_AC_IP"], acct_summary))
    if wlan_warn:
        log("WARN", wlan_warn)
    # MAC 按网卡名分别取值（F12：uuid.getnode() 在双网卡机器上会取错网卡）
    log("INFO", "Local MAC: %s" % get_adapter_mac_overview(settings))
    log("INFO", "Probes: [%s]" % ", ".join(settings.get("DETECT_URLS") or (settings["DETECT_URL"],)))
    log("INFO", "Guard: max_logins=%s/%ss, max_switches=%s/%ss, circuit_open=%ss" % (
        settings["MAX_LOGINS_PER_WINDOW"], settings["LOGIN_WINDOW_SECONDS"],
        settings["MAX_SWITCHES_PER_WINDOW"], settings["LOGIN_WINDOW_SECONDS"],
        settings["CIRCUIT_OPEN_SECONDS"]))
    log("INFO", "AP Optimize Enabled=%s (weak_threshold=%s%%, hysteresis=%s%%)" % (
        settings["ENABLE_AP_OPTIMIZE"], settings["WEAK_SIGNAL_THRESHOLD"],
        settings["HYSTERESIS_MARGIN"]))
    log("INFO", "CAS auth: use_proxy=%s, max_captcha_retry=%s, cas_base=%s" % (
        settings["CAS_USE_PROXY"], settings["MAX_CAPTCHA_RETRY"], settings["CAS_BASE"]))
    log("INFO", "Session cleanup=%s (state=%s, recent_max=%s)" % (
        settings["ENABLE_SESSION_CLEANUP"], settings["STATE_PATH"],
        settings["RECENT_IPS_MAX"]))
    if nau_core is None:
        log("ERROR", "nau_core 不可用，判活与会话清理将全部失败: %s" % (CORE_IMPORT_ERROR,))
    if nau_auth is None:
        log("ERROR", "nau_auth 不可用，自动登录将不可用: %s" % (AUTH_IMPORT_ERROR,))
    log("INFO", "========================================================")

def run_daemon():
    """主调度循环：每轮由可单测的双通道状态机完成决策。"""
    global _RUNTIME_SETTINGS
    settings = load_settings()
    _RUNTIME_SETTINGS = settings
    init_logging(settings["LOG_PATH"], settings["LOG_MAX_BYTES"], settings["LOG_BACKUP_COUNT"])

    if not acquire_single_instance_mutex():
        log("WARN", "Another instance of NAU-AutoLogin is already running. Exiting silently.")
        sys.exit(0)

    log_startup_banner(settings)
    controller = WindowsFailoverController()
    while True:
        try:
            healthy = controller.step(settings)
        except Exception as exc:
            log("ERROR", "Daemon main loop exception: %s" % exc)
            healthy = False
        time.sleep(controller.next_sleep_seconds(settings))

if __name__ == "__main__":
    run_daemon()
