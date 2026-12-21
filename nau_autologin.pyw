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
from datetime import date
import ctypes
from ctypes import wintypes
import configparser
import re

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
        PortalError,
        TransportError,
        PortalRejected,
    )
except Exception:  # nau_core 缺失时用契约默认值兜底，保证本模块始终可导入
    DEFAULT_PORTAL_IP = "10.255.252.12"
    DEFAULT_PORTAL_API = "http://10.255.252.12:803/eportal/portal/"
    DEFAULT_AC_IP = "10.255.255.22"
    DEFAULT_AC_NAME = "bras"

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

def load_settings():
    """
    加载 config.ini 配置项，并结合环境变量中的敏感认证凭据。

    2026-12 配置清理 (需求 12):
      - 删除已无意义的 DOMAIN (项目内已无明文 legacy 登录)
      - 新增 STATE_PATH (会话交接状态文件) / CAS_USE_PROXY / MAX_CAPTCHA_RETRY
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

    # 提取合并配置
    settings = {
        # 认证凭据 (优先从环境变量读取)
        "USERNAME": os.environ.get("NAU_USERNAME", "").strip(),
        "PASSWORD": os.environ.get("NAU_PASSWORD", "").strip(),
        "PORTAL_IP": (os.environ.get("NAU_PORTAL_IP", "").strip() or DEFAULT_PORTAL_IP),
        # 深澜 eportal API 基址（2026-12-01 实测：门户从 10.255.254.23 迁到 10.255.252.12:803）
        "PORTAL_API": (os.environ.get("NAU_PORTAL_API", "").strip() or DEFAULT_PORTAL_API),
        # 认证服务器（AC）IP/名称，出现在 a79.htm 的 wlanacip 参数里
        "WLAN_AC_IP": (os.environ.get("NAU_WLAN_AC_IP", "").strip() or DEFAULT_AC_IP),
        "WLAN_AC_NAME": (os.environ.get("NAU_WLAN_AC_NAME", "").strip() or DEFAULT_AC_NAME),
        "DETECT_URL": (os.environ.get("NAU_DETECT_URL", "").strip()
                       or "http://connect.rom.miui.com/generate_204"),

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
        "DISCONNECT_WLAN_WHEN_WIRED_HEALTHY": cfg.getboolean("failover", "disconnect_wlan_when_wired_healthy", fallback=True),
        "WIRED_STABLE_CYCLES": cfg.getint("failover", "wired_stable_cycles", fallback=2),
        "ALLOW_OVERRIDE_OTHER_SSID": cfg.getboolean("failover", "allow_override_other_ssid", fallback=False),
        "MANAGE_ROUTE_METRIC": cfg.getboolean("failover", "manage_route_metric", fallback=True),

        # AP 优选
        "ENABLE_AP_OPTIMIZE": cfg.getboolean("ap_optimization", "enable_ap_optimize", fallback=True),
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
              f"-AddressFamily IPv4 -Metric {metric} -ErrorAction Stop | Out-Null")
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
        for enc in ["utf-8", "gbk", "cp936"]:
            try:
                return p.returncode, p.stdout.decode(enc)
            except UnicodeDecodeError:
                continue
        return p.returncode, p.stdout.decode("utf-8", errors="replace")
    except Exception as e:
        return -1, str(e)

def get_wlan_detail():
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
    rc, out = run_silent_cmd(["netsh", "wlan", "show", "interfaces"])
    if rc == 0:
        for line in out.splitlines():
            line = line.strip()
            if not line or ":" not in line:
                continue
            k, v = [x.strip() for x in line.split(":", 1)]
            k_lower = k.lower()
            
            if k_lower in ("state", "状态"):
                res["connected"] = ("connected" in v.lower() or "已连接" in v)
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
    if not res["connected"] or not res["ssid"]:
        try:
            rc2, out2 = run_silent_cmd(["powershell", "-NoProfile", "-Command", "(Get-NetConnectionProfile -InterfaceAlias WLAN -ErrorAction SilentlyContinue).Name"], timeout=4)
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

    try:
        online, row, reason = nau_core.is_online(local_ip, api_base=api_base, source_ip=src)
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

def portal_login(portal_ip, local_ip, settings, bind_source=True):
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
            suffix = "门户已确认在线"
        elif verified is False:
            suffix = "CAS 已取票但门户判活仍为离线（%s），以探针结果为准" % verify_reason
        else:
            suffix = "门户判活未确认（%s）" % (verify_reason or "查询失败")
        return True, "CAS 登录成功: %s；%s；尝试 %d 次" % (msg, suffix, len(attempts) or 1)

    last_reason = ""
    if attempts:
        last_reason = str(attempts[-1].get("reason", ""))
    return False, "CAS 登录失败: %s%s" % (msg, ("；末次原因: %s" % last_reason) if last_reason else "")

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
        nau_core.cleanup_stale(
            adapter_key,
            current_ip,
            state_path=settings.get("STATE_PATH", ""),
            api_base=portal_api_base(settings),
            account=(settings.get("USERNAME") or "").strip(),
            enabled=bool(settings.get("ENABLE_SESSION_CLEANUP", True)),
            recent_max=int(settings.get("RECENT_IPS_MAX", 5) or 5),
            logger=CoreLoggerBridge(),
        )
    except Exception as e:
        log("WARN", "[会话交接] 定向清理异常，本次跳过: %s" % e)

def log_startup_banner(settings):
    """输出启动横幅：网卡、门户端点、按网卡分别取到的 MAC、依赖模块状态。"""
    log("INFO", "========================================================")
    log("INFO", "NAU-AutoLogin Daemon started (Windows Desktop)")
    log("INFO", "Config: ETH=%s, WLAN=%s, Profile=%s" % (
        settings["ETH_NAME"], settings["WLAN_NAME"], settings["WLAN_PROFILE"]))
    log("INFO", "Portal IP=%s, API=%s, AC=%s, User=%s" % (
        settings["PORTAL_IP"], settings["PORTAL_API"],
        settings["WLAN_AC_IP"], settings["USERNAME"]))
    # MAC 按网卡名分别取值（F12：uuid.getnode() 在双网卡机器上会取错网卡）
    log("INFO", "Local MAC: %s" % get_adapter_mac_overview(settings))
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
    """主调度循环"""
    global _RUNTIME_SETTINGS
    settings = load_settings()
    _RUNTIME_SETTINGS = settings
    init_logging(settings["LOG_PATH"], settings["LOG_MAX_BYTES"], settings["LOG_BACKUP_COUNT"])

    if not acquire_single_instance_mutex():
        log("WARN", "Another instance of NAU-AutoLogin is already running. Exiting silently.")
        sys.exit(0)

    log_startup_banner(settings)

    check_interval = settings["CHECK_INTERVAL"]
    wired_stable_target = settings["WIRED_STABLE_CYCLES"]
    disconnect_wlan_on_wired = settings["DISCONNECT_WLAN_WHEN_WIRED_HEALTHY"]
    allow_override_other_ssid = settings["ALLOW_OVERRIDE_OTHER_SSID"]
    manage_route_metric = settings["MANAGE_ROUTE_METRIC"]

    wired_healthy_cycles = 0
    wired_query_err_count = 0
    backoff = check_interval

    # AP 优选状态跟踪
    wlan_degraded_cycles = 0
    last_reassociate_time = 0
    daily_reassociate_count = 0
    current_day = date.today()

    while True:
        try:
            # 每日重选计数器重置
            today = date.today()
            if today != current_day:
                current_day = today
                daily_reassociate_count = 0

            eth_name = settings["ETH_NAME"]
            wlan_name = settings["WLAN_NAME"]
            wlan_profile = settings["WLAN_PROFILE"]
            portal_ip = settings["PORTAL_IP"]
            detect_url = settings["DETECT_URL"]

            # 1. 毫秒级内存直读网卡信息
            all_adapters = get_all_adapters()
            eth_info = all_adapters.get(eth_name, {"state": "disconnected", "ip": None, "gateway": None})
            wlan_info = all_adapters.get(wlan_name, {"state": "disconnected", "ip": None, "gateway": None})

            wired_is_healthy = False

            # ----------------- 步骤 1: 评估有线网络 -----------------
            if eth_info["state"] == "connected" and eth_info["ip"]:
                eth_ip = eth_info["ip"]
                # 需求 4：判活必须绑有线源 IP
                sess_state, sess, reason = check_portal_online(
                    portal_ip, eth_ip, bind_source=True, settings=settings)

                if sess_state == SESSION_ACTIVE:
                    wired_query_err_count = 0
                    probe_ok, probe_msg = check_external_probe(detect_url, source_ip=eth_ip)
                    if probe_ok:
                        wired_is_healthy = True
                    else:
                        log("WARN", "Wired portal online but external probe failed: %s" % probe_msg)
                elif sess_state == NO_SESSION:
                    wired_query_err_count = 0
                    log("WARN", "Wired link is UP (%s) but no portal session. Logging in..." % eth_ip)
                    # 需求 4/5：登录同样必须针对有线 IP 完成认证
                    ok, login_msg = portal_login(portal_ip, eth_ip, settings, bind_source=True)
                    if ok:
                        log("INFO", "Wired portal login success: %s" % login_msg)
                        probe_ok, probe_msg = check_external_probe(detect_url, source_ip=eth_ip)
                        if probe_ok:
                            wired_is_healthy = True
                    else:
                        log("ERROR", "Wired portal login failed: %s" % login_msg)
                else:
                    # QUERY_ERROR：查询失败 ≠ 掉线，前两次沿用上一状态，避免抖动触发登录
                    wired_query_err_count += 1
                    log("WARN", "Wired portal query transient error (%d/3): %s" % (
                        wired_query_err_count, reason))
                    if wired_query_err_count < 3 and wired_healthy_cycles > 0:
                        wired_is_healthy = True

            # ----------------- 步骤 2: 有线决策与平滑回切 -----------------
            if wired_is_healthy:
                wired_healthy_cycles += 1
                backoff = check_interval
                log("INFO", "WIRED OK (ip=%s, stable_cycles=%d/%d)" % (
                    eth_info["ip"], wired_healthy_cycles, wired_stable_target))
                if manage_route_metric:
                    set_interface_metric(eth_name, 25)
                    if wlan_info["state"] == "connected":
                        set_interface_metric(wlan_name, 40)

                # IP 交接清理: 有线 IP 变更后, 定向下线旧 IP 的残留门户会话
                session_cleanup(eth_name, eth_info["ip"], settings)

                if disconnect_wlan_on_wired and wired_healthy_cycles >= wired_stable_target:
                    if wlan_info["state"] == "connected":
                        log("INFO", "Wired connection is stable. Disconnecting WLAN to prioritize wired.")
                        disconnect_wlan()

                        time.sleep(1)
                        rollback_probe_ok, rollback_msg = check_external_probe(detect_url, timeout=5)
                        if not rollback_probe_ok:
                            log("ERROR", "Post-disconnect probe failed (%s)! Instant rolling back WLAN..." % rollback_msg)
                            connect_wlan(wlan_profile)
                            wired_healthy_cycles = 0
            else:
                if wired_healthy_cycles > 0:
                    log("WARN", "Wired connection down or degraded. Resetting stable cycles.")
                wired_healthy_cycles = 0

                # ----------------- 步骤 3: 调度与保活无线网络 -----------------
                wlan_detail = get_wlan_detail()
                curr_ssid = wlan_detail.get("ssid")

                # 尊重用户手动连接的其他可用网络
                if wlan_detail["connected"] and curr_ssid and curr_ssid != wlan_profile and not allow_override_other_ssid:
                    other_ok, other_msg = check_external_probe(detect_url, timeout=6)
                    if other_ok:
                        log("INFO", "Connected to user alternative WiFi '%s' with internet. Respecting user connection." % curr_ssid)
                        backoff = check_interval
                        time.sleep(backoff)
                        continue
                    else:
                        log("WARN", "Alternative WiFi '%s' has no internet. Falling back to '%s'..." % (
                            curr_ssid, wlan_profile))

                # 若未连接目标校园网，执行连接
                if not wlan_detail["connected"] or curr_ssid != wlan_profile:
                    # 进入条件是「WLAN 未连 i-NAU」，与有线是否真断无关，
                    # 这里按实际状态区分原因，避免误导排查方向。
                    if eth_info["state"] != "connected" or not eth_info.get("ip"):
                        reason_msg = "有线链路确实断开"
                    elif not wired_is_healthy:
                        reason_msg = "有线在线但门户校验未通过 (ip=%s)" % eth_info.get("ip")
                    elif not wlan_detail["connected"]:
                        reason_msg = "WLAN 未连接（有线正常，此为无线补位）"
                    else:
                        reason_msg = "WLAN 当前连的是 '%s'，非目标 '%s'" % (curr_ssid, wlan_profile)
                    log("WARN", "%s. Connecting to wireless profile '%s'..." % (reason_msg, wlan_profile))
                    connect_wlan(wlan_profile)
                    for _ in range(5):
                        time.sleep(2)
                        all_adapters = get_all_adapters()
                        wlan_info = all_adapters.get(wlan_name, {"state": "disconnected", "ip": None, "gateway": None})
                        if wlan_info["state"] == "connected" and wlan_info["ip"]:
                            break

                # 无线 IP 与门户登录保活
                if wlan_info["state"] == "connected" and wlan_info["ip"]:
                    wlan_ip = wlan_info["ip"]
                    # 需求 4：WLAN 判活必须绑 WLAN 源 IP（本次修复的核心 bug）
                    sess_state, sess, reason = check_portal_online(
                        portal_ip, wlan_ip, bind_source=True, settings=settings)
                    wlan_online = False

                    if sess_state == SESSION_ACTIVE:
                        probe_ok, probe_msg = check_external_probe(detect_url, source_ip=wlan_ip)
                        if probe_ok:
                            log("INFO", "WLAN OK (ip=%s)" % wlan_ip)
                            wlan_online = True
                            backoff = check_interval
                        else:
                            log("WARN", "WLAN portal online but probe failed: %s" % probe_msg)
                    elif sess_state == NO_SESSION:
                        log("WARN", "WLAN is UP (%s) but not logged in. Logging in..." % wlan_ip)
                        ok, login_msg = portal_login(portal_ip, wlan_ip, settings, bind_source=True)
                        if ok:
                            log("INFO", "WLAN portal login success: %s" % login_msg)
                            probe_ok, probe_msg = check_external_probe(detect_url, source_ip=wlan_ip)
                            if probe_ok:
                                wlan_online = True
                            backoff = check_interval
                        else:
                            log("ERROR", "WLAN portal login failed: %s" % login_msg)
                            backoff = min(backoff * 2, 300)
                    else:
                        # QUERY_ERROR：查询失败不等于掉线。只有外网探针也失败，
                        # 才说明链路确实不通，此时主动尝试一次登录作为恢复手段。
                        log("WARN", "WLAN portal query transient error: %s" % reason)
                        probe_ok, _ = check_external_probe(detect_url, source_ip=wlan_ip, timeout=3)
                        if not probe_ok:
                            log("INFO", "External probe failed after portal error. Attempting login as recovery...")
                            ok, login_msg = portal_login(portal_ip, wlan_ip, settings, bind_source=True)
                            if ok:
                                log("INFO", "Recovery portal login success: %s" % login_msg)
                                backoff = check_interval

                    # IP 交接清理: 无线 IP 变更后, 定向下线旧 IP 的残留门户会话
                    if wlan_online:
                        if manage_route_metric and not wired_is_healthy:
                            set_interface_metric(eth_name, 80)
                            set_interface_metric(wlan_name, 40)
                        session_cleanup(wlan_name, wlan_ip, settings)

                    # ----------------- 步骤 4: 无线 AP 智能优选 (打破粘连) -----------------
                    if wlan_online and settings["ENABLE_AP_OPTIMIZE"]:
                        wlan_status = get_wlan_detail()
                        curr_sig = wlan_status["signal"]
                        curr_bssid = wlan_status["bssid"]
                        curr_ch = wlan_status["channel"]
                        gw_ip = wlan_info.get("gateway")
                        gw_rtt = measure_gateway_rtt(gw_ip)

                        weak_thresh = settings["WEAK_SIGNAL_THRESHOLD"]
                        high_rtt_thresh = settings["HIGH_RTT_THRESHOLD_MS"]

                        is_degraded = (curr_sig > 0 and curr_sig <= weak_thresh) or (gw_rtt is not None and gw_rtt >= high_rtt_thresh)
                        if is_degraded:
                            wlan_degraded_cycles += 1
                            log("WARN", "WLAN quality degraded (%d/%d): Signal=%s%% (ch%s), Gateway RTT=%sms" % (
                                wlan_degraded_cycles, settings["DEBOUNCE_CYCLES"], curr_sig, curr_ch, gw_rtt))
                        else:
                            wlan_degraded_cycles = 0

                        if wlan_degraded_cycles >= settings["DEBOUNCE_CYCLES"]:
                            now = time.time()
                            cooldown = settings["COOLDOWN_SECONDS"]
                            max_daily = settings["MAX_DAILY_REASSOCIATIONS"]

                            if (now - last_reassociate_time >= cooldown) and (daily_reassociate_count < max_daily):
                                log("INFO", "Scanning AP topology for SSID '%s'..." % wlan_profile)
                                candidates = scan_candidate_aps(wlan_profile)
                                best_cand = candidates[0] if candidates else None

                                if best_cand and (best_cand["signal"] >= curr_sig + settings["HYSTERESIS_MARGIN"]):
                                    log("INFO", "AP Optimization triggered: current [%s] (ch%s, %s%%) -> better [%s] (ch%s, %s%%)" % (
                                        curr_bssid, curr_ch, curr_sig,
                                        best_cand['bssid'], best_cand['channel'], best_cand['signal']))
                                    trigger_ap_reassociate(wlan_profile)
                                    last_reassociate_time = now
                                    daily_reassociate_count += 1
                                    wlan_degraded_cycles = 0

                                    # 重选后等待网络稳定并复核（复核与重登均绑新 WLAN 源 IP）
                                    time.sleep(3)
                                    new_adapters = get_all_adapters()
                                    new_wlan_ip = (new_adapters.get(wlan_name) or {}).get("ip")
                                    if new_wlan_ip:
                                        p_state, _, _ = check_portal_online(
                                            portal_ip, new_wlan_ip, bind_source=True, settings=settings)
                                        if p_state != SESSION_ACTIVE:
                                            log("INFO", "Portal session expired after AP re-association. Re-authenticating %s..." % new_wlan_ip)
                                            portal_login(portal_ip, new_wlan_ip, settings, bind_source=True)
                                        # AP 重选后立即做 IP 交接清理 (旧 IP 残留会话定向下线)
                                        session_cleanup(wlan_name, new_wlan_ip, settings)
                                    new_status = get_wlan_detail()
                                    log("INFO", "AP Optimization finished: now on [%s] ch%s, Signal=%s%%, Rate=%s/%s Mbps" % (
                                        new_status['bssid'], new_status['channel'], new_status['signal'],
                                        new_status['rx_rate'], new_status['tx_rate']))
                                else:
                                    log("INFO", "Scan complete. No candidate meets hysteresis margin (+%s%%). Retaining current AP." % settings["HYSTERESIS_MARGIN"])
                                    wlan_degraded_cycles = 0 # 重置计数，避免每个周期连续扫描
                            else:
                                log("DEBUG", "AP optimization triggered but cooldown is active or daily limit reached.")
                else:
                    log("WARN", "WLAN is associating, waiting for valid IPv4...")
                    backoff = 5

        except Exception as exc:
            log("ERROR", "Daemon main loop exception: %s" % exc)
            backoff = min(max(backoff, check_interval) * 2, 300)

        time.sleep(backoff)

if __name__ == "__main__":
    run_daemon()
