#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
南京审计大学校园网多维状态自检与 AP 优选诊断工具 (只读安全诊断)
Project: NAU-AutoLogin
Location: diagnose.py

2026-12-01 重写要点:
  1. 账号在线会话改由 nau_core.list_sessions() 提供。旧自服务门户 10.255.254.23 已完全
     不可达 (F11)，/api/selfservice/v1/online 接口随之下线；新接口字段为
     online_ip / online_mac / online_session / online_time / time_long /
     uplink_bytes / downlink_bytes，不再有 user_ipv4 整数，因此不再调用 int_to_ipv4。
  2. 判活改由 nau_core.is_online(ip, source_ip=ip) 完成，且必须绑源。
     原实现 check_portal_online(portal_ip, eth["ip"]) 未传 settings，导致
     nau_autologin 的 _RUNTIME_SETTINGS 为空、恒输出"未在线"的假结论
     (真实在线却显示离线)。本文件不再依赖任何模块级全局配置，参数全部就地组装。
  3. 有线、无线各自用自己的源 IP 独立判活与探针，互不影响 (F10)。
  4. nau_autologin 是 .pyw 且模块级调用 ctypes.WinDLL("iphlpapi.dll")，非 Windows
     导入必然失败。这里整体 try/except，Windows 专属能力 (Win32 网卡读取 / netsh WLAN
     详情 / AP 扫描) 变成可选；缺失时降级为解析 ip -o addr，或明确说明后跳过。
  5. 每处网络调用独立 try/except，单点失败不影响其余小节——诊断工具的价值在于
     尽可能多报，而不是在第一个异常处整体退出。

安全约束: 本工具只读，不触发登录、不注销任何会话。
"""

import os
import re
import sys
import http.client
import subprocess
import urllib.error
import urllib.request

# 保证以任意工作目录执行本文件时都能导入同目录下的兄弟模块
MODULE_DIR = os.path.dirname(os.path.abspath(__file__))
if MODULE_DIR not in sys.path:
    sys.path.insert(0, MODULE_DIR)

# ==================== 契约默认值 (与 nau_core / nau_auth 保持一致) ====================

DEFAULT_PORTAL_IP = "10.255.252.12"
DEFAULT_PORTAL_API = "http://10.255.252.12:803/eportal/portal/"
DEFAULT_DETECT_URL = "http://connect.rom.miui.com/generate_204"

# 判定"被劫持到认证门户"的响应特征
PORTAL_MARKERS = (
    "eportal",
    "/portal",
    "oauth",
    "cas.nau.edu.cn",
    "10.255.252.12",
    "10.255.254.23",
    "10.255.255.22",
)

# ==================== 可选依赖导入 (全部降级友好) ====================

IMPORT_ERRORS = {}


def _import_optional(module_name):
    """导入可选模块；失败时记录原因并返回 None，绝不中断本工具启动"""
    try:
        module = __import__(module_name)
        return module
    except Exception as exc:
        IMPORT_ERRORS[module_name] = "%s: %s" % (type(exc).__name__, exc)
        return None


NAU_CORE = _import_optional("nau_core")
NAU_AUTH = _import_optional("nau_auth")
NAU_AUTOLOGIN = _import_optional("nau_autologin")


# ==================== 通用输出与脱敏 ====================

def print_separator(title=""):
    """小节分隔线：标题长度自适应，保持与原工具一致的视觉结构"""
    if title:
        print("\n===== [ %s ] " % title + "=" * max(0, 65 - len(title)))
    else:
        print("=" * 75)


def mask_string(s, visible_len=3):
    """敏感串脱敏：保留前 visible_len 位，其余打星号"""
    if not s:
        return "<空/未配置>"
    s = str(s)
    if len(s) <= visible_len:
        return "***"
    return s[:visible_len] + "*" * (len(s) - visible_len)


def _run_section(func, ctx):
    """执行单个小节；任何异常只在本节内消化，保证后续小节仍能输出"""
    try:
        func(ctx)
    except Exception as exc:
        print("[本节采集异常] %s: %s" % (type(exc).__name__, exc))


# ==================== 配置组装 ====================

def _user_home_dir():
    """用户家目录 (Windows 优先 USERPROFILE，其余走 expanduser)"""
    return os.environ.get("USERPROFILE") or os.path.expanduser("~")


def _read_dotenv_into_environ():
    """把 .env 的键值补进 os.environ (不覆盖已有系统环境变量)，与守护进程同语义"""
    candidates = [
        os.path.join(MODULE_DIR, ".env"),
        os.path.join(_user_home_dir(), ".nau-autologin", ".env"),
    ]
    for path in candidates:
        if not os.path.exists(path):
            continue
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fp:
                for raw_line in fp:
                    line = raw_line.strip()
                    if not line or line.startswith("#") or "=" not in line:
                        continue
                    key, value = line.split("=", 1)
                    key = key.strip()
                    value = value.strip()
                    if (value.startswith('"') and value.endswith('"')) or \
                       (value.startswith("'") and value.endswith("'")):
                        value = value[1:-1]
                    else:
                        value = value.split("#", 1)[0].strip()
                    if key and key not in os.environ:
                        os.environ[key] = value
        except Exception:
            continue
        # 与守护进程一致：只认第一个存在的 .env
        break


def _read_config_parser():
    """读取 config.ini (脚本目录优先，其次用户目录)"""
    import configparser
    cfg = configparser.ConfigParser()
    for path in (os.path.join(MODULE_DIR, "config.ini"),
                 os.path.join(_user_home_dir(), ".nau-autologin", "config.ini")):
        if os.path.exists(path):
            try:
                cfg.read(path, encoding="utf-8")
            except Exception:
                pass
            break
    return cfg


def mask_account(account):
    """账号脱敏（例如 202612345 -> 20***45），优先委托 nau_core.mask_account。"""
    if NAU_CORE is not None and hasattr(NAU_CORE, "mask_account"):
        return NAU_CORE.mask_account(account)
    text = str(account or "").strip()
    if not text:
        return "<空/未配置>"
    if len(text) <= 2:
        return "***"
    if len(text) <= 4:
        return text[0] + "***"
    return text[:2] + "***" + text[-2:]


def resolve_wlan_account_info(settings):
    """返回 (wlan_account, is_dedicated_distinct, warning)。"""
    p_user = str((settings or {}).get("USERNAME") or "").strip()
    p_pass = str((settings or {}).get("PASSWORD") or "").strip()
    w_user = str((settings or {}).get("WLAN_USERNAME") or "").strip()
    w_pass = str((settings or {}).get("WLAN_PASSWORD") or "").strip()
    if NAU_CORE is not None and hasattr(NAU_CORE, "resolve_channel_credentials"):
        eff_user, _eff_pass, is_ded, warn = NAU_CORE.resolve_channel_credentials(
            p_user, p_pass, w_user, w_pass, channel="wlan")
    else:
        if w_user and w_pass:
            eff_user, is_ded, warn = w_user, True, ""
        elif bool(w_user) != bool(w_pass):
            eff_user, is_ded, warn = (
                p_user,
                False,
                "检测到无线独立凭据配置不完整（仅配置了 NAU_WLAN_USERNAME 或 NAU_WLAN_PASSWORD 之一），"
                "已安全回退主账号，绝不混用账号与密码",
            )
        else:
            eff_user, is_ded, warn = p_user, False, ""
    distinct = bool(is_ded and eff_user and eff_user.casefold() != p_user.casefold())
    return eff_user, distinct, warn


def _fallback_settings():
    """
    内置配置组装 (非 Windows 或 nau_autologin 导入失败时使用)。
    键名与 nau_autologin.load_settings() 完全一致，保证下游小节无需分支。
    """
    _read_dotenv_into_environ()
    cfg = _read_config_parser()
    settings = {
        "USERNAME": os.environ.get("NAU_USERNAME", "").strip(),
        "PASSWORD": os.environ.get("NAU_PASSWORD", "").strip(),
        "WLAN_USERNAME": os.environ.get("NAU_WLAN_USERNAME", "").strip(),
        "WLAN_PASSWORD": os.environ.get("NAU_WLAN_PASSWORD", "").strip(),
        "PORTAL_IP": os.environ.get("NAU_PORTAL_IP", DEFAULT_PORTAL_IP).strip() or DEFAULT_PORTAL_IP,
        "PORTAL_API": os.environ.get("NAU_PORTAL_API", DEFAULT_PORTAL_API).strip() or DEFAULT_PORTAL_API,
        "WLAN_AC_IP": os.environ.get("NAU_WLAN_AC_IP", "10.255.255.22").strip(),
        "DETECT_URL": os.environ.get("NAU_DETECT_URL", DEFAULT_DETECT_URL).strip() or DEFAULT_DETECT_URL,

        "ETH_NAME": cfg.get("adapter", "eth_name", fallback="以太网 2").strip(),
        "WLAN_NAME": cfg.get("adapter", "wlan_name", fallback="WLAN").strip(),
        "WLAN_PROFILE": cfg.get("adapter", "wlan_profile", fallback="i-NAU").strip(),

        "CHECK_INTERVAL": cfg.getint("failover", "check_interval", fallback=30),
        "WIRED_AUTH_MODE": cfg.get("failover", "wired_auth_mode", fallback="auto").strip().lower(),

        "ENABLE_AP_OPTIMIZE": cfg.getboolean("ap_optimization", "enable_ap_optimize", fallback=True),
        "WEAK_SIGNAL_THRESHOLD": cfg.getint("ap_optimization", "weak_signal_threshold", fallback=45),
        "HYSTERESIS_MARGIN": cfg.getint("ap_optimization", "hysteresis_margin", fallback=15),
        "HIGH_RTT_THRESHOLD_MS": cfg.getint("ap_optimization", "high_rtt_threshold_ms", fallback=150),

        "ENABLE_SESSION_CLEANUP": cfg.getboolean("session_mgmt", "enable_session_cleanup", fallback=True),
        "RECENT_IPS_MAX": cfg.getint("session_mgmt", "recent_ips_max", fallback=5),
    }
    return settings


def load_diagnose_settings():
    """
    返回 (settings, 来源说明)。
    优先复用 nau_autologin.load_settings() (Windows 守护的权威实现，键最全)；
    不可用时退化为内置解析，保证非 Windows 平台也能完整跑完诊断。
    """
    if NAU_AUTOLOGIN is not None:
        try:
            settings = NAU_AUTOLOGIN.load_settings()
            # 老版本配置可能缺少 PORTAL_API，补齐以适配新门户
            settings.setdefault("PORTAL_API", DEFAULT_PORTAL_API)
            settings.setdefault("PORTAL_IP", DEFAULT_PORTAL_IP)
            settings.setdefault("DETECT_URL", DEFAULT_DETECT_URL)
            return settings, "nau_autologin.load_settings()"
        except Exception as exc:
            IMPORT_ERRORS["nau_autologin.load_settings"] = "%s: %s" % (type(exc).__name__, exc)
    return _fallback_settings(), "diagnose 内置解析 (config.ini + .env)"


# ==================== 网卡信息采集 ====================

def _parse_adapters_with_ip_cmd():
    """
    非 Windows / Win32 不可用时的降级实现：解析 ip -o addr show 与 ip route show default。
    只能给出名称与 IPv4 (物理连接状态按"有地址即视为已连接"推断)，MAC 从 /sys 尽力补齐。
    """
    adapters = {}
    try:
        proc = subprocess.run(["ip", "-o", "addr", "show"],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=6)
        text = proc.stdout.decode("utf-8", errors="replace")
    except Exception:
        return {}

    for line in text.splitlines():
        match = re.match(r"^\d+:\s+([^:@\s]+)(?:@\S+)?\s+inet\s+(\d+\.\d+\.\d+\.\d+)/", line)
        if not match:
            continue
        name = match.group(1)
        ip_value = match.group(2)
        entry = adapters.setdefault(name, {
            "state": "connected",
            "ip": None,
            "all_ips": [],
            "mac": "",
            "gateway": None,
        })
        entry["all_ips"].append(ip_value)
        if entry["ip"] is None:
            entry["ip"] = ip_value

    gateway = None
    try:
        proc = subprocess.run(["ip", "route", "show", "default"],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=6)
        for line in proc.stdout.decode("utf-8", errors="replace").splitlines():
            match = re.search(r"\bvia\s+(\d+\.\d+\.\d+\.\d+)", line)
            if match:
                gateway = match.group(1)
                break
    except Exception:
        gateway = None
    if gateway:
        for entry in adapters.values():
            entry["gateway"] = gateway

    for name, entry in adapters.items():
        try:
            with open("/sys/class/net/%s/address" % name, "r", encoding="utf-8") as fp:
                entry["mac"] = fp.read().strip().lower().replace(":", "")
        except Exception:
            entry["mac"] = ""
    return adapters


def _parse_adapters_with_powershell():
    """Windows 上 Win32 直读失败时的兜底：用 PowerShell 取网卡 IPv4 与网关"""
    script = (
        "Get-NetIPConfiguration | ForEach-Object { "
        "'{0}|{1}|{2}' -f $_.InterfaceAlias, "
        "($_.IPv4Address.IPAddress | Select-Object -First 1), "
        "($_.IPv4DefaultGateway.NextHop | Select-Object -First 1) }"
    )
    adapters = {}
    try:
        proc = subprocess.run(["powershell", "-NoProfile", "-Command", script],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=8)
        text = proc.stdout.decode("utf-8", errors="replace")
    except Exception:
        return {}

    for line in text.splitlines():
        parts = line.strip().split("|")
        if len(parts) != 3 or not parts[0]:
            continue
        name = parts[0].strip()
        raw_ip = parts[1].strip()
        gateway = parts[2].strip() or None
        # 169.254.x.x 是链路本地自配置地址，与 Win32 直读口径一致地剔除，
        # 否则会把未拿到 DHCP 的网卡误当成"有可用 IP"，后续绑源判活必然失败
        ip_value = raw_ip if raw_ip and not raw_ip.startswith("169.254.") else None
        adapters[name] = {
            "state": "connected" if ip_value else "disconnected",
            "ip": ip_value,
            "all_ips": [ip_value] if ip_value else [],
            "mac": "",
            "gateway": gateway,
        }
    return adapters


def collect_adapters():
    """返回 (adapters 字典, 数据来源说明)"""
    if NAU_AUTOLOGIN is not None:
        try:
            adapters = NAU_AUTOLOGIN.get_all_adapters() or {}
            return adapters, "Win32 GetAdaptersAddresses (nau_autologin)"
        except Exception as exc:
            IMPORT_ERRORS["nau_autologin.get_all_adapters"] = "%s: %s" % (type(exc).__name__, exc)

    if os.name == "nt":
        adapters = _parse_adapters_with_powershell()
        return adapters, "PowerShell Get-NetIPConfiguration (降级)"

    adapters = _parse_adapters_with_ip_cmd()
    return adapters, "ip -o addr / ip route 解析 (降级)"


# ==================== WLAN 详情与 AP 扫描 ====================

def _empty_wlan_detail(available=True):
    """统一的 WLAN 详情结构，键名与原 get_wlan_detail() 一致，另加 available 标记"""
    return {
        "available": available,
        "connected": False,
        "ssid": None,
        "profile": None,
        "bssid": None,
        "band": None,
        "channel": None,
        "signal": 0,
        "rx_rate": 0.0,
        "tx_rate": 0.0,
    }


def _freq_to_channel_and_band(freq_mhz):
    """根据中心频率推算信道与频段"""
    try:
        freq = int(freq_mhz)
    except Exception:
        return None, None
    if 2400 <= freq <= 2500:
        return (freq - 2407) // 5, "2.4 GHz"
    if 4900 <= freq <= 5900:
        return (freq - 5000) // 5, "5 GHz"
    if 5925 <= freq <= 7125:
        return (freq - 5950) // 5, "6 GHz"
    return None, None


def _parse_wlan_detail_iw():
    """Linux 降级实现：解析 iw dev 与 iw dev <if> link"""
    detail = _empty_wlan_detail()
    interface = None
    try:
        proc = subprocess.run(["iw", "dev"], stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, timeout=5)
        for line in proc.stdout.decode("utf-8", errors="replace").splitlines():
            match = re.match(r"^\s*Interface\s+(\S+)$", line)
            if match:
                interface = match.group(1)
                break
    except Exception:
        detail["available"] = False
        return detail

    if not interface:
        detail["available"] = False
        return detail

    try:
        proc = subprocess.run(["iw", "dev", interface, "link"],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5)
        text = proc.stdout.decode("utf-8", errors="replace")
    except Exception:
        text = ""

    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("Connected to "):
            detail["connected"] = True
            detail["bssid"] = stripped.split("Connected to ", 1)[1].split()[0].lower()
        elif stripped.startswith("SSID:"):
            detail["ssid"] = stripped.split("SSID:", 1)[1].strip()
            detail["profile"] = detail["ssid"]
        elif stripped.startswith("freq:"):
            channel, band = _freq_to_channel_and_band(stripped.split("freq:", 1)[1].strip())
            detail["channel"] = channel
            detail["band"] = band
        elif stripped.startswith("signal:"):
            match = re.search(r"(-?\d+)", stripped)
            if match:
                dbm = int(match.group(1))
                # dBm -> 百分比的经验换算，与 netsh 的 Signal% 量纲对齐
                detail["signal"] = max(0, min(100, 2 * (dbm + 100)))

    if detail["connected"] and not detail["rx_rate"]:
        # iw link 里有 bitrate 行，仅作参考速率
        for line in text.splitlines():
            match = re.match(r"^\s*bitrate:\s*([\d.]+)\s*MBit/s", line.strip())
            if match:
                detail["rx_rate"] = float(match.group(1))
                detail["tx_rate"] = float(match.group(1))
                break
    return detail


def collect_wlan_detail():
    """返回 (wlan 详情字典, 数据来源说明)"""
    if NAU_AUTOLOGIN is not None:
        try:
            detail = NAU_AUTOLOGIN.get_wlan_detail()
            detail.setdefault("available", True)
            return detail, "netsh wlan show interfaces (nau_autologin)"
        except Exception as exc:
            IMPORT_ERRORS["nau_autologin.get_wlan_detail"] = "%s: %s" % (type(exc).__name__, exc)

    if os.name != "nt":
        detail = _parse_wlan_detail_iw()
        source = "iw dev link (降级)" if detail.get("available") else "当前平台无 WLAN 采集能力"
        return detail, source

    return _empty_wlan_detail(available=False), "当前平台无 WLAN 采集能力"


def collect_candidate_aps(target_ssid):
    """返回 (AP 列表, 说明)。非 Windows 无法枚举 BSSID，直接说明后跳过"""
    if NAU_AUTOLOGIN is not None:
        try:
            return NAU_AUTOLOGIN.scan_candidate_aps(target_ssid) or [], ""
        except Exception as exc:
            return [], "AP 扫描失败: %s: %s" % (type(exc).__name__, exc)
    return [], "当前平台无 AP 扫描能力 (需 Windows netsh wlan show networks)"


def measure_gateway_rtt(gateway_ip):
    """首跳网关延迟 (ms)：优先复用 nau_autologin 实现，否则用本文件的跨平台兜底"""
    if not gateway_ip:
        return None
    if NAU_AUTOLOGIN is not None:
        try:
            rtt = NAU_AUTOLOGIN.measure_gateway_rtt(gateway_ip)
            if rtt is not None:
                return rtt
        except Exception:
            pass
    return _measure_gateway_rtt_fallback(gateway_ip)


def _measure_gateway_rtt_fallback(gateway_ip):
    """跨平台 ping 兜底：Windows 用 -n/-w，类 Unix 用 -c/-W"""
    if os.name == "nt":
        command = ["ping", "-n", "1", "-w", "1000", gateway_ip]
    else:
        command = ["ping", "-c", "1", "-W", "1", gateway_ip]
    try:
        proc = subprocess.run(command, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, timeout=6)
    except Exception:
        return None
    output = proc.stdout.decode("utf-8", errors="replace") + \
        proc.stderr.decode("utf-8", errors="replace")
    if proc.returncode != 0:
        return None
    match = re.search(r"(?:time|时间)\s*[=<]\s*([\d.]+)\s*ms", output, re.IGNORECASE)
    if match:
        return float(match.group(1))
    if "<1" in output and "ms" in output:
        return 1.0
    return None


# ==================== 门户会话 / 判活 / 探针 ====================

def _human_bytes(value):
    """字节数转可读单位"""
    try:
        amount = float(value or 0)
    except Exception:
        return str(value)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if amount < 1024.0 or unit == "TB":
            return ("%d%s" % (int(amount), unit)) if unit == "B" else ("%.1f%s" % (amount, unit))
        amount /= 1024.0
    return "%.1fTB" % amount


def _human_duration_from_minutes(time_long):
    """新接口的 time_long 是分钟数，换算成中文时长"""
    try:
        total_seconds = int(time_long or 0) * 60
    except Exception:
        return str(time_long) if time_long is not None else "N/A"
    days, remain = divmod(total_seconds, 86400)
    hours, remain = divmod(remain, 3600)
    minutes, _ = divmod(remain, 60)
    if days:
        return "%d天%d时%d分" % (days, hours, minutes)
    if hours:
        return "%d时%d分" % (hours, minutes)
    return "%d分" % minutes


def render_account_sessions(rows, username):
    """
    按新接口字段渲染账号级全量在线会话。
    字段映射: online_ip / online_mac / online_session / online_time /
              time_long (分钟) / uplink_bytes / downlink_bytes
    旧的 user_ipv4 (整数) / device_name / login_time 一律不再使用，也不再调 int_to_ipv4。
    """
    print("账号 [%s] 全网在线设备数: %d" % (username, len(rows)))
    if not rows:
        print("当前账号没有任何在线会话 (全部设备均未认证或已注销)。")
        return
    for index, row in enumerate(rows, 1):
        ip_value = str(row.get("online_ip") or "").strip() or "<未知>"
        mac_value = str(row.get("online_mac") or "").strip().lower() or "<未知>"
        start_time = str(row.get("online_time") or "").strip() or "N/A"
        duration = _human_duration_from_minutes(row.get("time_long"))
        traffic = "%s/%s" % (_human_bytes(row.get("downlink_bytes")),
                             _human_bytes(row.get("uplink_bytes")))
        session_id = str(row.get("online_session") or "")
        print("  %d. IP: %-16s MAC: %-17s 上线时间: %s 时长: %s 下行/上行: %s 会话: %s"
              % (index, ip_value, mac_value, start_time, duration, traffic, session_id or "<无>"))


def fetch_account_sessions(portal_api, username):
    """调用 nau_core.list_sessions 取账号级全量会话；返回 (rows, 错误说明)"""
    if NAU_CORE is None:
        return None, "nau_core 不可用 (%s)" % IMPORT_ERRORS.get("nau_core", "未知原因")
    try:
        rows = NAU_CORE.list_sessions(api_base=portal_api, account=username, timeout=8)
    except Exception as exc:
        return None, "%s: %s" % (type(exc).__name__, exc)
    return list(rows or []), ""


def check_link_online(portal_api, local_ip, account=None):
    """
    按源 IP 判活 (需求 4 / 需求 8 / F10)。
    source_ip 必须显式传入本网卡 IP：online_list 是按请求来源 IP 反查的，
    不绑源就会落到默认出口网卡上，对另一条链路的结论毫无意义。
    返回 (状态文本, 说明)；状态区分 "在线" / "未在线" / "查询失败"。
    """
    if NAU_CORE is None:
        return "查询失败", "nau_core 不可用 (%s)" % IMPORT_ERRORS.get("nau_core", "未知原因")
    try:
        online, row, reason = NAU_CORE.is_online(local_ip, api_base=portal_api,
                                                 source_ip=local_ip, timeout=8,
                                                 account=account)
    except Exception as exc:
        # 传输层异常必须与"未在线"区分，否则又会得出假结论
        return "查询失败", "%s: %s" % (type(exc).__name__, exc)
    if online:
        return "在线", reason or ("online_list 命中来源 IP %s" % local_ip)
    return "未在线", reason or ("online_list 未返回来源 IP %s" % local_ip)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """禁止跟随重定向：探针需要看到 302 本身，才能判断是否被劫持到门户"""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _fallback_http_get(url, source_ip=None, timeout=8):
    """nau_core 不可用时的探针兜底：强制不走代理，可绑源地址，不跟随重定向"""
    handlers = [urllib.request.ProxyHandler({}), _NoRedirectHandler()]
    if source_ip:
        # 注意：urllib 的 do_open 是以【关键字】timeout= 调用这里的可调用对象的，
        # 形参必须叫 timeout；早期写成 (host, t) 会在兜底路径上直接
        # TypeError: <lambda>() got an unexpected keyword argument 'timeout'，
        # 正好让"nau_core 不可用时的兜底"完全失效。
        class _BoundHTTPHandler(urllib.request.HTTPHandler):
            def http_open(self, req):
                return self.do_open(
                    lambda host, timeout=None: http.client.HTTPConnection(
                        host, timeout=timeout, source_address=(source_ip, 0)), req)

        class _BoundHTTPSHandler(urllib.request.HTTPSHandler):
            def https_open(self, req):
                return self.do_open(
                    lambda host, timeout=None: http.client.HTTPSConnection(
                        host, timeout=timeout, source_address=(source_ip, 0)), req)

        handlers.append(_BoundHTTPHandler())
        handlers.append(_BoundHTTPSHandler())
    opener = urllib.request.build_opener(*handlers)
    request = urllib.request.Request(
        url, headers={"User-Agent": "NAU-AutoLogin/2.0 (diagnose)"})
    try:
        with opener.open(request, timeout=timeout) as response:
            status = response.getcode() if hasattr(response, "getcode") else 200
            body = response.read().decode("utf-8", errors="replace")
            final_url = response.geturl() if hasattr(response, "geturl") else url
            return status, body, final_url
    except urllib.error.HTTPError as exc:
        body = ""
        try:
            if exc.fp is not None:
                body = exc.read().decode("utf-8", errors="replace")
        except Exception:
            body = ""
        location = ""
        try:
            if exc.headers is not None:
                location = exc.headers.get("Location") or ""
        except Exception:
            location = ""
        final_url = location or getattr(exc, "url", url) or url
        return exc.code, body, final_url


def probe_external(detect_url, source_ip, timeout=8):
    """
    204 探针 (保留原有语义)：绑定本网卡源 IP 请求外网探针地址。
      - 204                     -> 外网真实可达
      - 3xx 重定向              -> 被劫持到门户，判定掉线
      - 200 且正文无门户特征    -> 可达 (部分探针返回 200 空体)
      - 200 但正文含门户特征    -> captive portal 劫持，判定掉线
    返回 (是否可达, 说明)。
    """
    if NAU_CORE is not None:
        try:
            status, body, final_url = NAU_CORE.http_get(detect_url, source_ip=source_ip,
                                                        timeout=timeout)
        except Exception as exc:
            return False, "探针请求失败: %s: %s" % (type(exc).__name__, exc)
        redirected_visible = False
    else:
        try:
            status, body, final_url = _fallback_http_get(detect_url, source_ip=source_ip,
                                                         timeout=timeout)
        except Exception as exc:
            return False, "探针请求失败: %s: %s" % (type(exc).__name__, exc)
        # 兜底实现不跟随重定向，Location 已写入 final_url
        redirected_visible = True

    body_lower = (body or "").lower()
    final_lower = (final_url or "").lower()
    base_url = (detect_url or "").split("?")[0].rstrip("/")
    landed_elsewhere = bool(final_url) and (final_url.split("?")[0].rstrip("/") != base_url)

    if status == 204:
        return True, "外网 204 探针通过"

    if 300 <= int(status or 0) < 400:
        return False, "被重定向到 %s (劫持到门户，判定掉线)" % (final_url or "<未知>")

    if (landed_elsewhere or redirected_visible) and any(m in final_lower for m in PORTAL_MARKERS):
        return False, "最终落地页为门户 %s (判定掉线)" % final_url

    if status == 200:
        if any(m in body_lower for m in PORTAL_MARKERS):
            return False, "响应正文为门户页面 (captive portal 劫持，判定掉线)"
        return True, "外网 200 探针通过"

    return False, "探针返回异常状态码 %s" % status


# ==================== 各诊断小节 ====================

def section_adapters(ctx):
    """小节 1: 物理网卡与 IPv4/网关"""
    print_separator("1. Win32 内存级网卡实时状态")
    settings = ctx["settings"]
    adapters, source = collect_adapters()
    ctx["adapters"] = adapters
    print("数据来源: %s" % source)

    eth_name = settings.get("ETH_NAME") or ""
    wlan_name = settings.get("WLAN_NAME") or ""
    eth = adapters.get(eth_name) if adapters else None
    wlan = adapters.get(wlan_name) if adapters else None
    ctx["eth"] = eth
    ctx["wlan"] = wlan

    if not adapters:
        print("警告: 未能读取任何网卡信息，本机网络状态未知 (Win32 与 ip/PowerShell 均不可用)。")

    print("有线网卡 [%s]:" % eth_name)
    if eth:
        print("  - 物理状态: %s" % eth.get("state"))
        print("  - IPv4 地址: %s" % (eth.get("ip") or "无"))
        print("  - 网关地址: %s" % (eth.get("gateway") or "无"))
        if eth.get("mac"):
            print("  - MAC 地址: %s" % mask_string(eth.get("mac"), 6))
    else:
        print("  - 警告: 系统中未找到该有线网卡名称，请检查 config.ini 中的 eth_name")

    print("无线网卡 [%s]:" % wlan_name)
    if wlan:
        print("  - 物理状态: %s" % wlan.get("state"))
        print("  - IPv4 地址: %s" % (wlan.get("ip") or "无"))
        print("  - 网关地址: %s" % (wlan.get("gateway") or "无"))
        if wlan.get("mac"):
            print("  - MAC 地址: %s" % mask_string(wlan.get("mac"), 6))
    else:
        print("  - 警告: 系统中未找到该无线网卡名称，请检查 config.ini 中的 wlan_name")

    if adapters and not eth and not wlan:
        print("提示: 实际可用网卡名称为: %s" % ", ".join(sorted(adapters.keys())))


def section_wlan(ctx):
    """小节 2: WLAN 射频详情与首跳网关延迟"""
    print_separator("2. WLAN 连接详情与首跳网关延迟")
    detail, source = collect_wlan_detail()
    ctx["wlan_detail"] = detail
    print("数据来源: %s" % source)

    if not detail.get("available", True):
        print("当前平台无法采集 WLAN 详情 (需 Windows netsh)，本节跳过。")
        return

    if not detail.get("connected"):
        print("无线网卡当前未连接任何网络。")
        return

    print("当前 SSID: %s (Profile: %s)" % (detail.get("ssid"), detail.get("profile")))
    print("当前 BSSID: %s" % (detail.get("bssid") or "<未知>"))
    print("频段信道: %s / 信道 %s" % (detail.get("band") or "<未知>", detail.get("channel") or "<未知>"))
    print("信号强度: %s%%" % detail.get("signal", 0))
    print("物理速率: 接收 %s Mbps / 发送 %s Mbps" % (detail.get("rx_rate", 0), detail.get("tx_rate", 0)))

    wlan = ctx.get("wlan") or {}
    gateway_ip = wlan.get("gateway")
    if gateway_ip:
        rtt = measure_gateway_rtt(gateway_ip)
        if rtt is not None:
            print("首跳网关: %s (延迟 = %s ms)" % (gateway_ip, rtt))
        else:
            print("首跳网关: %s (ping 超时或未响应)" % gateway_ip)
    else:
        print("首跳网关: 无 (未取到无线网卡网关)")


def section_ap_scan(ctx):
    """小节 3: 同 SSID 的 AP 拓扑与优选评估"""
    settings = ctx["settings"]
    profile = settings.get("WLAN_PROFILE") or ""
    print_separator("3. 周围可见 AP 拓扑扫描 (SSID: %s)" % profile)

    candidates, note = collect_candidate_aps(profile)
    if note:
        print(note)
    if not candidates:
        if not note:
            print("未扫描到广播 '%s' 的接入点。" % profile)
        return

    # 展示前显式排序，保证"按信号降序"这句描述与实际输出一致
    candidates = sorted(candidates, key=lambda ap: ap.get("signal", 0) or 0, reverse=True)
    print("共发现 %d 个同 SSID 广播接入点 (按信号降序排列):" % len(candidates))
    print("%-4s %-20s %-10s %-6s %-8s %s" % ("序号", "BSSID", "频段", "信道", "信号", "当前连接"))
    print("-" * 65)
    wlan_detail = ctx.get("wlan_detail") or {}
    current_bssid = (wlan_detail.get("bssid") or "").lower()
    for index, ap in enumerate(candidates, 1):
        is_current = "(当前)" if (ap.get("bssid") or "").lower() == current_bssid else ""
        print("%-4d %-20s %-10s %-6s %-8s %s"
              % (index, ap.get("bssid", ""), ap.get("band", ""),
                 ap.get("channel", ""), "%s%%" % ap.get("signal", 0), is_current))

    # 不依赖上游"已按信号降序"的隐含约定：显式取最强 AP，避免评估结论被输入顺序带偏
    best = max(candidates, key=lambda ap: ap.get("signal", 0) or 0)
    current_signal = wlan_detail.get("signal", 0) or 0
    margin = settings.get("HYSTERESIS_MARGIN", 15) or 15
    print("-" * 65)
    if (best.get("bssid") or "").lower() == current_bssid:
        print("评估结果: 当前关联的已是环境中最强信号 AP (%s%%)，处于最优状态。" % current_signal)
    elif best.get("signal", 0) >= current_signal + margin:
        print("评估结果: 发现更优 AP [%s] (信道 %s, 信号 %s%%)，高出当前 AP %s%% (>= %s%% 滞回余量)。"
              % (best.get("bssid"), best.get("channel"), best.get("signal"),
                 best.get("signal", 0) - current_signal, margin))
        print("          建议: 执行 AP 重选 (断开并重新连接) 可打破粘连并接入该最优 AP。")
    else:
        print("评估结果: 当前 AP 信号 %s%%，与最强 AP (%s%%) 差距未超过滞回阈值 (+%s%%)，"
              "保持当前连接以防乒乓抖动。"
              % (current_signal, best.get("signal"), margin))


def section_sessions_and_probe(ctx):
    """小节 4: 账号会话全量列表 + 双链路绑源判活 + 204 探针"""
    print_separator("4. 校园网认证会话与外网探针测试")
    settings = ctx["settings"]
    portal_ip = settings.get("PORTAL_IP") or DEFAULT_PORTAL_IP
    portal_api = settings.get("PORTAL_API") or DEFAULT_PORTAL_API
    username = settings.get("USERNAME") or ""
    detect_url = settings.get("DETECT_URL") or DEFAULT_DETECT_URL
    wired_mode = str(settings.get("WIRED_AUTH_MODE") or "auto").strip().lower()
    wlan_account, has_distinct_wlan, wlan_warn = resolve_wlan_account_info(settings)

    print("门户地址: %s" % portal_ip)
    print("门户 API: %s" % portal_api)
    print("有线模式: %s" % wired_mode)
    print("判活方式: nau_core.is_online (online_list 按来源 IP 反查，绑定各网卡源地址)")
    if wlan_warn:
        print("[WARN] %s" % wlan_warn)

    # --- 账号级全量会话 (替代已下线的旧自服务 /api/selfservice/v1/online) ---
    if has_distinct_wlan:
        print("\n--- [分组 1: 主账号 / 有线通道 (%s)] ---" % mask_account(username))
    rows, error = fetch_account_sessions(portal_api, username)
    if error:
        print("账号会话查询失败: %s" % error)
        print("(该失败不影响后续判活与探针，请结合下面两行链路结论综合判断)")
    else:
        render_account_sessions(rows, mask_account(username))

    if has_distinct_wlan:
        print("\n--- [分组 2: 无线专用账号 / WLAN 通道 (%s)] ---" % mask_account(wlan_account))
        w_rows, w_error = fetch_account_sessions(portal_api, wlan_account)
        if w_error:
            print("无线专用账号会话查询失败: %s" % w_error)
        else:
            render_account_sessions(w_rows, mask_account(wlan_account))

    # --- 双链路各自绑源判活 + 探针 ---
    eth = ctx.get("eth") or {}
    wlan = ctx.get("wlan") or {}
    eth_ip = eth.get("ip")
    wlan_ip = wlan.get("ip")

    tested = False
    if eth_ip:
        tested = True
        if wired_mode == "passive":
            _report_link_passive("有线链路(passive)", detect_url, eth_ip)
        else:
            _report_link("有线链路", portal_api, detect_url, eth_ip, username)
    if wlan_ip:
        tested = True
        wlan_label = "无线链路"
        if has_distinct_wlan:
            wlan_label = "无线链路(account=%s)" % mask_account(wlan_account)
        _report_link(wlan_label, portal_api, detect_url, wlan_ip, wlan_account)
    if not tested:
        print("有线与无线均无 IPv4 地址，无法按源 IP 判活，本节判活与探针跳过。")


def _report_link_passive(label, detect_url, local_ip):
    """passive 模式有线口：仅做绑源外网探针，不拿本机账号校验有线 NAT 出口。"""
    try:
        probe_ok, probe_msg = probe_external(detect_url, source_ip=local_ip)
    except Exception as exc:
        probe_ok, probe_msg = False, "%s: %s" % (type(exc).__name__, exc)
    print("%s [%s]: 门户会话=跳过(passive 模式不校验有线出口账号), 外网探针=%s (%s)"
          % (label, local_ip, "OK" if probe_ok else "FAIL", probe_msg))


def _report_link(label, portal_api, detect_url, local_ip, account=None):
    """单条链路的判活 + 探针结论；两处调用各自独立 try/except，互不牵连"""
    try:
        online_state, online_msg = check_link_online(portal_api, local_ip, account=account)
    except Exception as exc:
        online_state, online_msg = "查询失败", "%s: %s" % (type(exc).__name__, exc)

    try:
        probe_ok, probe_msg = probe_external(detect_url, source_ip=local_ip)
    except Exception as exc:
        probe_ok, probe_msg = False, "%s: %s" % (type(exc).__name__, exc)

    print("%s [%s]: 门户会话=%s (%s), 外网探针=%s (%s)"
          % (label, local_ip, online_state, online_msg,
             "OK" if probe_ok else "FAIL", probe_msg))


def section_auth_backend(ctx):
    """小节 5: 认证后端与代理策略 (新增)"""
    print_separator("5. 认证后端与代理策略")
    print("认证方式: CAS OAuth (统一身份认证) —— 全平台唯一实现；明文 drcom/legacy 登录已废弃")

    if NAU_AUTH is None:
        print("nau_auth 不可用: %s" % IMPORT_ERRORS.get("nau_auth", "未知原因"))
        print("(认证后端仍为 CAS OAuth，但本机缺少该模块，无法读取详细配置)")
        _print_use_proxy_fallback()
        return

    try:
        cfg = NAU_AUTH.load_config()
    except Exception as exc:
        print("nau_auth.load_config() 失败: %s: %s" % (type(exc).__name__, exc))
        _print_use_proxy_fallback()
        return

    print("CAS 基址: %s" % getattr(cfg, "cas_base", "<未知>"))
    print("OAuth 回调: %s" % getattr(cfg, "oauth_callback", "<未知>"))
    print("OAuth 客户端 ID: %s" % mask_string(getattr(cfg, "client_id", ""), 6))
    print("门户 AC 地址: %s / AC 名称: %s"
          % (getattr(cfg, "ac_ip", "<未知>"), getattr(cfg, "ac_name", "<未知>")))
    print("验证码最大重试: %s" % getattr(cfg, "max_captcha_retry", "<未知>"))
    use_proxy = bool(getattr(cfg, "use_proxy", False))
    if use_proxy:
        print("代理开关 use_proxy: 开启 (允许继承系统/环境代理)")
    else:
        print("代理开关 use_proxy: 关闭 (门户与 CAS 全部直连, 走 ProxyHandler({}))")
    cookie_file = getattr(cfg, "cookie_file", "")
    print("Cookie 落盘: %s" % (cookie_file or "未启用 (内存态)"))


def _print_use_proxy_fallback():
    """nau_auth 不可用时，按契约从环境变量推断 use_proxy 状态"""
    raw = (os.environ.get("NAU_USE_PROXY") or "").strip()
    lowered = raw.lower()
    if lowered in ("1", "true", "yes"):
        state = "开启 (允许继承系统/环境代理)"
    elif lowered in ("0", "false", "no"):
        state = "关闭 (门户与 CAS 全部直连)"
    else:
        state = "关闭 (未设置或取值非法，按契约默认 False)"
    print("代理开关 use_proxy (NAU_USE_PROXY=%s): %s" % (raw or "<未设置>", state))


# ==================== 头部信息 ====================

def print_header(settings, settings_source):
    """脚本级基础信息与模块可用性一览"""
    print("脚本目录: %s" % MODULE_DIR)
    print("配置来源: %s" % settings_source)
    print("认证用户: %s" % mask_account(settings.get("USERNAME")))
    print("认证密码: %s" % mask_string(settings.get("PASSWORD")))
    wlan_account, has_distinct_wlan, wlan_warn = resolve_wlan_account_info(settings)
    if has_distinct_wlan:
        print("无线账号: %s (独立凭据)" % mask_account(wlan_account))
    if wlan_warn:
        print("[WARN] %s" % wlan_warn)
    print("有线模式: %s" % (settings.get("WIRED_AUTH_MODE") or "auto"))
    print("认证服务: %s (门户API: %s)" % (settings.get("PORTAL_IP"), settings.get("PORTAL_API")))
    print("探针地址: %s" % settings.get("DETECT_URL"))
    print("目标有线: %s" % settings.get("ETH_NAME"))
    print("目标无线: %s (Profile: %s)" % (settings.get("WLAN_NAME"), settings.get("WLAN_PROFILE")))
    print("AP优选开: %s (弱信号阈值=%s%%, 滞回余量=%s%%)"
          % (settings.get("ENABLE_AP_OPTIMIZE"),
             settings.get("WEAK_SIGNAL_THRESHOLD"),
             settings.get("HYSTERESIS_MARGIN")))

    core_state = "可用" if NAU_CORE is not None else "不可用"
    auth_state = "可用" if NAU_AUTH is not None else "不可用"
    win_state = "可用" if NAU_AUTOLOGIN is not None else "不可用"
    print("核心模块: nau_core=%s, nau_auth=%s, nau_autologin(Windows)=%s"
          % (core_state, auth_state, win_state))
    for name, reason in IMPORT_ERRORS.items():
        print("  - 模块降级: %s -> %s" % (name, reason))


# ==================== 入口 ====================

def main():
    print_separator("NAU-AutoLogin 校园网多维状态自检与 AP 诊断")
    settings, settings_source = load_diagnose_settings()
    try:
        print_header(settings, settings_source)
    except Exception as exc:
        print("[头部信息异常] %s: %s" % (type(exc).__name__, exc))

    # ctx 承载各小节之间共享的中间结果，任一节失败都不影响后续小节
    ctx = {"settings": settings}
    _run_section(section_adapters, ctx)
    _run_section(section_wlan, ctx)
    _run_section(section_ap_scan, ctx)
    _run_section(section_sessions_and_probe, ctx)
    _run_section(section_auth_backend, ctx)

    print_separator("自检完成")


if __name__ == "__main__":
    main()
