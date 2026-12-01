#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
南京审计大学校园网门户会话管理兼容薄壳 (session_manager)
Project: NAU-AutoLogin
Location: session_manager.py

2026-12-01 重写说明 (见 docs/FIX_SPEC_2026-12.md 第五节):
  本文件曾是自服务门户 (/api/selfservice/v1/*) 的完整实现。认证服务器迁移到
  10.255.252.12 后旧接口全部下线 (F11)，协议层已统一收敛到 nau_core。
  这里只保留历史公开名，内部一律委托 nau_core，绝不重复实现 HTTP / JSONP /
  判活 / 注销逻辑。

安全约束 (需求 3):
  全项目唯一允许调用门户 logout 接口的地方是 nau_core.logout()。
  本文件只做"拿到 ip+mac 再委托"这一件事:
    * PortalSessionManager.kick() 必须能解析出 ip 与 mac，解析不出就直接拒绝;
    * 绝不发送不带 ip+mac 的匿名 logout (F3: 那会注销账号下全部会话);
    * 注销结果一律由 nau_core.logout 的复核结论决定 (F5: 服务端返回值不可信)。
"""

import os
import sys

# 兼容"仓库根目录运行"与"linux/ 子目录运行"两种落位
_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

import json
import socket
import struct
from datetime import datetime

import nau_core
from nau_core import (  # noqa: F401  (公开名再导出，供 diagnose/sessions/守护使用)
    DEFAULT_AC_IP,
    DEFAULT_PORTAL_API,
    DEFAULT_PORTAL_IP,
    NoRedirectHandler,
    PortalError,
    PortalRejected,
    TransportError,
    http_get,
    http_post_form,
    is_online,
    list_sessions,
    local_ip_for,
    local_ipv6_for,
    local_session,
    logout,
    mac_for_ip,
    open_url,
    parse_jsonp,
)

__all__ = [
    "PortalAPIError",
    "SessionInfo",
    "PortalSessionManager",
    "http_request",
    "NoRedirectHandler",
    "long2ip",
    "human_bytes",
    "human_duration",
    "human_speed",
    "cleanup_stale_sessions",
    "default_state_path",
    "load_state",
    "save_state",
    "get_default_user_dir",
]


# ==================== 异常与兼容名 ====================


class PortalAPIError(PortalError):
    """门户接口业务错误 (result != 1)。

    保留旧实现的 (code, msg) 构造签名。sessions.py 与 Linux 守护都按
    PortalAPIError 捕获，因此必须继承 nau_core.PortalError 家族。
    """

    def __init__(self, code=None, msg=""):
        self.code = code
        self.msg = msg or ""
        super().__init__("portal api error (result=%r): %s" % (code, self.msg))


def _wrap_error(exc):
    """把 nau_core 的异常转换成兼容旧调用方的异常。"""
    if isinstance(exc, PortalAPIError):
        return exc
    if isinstance(exc, PortalRejected):
        return PortalAPIError(exc.result, exc.msg)
    if isinstance(exc, PortalError):
        return PortalAPIError(-1, str(exc))
    return exc


# ==================== HTTP 兼容层 ====================


def http_request(url, source_ip=None, data=None, headers=None, timeout=8,
                 allow_redirects=True):
    """兼容旧签名的最小 HTTP 请求，内部委托 nau_core.open_url。

    与旧实现的语义差别: 传输失败抛 nau_core.TransportError（旧实现直接抛
    urllib 的异常）。调用方的 except Exception 行为不变。
    """
    payload = None
    req_headers = dict(headers or {})
    if data is not None:
        if isinstance(data, (dict, list)):
            payload = json.dumps(data).encode("utf-8")
            req_headers.setdefault("Content-Type", "application/json")
        elif isinstance(data, str):
            payload = data.encode("utf-8")
        elif isinstance(data, bytes):
            payload = data
    return nau_core.open_url(url, data=payload, headers=req_headers,
                             source_ip=source_ip, timeout=timeout,
                             allow_redirects=allow_redirects)


# ==================== 数据结构与工具 ====================


def get_default_user_dir():
    """用户家目录下的部署配置目录 (与守护进程保持一致)"""
    user_home = os.environ.get("USERPROFILE") or os.path.expanduser("~")
    user_dir = os.path.join(user_home, ".nau-autologin")
    try:
        os.makedirs(user_dir, exist_ok=True)
    except Exception:
        pass
    return user_dir


def _default_logger(level, msg):
    """无注入日志函数时的降级输出 (stderr, 不写文件)"""
    print("[%s] %s" % (level, msg), file=sys.stderr)


def long2ip(val):
    """门户使用的大端整数 IP -> 点分十进制字符串"""
    if val is None:
        return None
    try:
        return socket.inet_ntoa(struct.pack(">I", int(val)))
    except Exception:
        return str(val)


def human_bytes(n):
    """字节数转人类可读"""
    n = float(n or 0)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024.0 or unit == "TB":
            return ("%dB" % int(n)) if unit == "B" else ("%.1f%s" % (n, unit))
        n /= 1024.0
    return "%.1fTB" % n


def human_duration(sec):
    """秒数转"X天Y时Z分"样式"""
    sec = int(sec or 0)
    days, sec = divmod(sec, 86400)
    hours, sec = divmod(sec, 3600)
    minutes, seconds = divmod(sec, 60)
    if days:
        return "%d天%d时%d分" % (days, hours, minutes)
    if hours:
        return "%d时%d分" % (hours, minutes)
    if minutes:
        return "%d分%d秒" % (minutes, seconds)
    return "%d秒" % seconds


def human_speed(bytes_per_sec):
    """速率格式化 (兼容旧版工具函数的调用点)"""
    return human_bytes(bytes_per_sec) + "/s"


def _safe_int(value):
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


class SessionInfo:
    """
    一条在线会话的结构化视图。

    数据来源为深澜 eportal 的 mac/find 与 online_list 返回行，
    属性名沿用旧的自服务接口时代命名 (sid/ip/mac/...)，保证调用方无需改动。
    """

    __slots__ = ("sid", "ip", "mac", "username", "area", "area_type",
                 "login_time", "duration", "rx_bytes", "tx_bytes",
                 "acct_session_id", "ipv6", "raw")

    def __init__(self, row):
        row = row if isinstance(row, dict) else {}

        # online_session 是新版的会话标识，旧代码里叫 id
        sid = row.get("online_session")
        if sid is None:
            sid = row.get("id")
        self.sid = sid

        # online_ip 已是点分字符串；旧版 user_ipv4 是整数，需要 long2ip
        raw_ip = row.get("online_ip")
        if raw_ip:
            self.ip = str(raw_ip).strip()
        else:
            self.ip = long2ip(row.get("user_ipv4"))

        self.mac = (row.get("online_mac") or row.get("mac") or "").lower()
        self.username = row.get("user_account") or row.get("username")

        area = row.get("area") or {}
        self.area = area.get("name") if isinstance(area, dict) else (area or "")
        self.area_type = row.get("area_type")

        # 新版给 online_time 字符串 "2026-12-01 11:30:11"
        login_raw = row.get("online_time")
        if isinstance(login_raw, str) and login_raw.strip():
            try:
                self.login_time = datetime.strptime(login_raw.strip(), "%Y-%m-%d %H:%M:%S")
            except Exception:
                self.login_time = None
        else:
            timestamp = row.get("acctstarttime")
            try:
                self.login_time = datetime.fromtimestamp(timestamp) if timestamp else None
            except Exception:
                self.login_time = None

        # time_long 是分钟数; 旧版 acctsessiontime 是秒
        if row.get("time_long") is not None:
            self.duration = _safe_int(row.get("time_long")) * 60
        else:
            self.duration = _safe_int(row.get("acctsessiontime"))

        self.rx_bytes = _safe_int(row.get("downlink_bytes")) or \
            _safe_int(row.get("acctinputoctets_ipv4"))
        self.tx_bytes = _safe_int(row.get("uplink_bytes")) or \
            _safe_int(row.get("acctoutputoctets_ipv4"))

        self.acct_session_id = row.get("acctsessionid")
        self.ipv6 = row.get("online_ipv6_1") or ""
        self.raw = row

    @property
    def total_bytes(self):
        return (self.rx_bytes or 0) + (self.tx_bytes or 0)

    def to_dict(self):
        return {
            "id": self.sid,
            "ip": self.ip,
            "mac": self.mac,
            "username": self.username,
            "area": self.area,
            "login_time": (self.login_time.strftime("%Y-%m-%d %H:%M:%S")
                           if self.login_time else None),
            "duration_sec": self.duration,
            "rx_bytes": self.rx_bytes,
            "tx_bytes": self.tx_bytes,
            "acct_session_id": self.acct_session_id,
            "ipv6": self.ipv6,
        }

    def __repr__(self):
        login_text = (self.login_time.strftime("%m-%d %H:%M:%S")
                      if self.login_time else "N/A")
        return ("<Session id=%s ip=%s mac=%s area=%s login=%s dur=%ss rx=%s tx=%s>"
                % (self.sid, self.ip, self.mac, self.area, login_text,
                   self.duration, self.rx_bytes, self.tx_bytes))


# ==================== 门户会话管理 (兼容薄壳) ====================

class PortalSessionManager:
    """
    门户会话管理: 列表查询 / 按 IP 或会话强制下线 / 流量快照。

    2026-12-01 重写: 全部协议细节委托 nau_core，本类只做参数整理与
    SessionInfo 包装。所有下线操作都会先解析出 (ip, mac) 再走 nau_core.logout，
    绝不允许出现"只带 id 的匿名注销"。
    """

    def __init__(self, portal_ip, timeout=8, api_base=None, account=None, mac=None):
        self.portal_ip = portal_ip or DEFAULT_PORTAL_IP
        # api_base 形如 http://10.255.252.12:803/eportal/portal/
        base = api_base or ("http://%s:803/eportal/portal/" % self.portal_ip)
        self.api_base = base.rstrip("/") + "/"
        self.account = account or os.environ.get("NAU_USERNAME", "") or ""
        self.mac = (mac or "").lower()
        self.timeout = timeout or 8

    # -------------------- 内部 --------------------

    def _rows(self):
        """账号级全量在线行 (mac/find)，异常统一转成兼容异常。"""
        try:
            return nau_core.list_sessions(api_base=self.api_base,
                                          account=self.account,
                                          source_ip=None,
                                          timeout=self.timeout)
        except Exception as exc:
            raise _wrap_error(exc)

    def _resolve_session(self, session_or_id):
        """把 SessionInfo / dict / 裸 id 解析成 (ip, mac, 描述)。

        解析不出 ip 或 mac 时返回 (None, None, 原因)，由调用方拒绝注销。
        """
        if isinstance(session_or_id, SessionInfo):
            ip = (session_or_id.ip or "").strip()
            mac = (session_or_id.mac or "").lower()
            return ip, mac, "ip=%s sid=%s" % (ip, session_or_id.sid)

        if isinstance(session_or_id, dict):
            ip = str(session_or_id.get("online_ip")
                     or session_or_id.get("ip") or "").strip()
            mac = (session_or_id.get("online_mac")
                   or session_or_id.get("mac") or "").lower()
            return ip, mac, "ip=%s sid=%s" % (ip, session_or_id.get("online_session"))

        # 裸 id: 必须回到在线列表里反查 ip+mac，绝不猜
        target = str(session_or_id or "").strip()
        if not target:
            return None, None, "会话标识为空"
        try:
            rows = self._rows()
        except Exception as exc:
            return None, None, "查询在线列表失败: %s" % exc
        for row in rows:
            sid = row.get("online_session")
            if sid is None:
                sid = row.get("id")
            if sid is not None and str(sid).strip() == target:
                ip = str(row.get("online_ip") or "").strip()
                mac = (row.get("online_mac") or "").lower()
                return ip, mac, "ip=%s sid=%s" % (ip, target)
        return None, None, "在线列表中不存在会话 id=%s" % target

    # -------------------- 查询 --------------------

    def list_sessions(self, page_size=100, max_pages=20):
        """
        返回账号下全部在线会话 [SessionInfo, ...]。

        mac/find?find_mac=1 一次返回全量列表 (F2)，无需翻页;
        page_size / max_pages 仅为签名兼容而保留。
        """
        return [SessionInfo(row) for row in self._rows()]

    def find_by_ip(self, ip):
        target = str(ip or "").strip()
        if not target:
            return None
        for session in self.list_sessions():
            if (session.ip or "").strip() == target:
                return session
        return None

    def find_by_mac(self, mac):
        target = (mac or "").lower().replace(":", "").replace("-", "")
        if not target:
            return None
        for session in self.list_sessions():
            current = (session.mac or "").lower().replace(":", "").replace("-", "")
            if current == target:
                return session
        return None

    def traffic_snapshot(self):
        """{ip: (rx_bytes, tx_bytes, duration_sec, login_time)} 当前流量快照"""
        snapshot = {}
        for session in self.list_sessions():
            snapshot[session.ip] = (session.rx_bytes, session.tx_bytes,
                                    session.duration, session.login_time)
        return snapshot

    # -------------------- 下线 (定向) --------------------

    def kick(self, session_or_id, verify=True):
        """
        定向注销一条会话，返回 (ok, msg)。

        入参可为:
          * SessionInfo              -> 直接用其 ip/mac
          * dict                     -> 取 online_ip / online_mac
          * 裸 id (int 或纯数字字符串) -> 先从在线列表按 sid 反查 ip/mac
        解析不出 ip+mac 时一律拒绝 (F3: 匿名 logout 会注销账号下全部会话)。
        """
        ip, mac, detail = self._resolve_session(session_or_id)
        if not ip or not mac:
            return False, "未找到该会话，拒绝注销（%s）" % detail
        try:
            # account 必须透传: 复核用的是 mac/find，user_account 为空时服务端会退化为
            # 按请求来源 IP 反查，目标会话不在默认出口那块网卡上就会误报"已注销成功"。
            return nau_core.logout(ip, mac, api_base=self.api_base, source_ip=None,
                                   timeout=self.timeout, verify=verify,
                                   account=self.account)
        except ValueError as exc:
            return False, "拒绝注销: %s" % exc
        except Exception as exc:
            return False, "注销失败: %s" % _wrap_error(exc)

    def kick_by_ip(self, ip, verify=True):
        """按 IP 下线: 先拿到该 IP 会话的 mac，再执行定向注销"""
        target = str(ip or "").strip()
        if not target:
            return False, "未提供 IP，拒绝注销"
        session = self.find_by_ip(target)
        if session is None:
            return False, "%s 无在线会话 (可能已超时自动清除)" % target
        if not session.mac:
            return False, "%s 的会话缺少 MAC，拒绝注销（绝不猜）" % target
        return self.kick(session, verify=verify)

    def kick_all(self, exclude_ips=None, verify=True):
        """逐条定向注销，exclude_ips 中的 IP 跳过。返回 {ip: (ok, msg)}"""
        exclude = set(str(item).strip() for item in (exclude_ips or []))
        result = {}
        for session in self.list_sessions():
            if session.ip in exclude:
                result[session.ip] = (True, "skipped (excluded)")
                continue
            result[session.ip] = self.kick(session, verify=verify)
        return result

    # -------------------- 历史与日志 (接口已下线) --------------------

    def acct_detail(self, month=None, limit=50):
        """
        历史会话详单。

        旧的自服务详单接口 (/api/selfservice/v1/acctdetail) 随认证服务器迁移
        一并下线 (F11)，新版 eportal 未暴露等价接口。此处返回空列表并保留签名，
        避免调用方崩溃; 需要详单请在门户页面查看。
        """
        return []

    def auth_log(self, limit=50):
        """认证日志。同上: 新版 eportal 未暴露等价接口，返回空列表。"""
        return []


# ==================== 本地状态与 IP 交接清理 ====================


def default_state_path():
    """状态文件路径 (与 nau_core 保持一致)"""
    return nau_core.default_state_path()


def load_state(state_path):
    """读取状态文件，失败返回空 dict"""
    return nau_core.load_state(state_path)


def save_state(state_path, state):
    """原子写入状态文件，失败只告警"""
    if not nau_core.save_state(state_path, state):
        _default_logger("WARN", "[会话交接] 状态文件写入失败: %s" % state_path)


def cleanup_stale_sessions(adapter_key, current_ip, settings, logger=None):
    """
    IP 交接清理 (需求 13)，委托 nau_core.cleanup_stale。

    守护进程为每个网卡在本地 state.json 中记录 recent_ips (最近 N 个使用过的 IP)。
    当本次登录的 IP 与记录不一致时，说明发生过 IP 变更 (DHCP 续租 / AP 优选重连 /
    睡眠唤醒 / 重启)，此时把 recent_ips 中旧的残留门户会话逐条定向下线。

    参数:
      adapter_key  -- 网卡标识，如 "WLAN" / "以太网 2" (有线与无线各自独立记账)
      current_ip   -- 本次确认可用的 IP
      settings     -- 配置字典，读取 PORTAL_API / USERNAME / ENABLE_SESSION_CLEANUP /
                      RECENT_IPS_MAX / STATE_PATH
      logger       -- 日志回调 logger(level, msg)，守护进程传入自己的 log()

    安全约束 (全部由 nau_core.cleanup_stale 保证):
      - 当前 IP 永远不出现注销列表里;
      - 只清理"本账号在线列表中存在"的旧 IP 会话，不会误伤其他设备;
      - 旧 IP 的 MAC 只能从在线列表查，查不到就跳过 (绝不猜);
      - 稳态下 IP 未变化直接返回，零 HTTP 开销;
      - 任何异常只记日志，不影响保活主流程。
    """
    settings = settings or {}
    log_fn = logger or _default_logger

    if not settings.get("ENABLE_SESSION_CLEANUP", True):
        return
    if not current_ip:
        return

    try:
        recent_max = int(settings.get("RECENT_IPS_MAX", 5) or 5)
    except (TypeError, ValueError):
        recent_max = 5

    state_path = settings.get("STATE_PATH") or default_state_path()
    api_base = settings.get("PORTAL_API") or DEFAULT_PORTAL_API
    account = settings.get("USERNAME") or settings.get("ACCOUNT") or ""

    try:
        nau_core.cleanup_stale(
            adapter_key, current_ip,
            state_path=state_path,
            api_base=api_base,
            account=account,
            enabled=True,
            recent_max=recent_max,
            logger=log_fn,
        )
    except Exception as exc:
        log_fn("WARN", "[会话交接] 清理流程异常 (不影响主流程): %s" % exc)
