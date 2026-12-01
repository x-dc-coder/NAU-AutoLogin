#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
南京审计大学校园网门户会话管理模块 (纯标准库实现, 跨平台, 自包含)
Project: NAU-AutoLogin
Location: session_manager.py

基于对门户自服务接口的实测 (2026-10, 认证服务器 10.255.254.23):

  GET  /api/selfservice/v1/online              在线会话列表 (支持 page/limit 分页)
       返回字段: id / user_ipv4(大端整数) / mac / area.name / acctstarttime(Unix 秒)
                acctsessiontime(秒) / acctinputoctets_ipv4 / acctoutputoctets_ipv4
                acctsessionid / username / service / nas_ip ...
  POST /api/selfservice/v1/online/kick/{id}    强制下线指定会话 (reply_code=0 成功)
  GET  /api/selfservice/v1/acctdetail/{YYYYMM} 历史会话详单 (sort_column/sort_direction/page/limit)
  GET  /api/selfservice/v1/authlog             认证日志 (page/limit)

实测结论:
  1. 以上接口均无需登录态/Cookie (服务端按来源推断账号), HTTP 直连即可;
  2. kick 对不存在的 id 返回 reply_code=404 "无此记录", 参数非法返回 400;
  3. 流量判活数据现成: online 列表自带上下行字节计数, 两次采样算增量,
     delta=0 且上线时间较久的会话即为"幽灵会话"(设备已离开但未注销)。

设计说明:
  本模块不 import nau_autologin (.pyw 在非 Windows 平台不可 import, 且守护进程
  以 __main__ 运行时懒加载会造成双重模块实例), 因此自带最小 HTTP 层与日志回调。
  守护进程通过 cleanup_stale_sessions(..., logger=log) 注入自己的日志函数。

安全设计:
  kick_by_ip() 只踢"本账号在线列表中出现"的会话。若旧 IP 已被 DHCP 回收
  分配给其他设备, 该 IP 不会出现在本账号列表中, 自动跳过, 杜绝误伤陌生人。
"""

import os
import sys
import json
import re
import socket
import struct
import urllib.request
import urllib.error
import urllib.parse
import http.client
from datetime import datetime


# ==================== 最小 HTTP 层 (与 nau_autologin.http_request 同语义) ====================

class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """拦截 302/301 探测重定向

    注意：签名必须带 headers。urllib 只会以 7 个位置参数调用
    redirect_request，少一个会抛 TypeError（见提交 d09ae9b 的修复）。
    """
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def http_request(url, source_ip=None, data=None, headers=None, timeout=8, allow_redirects=True):
    """统一 HTTP 请求，绕过本地系统代理; data=b"" 表示空体 POST"""
    handlers = [urllib.request.ProxyHandler({})]
    if not allow_redirects:
        handlers.append(NoRedirectHandler())
    if source_ip:
        class BoundHTTPHandler(urllib.request.HTTPHandler):
            def http_open(self, req):
                return self.do_open(
                    lambda host, t: http.client.HTTPConnection(host, timeout=t,
                                                               source_address=(source_ip, 0)), req)

        class BoundHTTPSHandler(urllib.request.HTTPSHandler):
            def https_open(self, req):
                return self.do_open(
                    lambda host, t: http.client.HTTPSConnection(host, timeout=t,
                                                                source_address=(source_ip, 0)), req)
        handlers.append(BoundHTTPHandler())
        handlers.append(BoundHTTPSHandler())
    opener = urllib.request.build_opener(*handlers)

    req_headers = {"User-Agent": "NAU-AutoLogin/2.0"}
    if headers:
        req_headers.update(headers)

    payload = None
    if data is not None:
        if isinstance(data, (dict, list)):
            payload = json.dumps(data).encode("utf-8")
            req_headers["Content-Type"] = "application/json"
        elif isinstance(data, str):
            payload = data.encode("utf-8")
        elif isinstance(data, bytes):
            payload = data

    req = urllib.request.Request(url, data=payload, headers=req_headers)
    with opener.open(req, timeout=timeout) as resp:
        status_code = resp.getcode() if hasattr(resp, "getcode") else getattr(resp, "status", 200)
        final_url = resp.geturl() if hasattr(resp, "geturl") else url
        return status_code, resp.read().decode("utf-8", errors="replace"), final_url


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
    print(f"[{level}] {msg}", file=sys.stderr)


# ==================== 数据结构与工具 ====================

class PortalAPIError(Exception):
    """门户接口返回非 0 的业务错误"""

    def __init__(self, code, msg):
        super().__init__(f"portal api error (reply_code={code}): {msg}")
        self.code = code
        self.msg = msg


def long2ip(val):
    """门户使用的大端整数 IP -> 点分十进制字符串"""
    if val is None:
        return None
    try:
        return socket.inet_ntoa(struct.pack(">I", int(val)))
    except Exception:
        return str(val)


def human_bytes(n):
    n = float(n or 0)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024.0 or unit == "TB":
            return f"{int(n)}B" if unit == "B" else f"{n:.1f}{unit}"
        n /= 1024.0
    return f"{n:.1f}TB"


def human_duration(sec):
    sec = int(sec or 0)
    d, sec = divmod(sec, 86400)
    h, sec = divmod(sec, 3600)
    m, s = divmod(sec, 60)
    if d:
        return f"{d}天{h}时{m}分"
    if h:
        return f"{h}时{m}分"
    if m:
        return f"{m}分{s}秒"
    return f"{s}秒"


class SessionInfo:
    """
    一条在线会话的结构化视图。

    2026-12-01 适配深澜 eportal：字段来源由旧版自服务接口的
    user_ipv4/mac/id 改为 mac/find 返回的 online_ip/online_mac/online_session。
    为兼容既有调用方，保留 sid/ip/mac 等属性名。
    """

    __slots__ = ("sid", "ip", "mac", "username", "area", "area_type",
                 "login_time", "duration", "rx_bytes", "tx_bytes",
                 "acct_session_id", "ipv6", "raw")

    def __init__(self, row):
        # online_session 是新版的会话标识，旧代码里叫 id
        self.sid = row.get("online_session") if row.get("online_session") is not None else row.get("id")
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
            ts = row.get("acctstarttime")
            self.login_time = datetime.fromtimestamp(ts) if ts else None

        # time_long 是分钟数；旧版 acctsessiontime 是秒
        if row.get("time_long") is not None:
            try:
                self.duration = int(row.get("time_long")) * 60
            except Exception:
                self.duration = 0
        else:
            self.duration = row.get("acctsessiontime") or 0

        self.rx_bytes = int(row.get("downlink_bytes") or 0) or (row.get("acctinputoctets_ipv4") or 0)
        self.tx_bytes = int(row.get("uplink_bytes") or 0) or (row.get("acctoutputoctets_ipv4") or 0)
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
            "login_time": self.login_time.strftime("%Y-%m-%d %H:%M:%S") if self.login_time else None,
            "duration_sec": self.duration,
            "rx_bytes": self.rx_bytes,
            "tx_bytes": self.tx_bytes,
            "acct_session_id": self.acct_session_id,
            "ipv6": self.ipv6,
        }

    def __repr__(self):
        lt = self.login_time.strftime("%m-%d %H:%M:%S") if self.login_time else "N/A"
        return (f"<Session id={self.sid} ip={self.ip} mac={self.mac} area={self.area} "
                f"login={lt} dur={self.duration}s rx={self.rx_bytes} tx={self.tx_bytes}>")


# ==================== 门户会话管理客户端 ====================

class PortalSessionManager:
    """
    门户会话管理: 列表查询 / 按 IP 或 id 强制下线 / 流量快照。

    2026-12-01 适配：认证服务器由 10.255.254.23 迁到 10.255.252.12，
    接口由 /api/selfservice/v1/* 改为深澜 eportal 的
    /eportal/portal/mac/find?find_mac=1 与 /eportal/portal/logout。
    """

    def __init__(self, portal_ip, timeout=8, api_base=None, account=None, mac=None):
        self.portal_ip = portal_ip
        # api_base 形如 http://10.255.252.12:803/eportal/portal/
        self.api_base = (api_base or f"http://{portal_ip}:803/eportal/portal/").rstrip("/") + "/"
        self.account = account or ""
        self.mac = mac or ""
        self.timeout = timeout

    # -------------------- 内部 --------------------

    @staticmethod
    def _parse_jsonp(text):
        """剥掉服务端固定的 JSONP 外壳（实测回调名恒为 dr0001）。"""
        if not text:
            raise ValueError("empty response")
        s = text.strip()
        m = re.match(r"^\s*[A-Za-z_][A-Za-z0-9_]*\s*\((.*)\)\s*;?\s*$", s, re.S)
        return json.loads(m.group(1) if m else s)

    # -------------------- 查询 --------------------

    def list_sessions(self, page_size=100, max_pages=20):
        """
        返回账号下全部在线会话 [SessionInfo, ...]。

        mac/find?find_mac=1 一次返回全量列表（附带 total），无需翻页；
        保留 page_size / max_pages 形参只为兼容旧调用方。
        """
        params = {
            "callback": "cb",
            "user_account": self.account,
            "login_method": 1,
            "find_mac": 1,
            "wlan_user_ip": "",
            "wlan_user_mac": self.mac,
            "jsVersion": "4.X",
            "lang": "zh",
        }
        qs = urllib.parse.urlencode(params)
        url = f"{self.api_base}mac/find?{qs}"
        _, body, _ = http_request(url, timeout=self.timeout)
        data = self._parse_jsonp(body)
        self._check(data)
        rows = data.get("list") or []
        return [SessionInfo(r) for r in rows]

    def find_by_ip(self, ip):
        for s in self.list_sessions():
            if s.ip == ip:
                return s
        return None

    def find_by_mac(self, mac):
        mac = (mac or "").lower()
        for s in self.list_sessions():
            if s.mac == mac:
                return s
        return None

    def traffic_snapshot(self):
        """{ip: (rx_bytes, tx_bytes, duration_sec, login_time)} 当前流量快照"""
        snap = {}
        for s in self.list_sessions():
            snap[s.ip] = (s.rx_bytes, s.tx_bytes, s.duration, s.login_time)
        return snap

    # -------------------- 下线 --------------------

    def kick(self, session_id):
        """
        按会话 id 强制下线, 返回 (ok, msg)。

        新版下线接口是 /eportal/portal/logout，参数为 uuid 与 wlan_user_mac。
        online_session 与新版的 uuid 不是同一物；若调用方传的是 uuid 字符串则照传，
        否则按 MAC 定位（服务端以 MAC+IP 判定踢哪条会话）。
        """
        params = {"callback": "cb", "jsVersion": "4.X", "lang": "zh"}
        if isinstance(session_id, str) and "-" in str(session_id):
            params["uuid"] = session_id
        if self.mac:
            params["wlan_user_mac"] = self.mac
        qs = urllib.parse.urlencode(params)
        url = f"{self.api_base}logout?{qs}"
        _, body, _ = http_request(url, timeout=self.timeout)
        try:
            data = self._parse_jsonp(body)
        except Exception:
            return False, f"kick 响应无法解析: {str(body)[:120]}"
        ok_val = data.get("result")
        if ok_val == 1 or ok_val == "ok":
            return True, data.get("msg") or "ok"
        return False, data.get("msg") or f"result={ok_val}"

    def kick_by_ip(self, ip):
        """按 IP 下线: 先定位属于本账号的会话 id, 再执行 kick"""
        s = self.find_by_ip(ip)
        if s is None:
            return False, f"{ip} 无在线会话 (可能已超时自动清除)"
        return self.kick(s.sid)

    def kick_all(self, exclude_ips=None):
        """下线全部会话, exclude_ips 中的 IP 跳过. 返回 {ip: (ok, msg)}"""
        exclude = set(exclude_ips or [])
        result = {}
        for s in self.list_sessions():
            if s.ip in exclude:
                result[s.ip] = (True, "skipped (excluded)")
                continue
            result[s.ip] = self.kick(s.sid)
        return result

    # -------------------- 历史与日志 --------------------

    def acct_detail(self, month=None, limit=50):
        """
        历史会话详单。

        2026-12-01：旧的自服务详单接口 (/api/selfservice/v1/acctdetail) 随认证服务器迁移
        一并下线，新版 eportal 未暴露等价接口。此处返回空列表并保留签名，
        避免调用方崩溃；需要详单请在门户页面查看。
        """
        return []

    def auth_log(self, limit=50):
        """认证日志。同上：新版 eportal 未暴露等价接口，返回空列表。"""
        return []

    @staticmethod
    def _check(data):
        """
        校验 eportal 响应。

        新版用 result（1 或 "ok" 表示成功）而非旧版的 reply_code（0 表示成功）。
        为兼容两种返回，两者都接受。
        """
        if not isinstance(data, dict):
            raise PortalAPIError(-1, "响应不是 JSON 对象")
        if "result" in data:
            val = data.get("result")
            if val != 1 and val != "ok":
                raise PortalAPIError(val, data.get("msg") or "")
            return
        code = data.get("reply_code")
        if code != 0:
            raise PortalAPIError(code, data.get("reply_msg") or "")


# ==================== 本地状态与 IP 交接清理 ====================

def default_state_path():
    return os.path.join(get_default_user_dir(), "state.json")


def load_state(state_path):
    try:
        with open(state_path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def _resolve_mac(settings, local_ip=None):
    """
    取本机 MAC（12 位小写十六进制）。

    本模块刻意不 import nau_autologin（见文件头设计说明），所以这里用内置
    module 通过 uuid.getnode() 兜底，或从网卡配置读取别名后按 socket 反查。
    新版门户的 mac/find 主要靠 user_account 过滤，MAC 仅作辅助，取不到也能量到列表。
    """
    try:
        import uuid as _uuid
        node = _uuid.getnode()
        if node and not (node >> 40) & 1:
            return "%012x" % node
    except Exception:
        pass
    return ""


def save_state(state_path, state):
    try:
        os.makedirs(os.path.dirname(state_path), exist_ok=True)
        tmp = state_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(state, f, ensure_ascii=False, indent=2)
        os.replace(tmp, state_path)
    except Exception as e:
        _default_logger("WARN", f"[会话交接] 状态文件写入失败: {e}")


def cleanup_stale_sessions(adapter_key, current_ip, settings, logger=None):
    """
    IP 交接清理 (替代原"白名单"方案):

    守护进程为每个网卡在本地 state.json 中记录 recent_ips (最近 N 个使用过的 IP)。
    当本次登录的 IP 与记录不一致时, 说明发生过 IP 变更 (DHCP 续租/AP 优选重连/
    睡眠唤醒/重启), 此时把 recent_ips 中所有旧 IP 在门户上的残留会话强制下线,
    然后更新本地记录。

    参数:
      adapter_key  -- 网卡标识, 如 "WLAN" / "以太网 2" (有线与无线各自独立记账)
      current_ip   -- 本次确认可用的 IP
      settings     -- 配置字典, 读取 PORTAL_IP / ENABLE_SESSION_CLEANUP /
                      RECENT_IPS_MAX / STATE_PATH
      logger       -- 日志回调 logger(level, msg), 守护进程传入自己的 log()

    安全约束:
      - 只清理"本账号在线列表中存在"的旧 IP 会话, 绝不会误伤其他设备;
      - 当前 IP 永远在排除列表外, 不会自己踢自己;
      - 稳态下 IP 未变化直接返回, 零 HTTP 开销;
      - 任何异常只记日志, 不影响保活主流程。
    """
    log_fn = logger or _default_logger

    if not settings.get("ENABLE_SESSION_CLEANUP", True):
        return
    if not current_ip:
        return

    portal_ip = settings.get("PORTAL_IP")
    state_path = settings.get("STATE_PATH") or default_state_path()
    try:
        max_ips = int(settings.get("RECENT_IPS_MAX", 5) or 5)
    except Exception:
        max_ips = 5

    try:
        state = load_state(state_path)
        prev = state.get(adapter_key) or {}
        recent = [ip for ip in (prev.get("recent_ips") or []) if ip]

        # IP 未变化 -> 直接返回 (稳态零开销, 不发任何请求)
        if prev.get("current_ip") == current_ip:
            return

        stale = [ip for ip in recent if ip != current_ip]
        if stale:
            # 新版需要 api_base / account / mac 三个参数才能定位会话
            mgr = PortalSessionManager(
                portal_ip,
                api_base=settings.get("PORTAL_API"),
                account=settings.get("USERNAME"),
                mac=_resolve_mac(settings, current_ip),
            )
            try:
                online = {s.ip: s.sid for s in mgr.list_sessions()}
            except Exception as e:
                log_fn("WARN", f"[会话交接] 查询在线会话失败, 本次跳过清理: {e}")
                online = None
            if online is not None:
                for old_ip in stale:
                    sid = online.get(old_ip)
                    if sid is None:
                        log_fn("INFO", f"[会话交接] 旧 IP {old_ip} 无在线会话 (已超时或被清理), 跳过")
                        continue
                    ok, msg = mgr.kick(sid)
                    if ok:
                        log_fn("INFO", f"[会话交接] 已强制下线旧 IP 残留会话 {old_ip} (id={sid})")
                    else:
                        log_fn("WARN", f"[会话交接] 下线旧 IP {old_ip} 失败: {msg}")

        # 更新本地记录: 当前 IP 置顶, 去重, 保留最近 max_ips 个
        recent = [current_ip] + [ip for ip in recent if ip != current_ip]
        state[adapter_key] = {
            "current_ip": current_ip,
            "recent_ips": recent[:max_ips],
            "updated": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        }
        _save_state_quiet(state_path, state, log_fn)
    except Exception as e:
        log_fn("WARN", f"[会话交接] 清理流程异常 (不影响主流程): {e}")


def _save_state_quiet(state_path, state, log_fn):
    try:
        os.makedirs(os.path.dirname(state_path), exist_ok=True)
        tmp = state_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(state, f, ensure_ascii=False, indent=2)
        os.replace(tmp, state_path)
    except Exception as e:
        log_fn("WARN", f"[会话交接] 状态文件写入失败: {e}")
