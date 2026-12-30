#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
南京审计大学校园网核心层 (nau_core)
Project: NAU-AutoLogin
Location: nau_core.py

按 docs/FIX_SPEC_2026-12.md 第三节契约实现，纯标准库，Windows / Linux 均可导入。

职责:
  1. HTTP 传输层: 门户是内网地址，强制 ProxyHandler({}) 永不走系统代理 (F9: 绑源 IP 时
     若继承系统代理会因源地址不在代理网卡上直接 WinError 10049); 传入 source_ip 时
     HTTP 与 HTTPS 都必须绑定该源地址。
  2. 门户协议: JSONP 解析 / 账号级全量会话 (mac/find) / 来源 IP 级在线行 (online_list)。
  3. 在线判定 (需求 8): 只认 online_list (F1/F10)，禁用 3.htm / Dr.COMWebLoginID_3 / Gno
     之类静态标记 (F6)。
  4. 单会话注销 (需求 3): 强制同时携带 ip + mac 才能定向注销 (F4)，服务端返回值不可信
     (F5) 故默认重新复核。
  5. 本机标识: 路由源 IP / 同网卡 IPv6 / 按 IP 反查网卡 MAC (需求 6、7)。F12 实测
     标准库 uuid 模块的 getnode() 在双网卡机器上会取错网卡，本模块绝不使用。
  6. IP 交接清理 (需求 13): 只定向注销 state 中记录的历史 IP，当前 IP 永不出现在注销列表。

平台差异只允许出现在 mac_for_ip() / local_ipv6_for() 内部的 sys.platform 分支。
本模块不 import requests，也不 import nau_autologin（.pyw 在非 Windows 平台不可导入）。
"""

import base64
import ctypes
import http.client
import ipaddress
import json
import os
import re
import secrets
import socket
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime

__all__ = [
    "DEFAULT_PORTAL_IP",
    "DEFAULT_PORTAL_API",
    "DEFAULT_AC_IP",
    "DEFAULT_AC_NAME",
    "DEFAULT_CAMPUS_DNS",
    "DEFAULT_DETECT_URL",
    "DEFAULT_DETECT_URLS",
    "parse_detect_urls",
    "mask_account",
    "resolve_channel_credentials",
    "PortalError",
    "TransportError",
    "PortalRejected",
    "NoRedirectHandler",
    "open_url",
    "http_get",
    "http_post_form",
    "resolve_host_via_dns",
    "tcp_ping_probe",
    "parse_jsonp",
    "local_ip_for",
    "local_ipv6_for",
    "route_dev_for",
    "mac_for_ip",
    "list_sessions",
    "local_session",
    "is_online",
    "_is_nat_private_ip",
    "logout",
    "cleanup_stale",
    "default_state_path",
    "load_state",
    "save_state",
]

# ==================== 常量 ====================

DEFAULT_PORTAL_IP = "10.255.252.12"
DEFAULT_PORTAL_API = "http://10.255.252.12:803/eportal/portal/"
DEFAULT_AC_IP = "10.255.255.22"
DEFAULT_AC_NAME = "bras"
DEFAULT_CAMPUS_DNS = ("172.17.188.22", "172.17.188.23")
DEFAULT_DETECT_URL = "http://connect.rom.miui.com/generate_204"
# 默认至少提供 2 个独立可信外部 HTTP 204 端点，用于交叉核验避免单点抖动误判
DEFAULT_DETECT_URLS = (
    "http://connect.rom.miui.com/generate_204",
    "http://cp.cloudflare.com/generate_204",
)


def parse_detect_urls(raw_urls=None, legacy_url="", default_urls=DEFAULT_DETECT_URLS):
    """解析多点外网探针 URL 列表（纯标准库，支持逗号/分号/换行分隔并保持顺序去重）。

    优先级:
      1. 显式传入的 raw_urls（非空时直接使用）
      2. 仅显式配置单值 legacy_url 时返回 (legacy_url,)，保证旧配置与单测向后兼容
      3. 均未配置时回落 default_urls（至少 2 个独立可信外部 HTTP 204 端点）
    """
    candidates = []
    if isinstance(raw_urls, (list, tuple, set)):
        for item in raw_urls:
            if item is None:
                continue
            for part in re.split(r"[,;\r\n]+", str(item)):
                cleaned = part.strip()
                if cleaned and cleaned not in candidates:
                    candidates.append(cleaned)
    elif raw_urls is not None:
        text = str(raw_urls).strip()
        if text:
            for part in re.split(r"[,;\r\n]+", text):
                cleaned = part.strip()
                if cleaned and cleaned not in candidates:
                    candidates.append(cleaned)
    if candidates:
        return tuple(candidates)

    single = str(legacy_url or "").strip()
    if single:
        return (single,)

    fallback = []
    for item in (default_urls or (DEFAULT_DETECT_URL,)):
        cleaned = str(item or "").strip()
        if cleaned and cleaned not in fallback:
            fallback.append(cleaned)
    return tuple(fallback)


def mask_account(account):
    """对校园网账号做日志脱敏（例如 202612345 -> 20***45），绝不泄露完整账号。"""
    text = str(account or "").strip()
    if not text:
        return "<未配置>"
    if len(text) <= 2:
        return "***"
    if len(text) <= 4:
        return text[0] + "***"
    return text[:2] + "***" + text[-2:]


def resolve_channel_credentials(primary_username, primary_password,
                                wlan_username="", wlan_password="",
                                channel="default"):
    """按通道解析有效认证凭据，返回 (username, password, is_dedicated, warning)。

    规则:
      * channel != "wlan" 时直接返回主账号 (primary_username, primary_password, False, "")。
      * channel == "wlan" 时:
        - NAU_WLAN_USERNAME 与 NAU_WLAN_PASSWORD 均非空 -> 使用独立无线凭据 (is_dedicated=True)。
        - 仅配置其中一项 -> 输出告警并回退主账号，绝不拿账号 B 配密码 A 发请求。
        - 均为空 -> 无缝回退主账号（100% 向后兼容）。
    """
    p_user = str(primary_username or "").strip()
    p_pass = str(primary_password or "").strip()
    ch = str(channel or "default").strip().lower()
    if ch not in ("wlan", "wifi"):
        return p_user, p_pass, False, ""

    w_user = str(wlan_username or "").strip()
    w_pass = str(wlan_password or "").strip()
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

DEFAULT_TIMEOUT = 8
USER_AGENT = "NAU-AutoLogin/3.0 (nau_core)"

# 门户 JSONP 回调名由服务端决定（实测恒为 dr0001），解析时不能依赖自己传入的 callback
_JSONP_RE = re.compile(r"^\s*[A-Za-z_$][A-Za-z0-9_$.]*\s*\((.*)\)\s*;?\s*$", re.S)

# 门户 logout 接口把 uuid 当会话占位，实测传全零即可 (F4 靠 ip+mac 定位)
_ZERO_UUID = "00000000-0000-0000-0000-000000000000"

# Windows 子进程静默参数（避免守护进程弹黑框）
CREATE_NO_WINDOW = 0x08000000

# Win32 GetAdaptersAddresses 相关常量
AF_UNSPEC = 0
AF_INET = 2
AF_INET6 = 23
GAA_FLAG_SKIP_ANYCAST = 0x0002
GAA_FLAG_SKIP_MULTICAST = 0x0004
GAA_FLAG_SKIP_DNS_SERVER = 0x0008
GAA_FLAG_INCLUDE_GATEWAYS = 0x0080
GAA_FLAGS = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER

# Linux ioctl 常量
_SIOCGIFADDR = 0x8915


# ==================== 异常 ====================


class PortalError(Exception):
    """门户相关错误的基类。"""


class TransportError(PortalError):
    """网络不可达、响应无法解析等传输层失败。"""


class PortalRejected(PortalError):
    """门户业务拒绝: result != 1。

    保留 result / msg / endpoint 三个属性，便于上层转换成自己的错误类型。
    """

    def __init__(self, result=None, msg="", endpoint=""):
        self.result = result
        self.msg = msg or ""
        self.endpoint = endpoint or "portal"
        super().__init__("%s 返回 result=%r msg=%r" % (self.endpoint, result, self.msg))


# ==================== HTTP 传输层 ====================


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """禁止重定向，用于探测类请求。

    注意: redirect_request 的签名必须带 headers。urllib 以 7 个位置参数调用它，
    少写一个会抛 TypeError（历史 bug）。
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _create_bound_socket(address, timeout=socket._GLOBAL_DEFAULT_TIMEOUT, source_address=None):
    """创建绑定指定源 IP 的 TCP 套接字；Linux 下有权限时附加 SO_BINDTODEVICE 防弱主机串网卡。"""
    host, port = address
    err = None
    bind_ifname = ""
    if source_address and source_address[0] and sys.platform.startswith("linux"):
        try:
            bind_ifname = _linux_ifname_for_ipv4(source_address[0])
        except Exception:
            bind_ifname = ""
    for res in socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM):
        af, socktype, proto, _canonname, sa = res
        sock = None
        try:
            sock = socket.socket(af, socktype, proto)
            if timeout is not socket._GLOBAL_DEFAULT_TIMEOUT and timeout is not None:
                sock.settimeout(timeout)
            if bind_ifname:
                try:
                    sock.setsockopt(socket.SOL_SOCKET, 25, bind_ifname.encode("ascii") + b"\0")
                except OSError:
                    pass
            if source_address:
                sock.bind(source_address)
            sock.connect(sa)
            return sock
        except OSError as exc:
            err = exc
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
    if err is not None:
        raise err
    raise OSError("getaddrinfo returned an empty list")


class _SourceBoundHTTPHandler(urllib.request.HTTPHandler):
    """把 HTTP 连接的源地址绑定到指定网卡 IP。"""

    def __init__(self, source_ip):
        super().__init__()
        self._source_ip = source_ip

    def http_open(self, req):
        return self.do_open(self._make_connection, req)

    def _make_connection(self, host, timeout=None, **kwargs):
        conn = http.client.HTTPConnection(host, timeout=timeout,
                                          source_address=(self._source_ip, 0))
        conn._create_connection = _create_bound_socket
        return conn


class _SourceBoundHTTPSHandler(urllib.request.HTTPSHandler):
    """把 HTTPS 连接的源地址绑定到指定网卡 IP（CAS 也要绑，见需求 4）。"""

    def __init__(self, source_ip):
        super().__init__()
        self._source_ip = source_ip

    def https_open(self, req):
        return self.do_open(self._make_connection, req)

    def _make_connection(self, host, timeout=None, **kwargs):
        conn = http.client.HTTPSConnection(host, timeout=timeout,
                                           source_address=(self._source_ip, 0), **kwargs)
        conn._create_connection = _create_bound_socket
        return conn


def _describe_error(exc):
    """把 urllib / socket 异常压成一句可读原因。"""
    reason = getattr(exc, "reason", None)
    if reason is not None:
        exc = reason
    text = str(exc)
    name = exc.__class__.__name__
    return ("%s: %s" % (name, text)) if text else name


def open_url(url, *, data=None, headers=None, source_ip=None, timeout=DEFAULT_TIMEOUT,
             allow_redirects=True):
    """最小 HTTP 层: 强制不走代理、可按源 IP 绑定、可选禁止重定向。

    返回 (status, body_text, final_url)。传输失败一律抛 TransportError。
    """
    handlers = [urllib.request.ProxyHandler({})]
    if not allow_redirects:
        handlers.append(NoRedirectHandler())
    if source_ip:
        handlers.append(_SourceBoundHTTPHandler(source_ip))
        handlers.append(_SourceBoundHTTPSHandler(source_ip))

    req_headers = {"User-Agent": USER_AGENT}
    if headers:
        req_headers.update(headers)

    opener = urllib.request.build_opener(*handlers)
    request = urllib.request.Request(url, data=data, headers=req_headers)

    try:
        with opener.open(request, timeout=timeout) as response:
            raw = response.read()
            status = getattr(response, "status", None)
            if status is None:
                status = response.getcode()
            final_url = response.geturl() if hasattr(response, "geturl") else url
            return int(status), raw.decode("utf-8", "replace"), final_url
    except urllib.error.HTTPError as exc:
        # HTTP 错误码本身不是传输失败: 把响应体交回上层，由 JSONP 解析判定
        try:
            raw = exc.read() or b""
        except Exception:
            raw = b""
        return int(exc.code), raw.decode("utf-8", "replace"), url
    except (urllib.error.URLError, http.client.HTTPException, socket.timeout,
            OSError, ValueError) as exc:
        raise TransportError("请求失败 %s: %s" % (url, _describe_error(exc)))


def http_get(url, params=None, *, source_ip=None, timeout=DEFAULT_TIMEOUT):
    """GET 请求，params 拼到 query string。"""
    target = url
    if params:
        query = urllib.parse.urlencode(params, doseq=True)
        target = target + ("&" if "?" in target else "?") + query
    return open_url(target, source_ip=source_ip, timeout=timeout)


def http_post_form(url, fields, *, source_ip=None, timeout=DEFAULT_TIMEOUT, headers=None):
    """POST application/x-www-form-urlencoded。"""
    body = urllib.parse.urlencode(fields or {}, doseq=True).encode("utf-8")
    req_headers = {"Content-Type": "application/x-www-form-urlencoded"}
    if headers:
        req_headers.update(headers)
    return open_url(url, data=body, headers=req_headers,
                    source_ip=source_ip, timeout=timeout)


def _encode_dns_name(hostname):
    """把主机名编码为 RFC 1035 的 QNAME；非法名称返回空字节串。"""
    text = str(hostname or "").strip().rstrip(".")
    if not text:
        return b""
    try:
        ascii_name = text.encode("idna").decode("ascii")
    except (UnicodeError, ValueError):
        return b""
    labels = ascii_name.split(".")
    if any(not label or len(label) > 63 for label in labels):
        return b""
    encoded = bytearray()
    for label in labels:
        raw = label.encode("ascii")
        encoded.append(len(raw))
        encoded.extend(raw)
    encoded.append(0)
    if len(encoded) > 255:
        return b""
    return bytes(encoded)


def _decode_dns_name(packet, offset):
    """安全解码 DNS 域名，返回 (名称, 下一个偏移)；畸形指针返回 (None, 0)。"""
    labels = []
    next_offset = None
    jumps = 0
    while True:
        if offset >= len(packet):
            return None, 0
        length = packet[offset]
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(packet):
                return None, 0
            pointer = ((length & 0x3F) << 8) | packet[offset + 1]
            if next_offset is None:
                next_offset = offset + 2
            jumps += 1
            if jumps > 32 or pointer >= len(packet):
                return None, 0
            offset = pointer
            continue
        if length & 0xC0:
            return None, 0
        offset += 1
        if length == 0:
            return ".".join(labels), (next_offset if next_offset is not None else offset)
        if length > 63 or offset + length > len(packet):
            return None, 0
        try:
            labels.append(packet[offset:offset + length].decode("ascii"))
        except UnicodeDecodeError:
            return None, 0
        offset += length


def _parse_dns_a_response(packet, transaction_id):
    """解析 DNS 响应，仅返回 TYPE=A、CLASS=IN、RDLENGTH=4 的记录。"""
    if len(packet) < 12 or struct.unpack("!H", packet[:2])[0] != transaction_id:
        return []
    flags, qdcount, ancount, _nscount, _arcount = struct.unpack("!HHHHH", packet[2:12])
    if (not flags & 0x8000 or flags & 0x0200 or (flags & 0x000F) != 0
            or qdcount > 128 or ancount > 512):
        return []

    offset = 12
    for _ in range(qdcount):
        _name, offset = _decode_dns_name(packet, offset)
        if _name is None or offset + 4 > len(packet):
            return []
        offset += 4

    addresses = []
    for _ in range(ancount):
        _name, offset = _decode_dns_name(packet, offset)
        if _name is None or offset + 10 > len(packet):
            return []
        rtype, rclass, _ttl, rdlength = struct.unpack("!HHIH", packet[offset:offset + 10])
        offset += 10
        end = offset + rdlength
        if end > len(packet):
            return []
        if rtype == 1 and rclass == 1 and rdlength == 4:
            address = socket.inet_ntoa(packet[offset:end])
            if address and address not in addresses:
                addresses.append(address)
        offset = end
    return addresses


def resolve_host_via_dns(hostname, *, dns_servers=DEFAULT_CAMPUS_DNS,
                         source_ip=None, timeout=1.5):
    """绕过系统 DNS，直接向校内 DNS 查询 IPv4 A 记录；失败静默返回空列表。"""
    target = str(hostname or "").strip()
    if not target:
        return []
    try:
        literal = ipaddress.ip_address(target)
    except ValueError:
        literal = None
    if literal is not None:
        return [target] if literal.version == 4 else []

    qname = _encode_dns_name(target)
    if not qname:
        return []
    transaction_id = secrets.randbits(16)
    query = struct.pack("!HHHHHH", transaction_id, 0x0100, 1, 0, 0, 0) + qname + struct.pack("!HH", 1, 1)

    for server in dns_servers:
        sock = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(float(timeout))
            if source_ip:
                sock.bind((str(source_ip), 0))
            sock.sendto(query, (str(server).strip(), 53))
            packet, _peer = sock.recvfrom(65535)
            addresses = _parse_dns_a_response(packet, transaction_id)
            if addresses:
                return addresses
        except Exception:
            continue
        finally:
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass
    return []


def tcp_ping_probe(targets=(("223.5.5.5", 53), ("119.29.29.29", 53)), *,
                   source_ip=None, timeout=2.0):
    """用纯 IP TCP 连接探测外网，避免再次依赖 DNS。"""
    tried = []
    for target in targets:
        try:
            host, port = target
            host = str(host).strip()
            port = int(port)
            tried.append("%s:%d" % (host, port))
        except (TypeError, ValueError):
            continue
        sock = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(float(timeout))
            if source_ip:
                sock.bind((str(source_ip), 0))
            sock.connect((host, port))
            return True, "tcp probe ok: %s:%d" % (host, port)
        except Exception:
            continue
        finally:
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass
    detail = ", ".join(tried) if tried else "无有效目标"
    return False, "tcp probe unreachable: %s" % detail


def parse_jsonp(text):
    """剥掉 JSONP 外壳并解析为 dict。

    空响应、非 JSON、非对象负载全部抛 TransportError（契约要求）。
    """
    if text is None:
        raise TransportError("JSONP 响应为空（None）")
    stripped = str(text).strip()
    if not stripped:
        raise TransportError("JSONP 响应为空")
    # 去掉可能存在的 BOM
    stripped = stripped.lstrip("\ufeff").strip()

    match = _JSONP_RE.match(stripped)
    payload = match.group(1) if match else stripped
    try:
        data = json.loads(payload)
    except (ValueError, TypeError) as exc:
        raise TransportError("JSONP 解析失败: %s（原始片段: %r）"
                             % (exc, stripped[:160]))
    if not isinstance(data, dict):
        raise TransportError("JSONP 负载不是 JSON 对象（原始片段: %r）" % (stripped[:160],))
    return data


# ==================== 通用小工具 ====================


def _api_base(api_base):
    base = (api_base or DEFAULT_PORTAL_API).strip()
    if not base.endswith("/"):
        base += "/"
    return base


def _api_url(api_base, endpoint):
    return _api_base(api_base) + endpoint.lstrip("/")


def _b64(text):
    return base64.b64encode((text or "").encode("utf-8")).decode("ascii")


def _strip_host(value):
    """容忍调用方把 URL 或 "ip:port" 当成目标地址传进来。"""
    text = str(value or "").strip()
    if not text:
        return ""
    if "://" in text:
        text = text.split("://", 1)[1]
    text = text.split("/", 1)[0]
    if text.startswith("["):
        return text[1:].split("]", 1)[0]
    if ":" in text:
        head, _, tail = text.rpartition(":")
        if head and tail.isdigit():
            return head
    return text


def _normalize_mac(value):
    """归一化为 12 位小写十六进制；非法值一律返回空串（绝不猜）。"""
    if value is None:
        return ""
    text = str(value).strip().lower()
    for sep in ("-", ":", ".", " ", "\t"):
        text = text.replace(sep, "")
    if len(text) != 12:
        return ""
    if any(ch not in "0123456789abcdef" for ch in text):
        return ""
    if text == "000000000000":
        return ""
    return text


def _ip_equal(left, right):
    """比较两个 IP 字符串，同时兼容 IPv4 与 IPv6 的压缩写法。"""
    if left is None or right is None:
        return False
    a = str(left).strip().split("%", 1)[0]
    b = str(right).strip().split("%", 1)[0]
    if not a or not b:
        return False
    if a == b:
        return True
    for family in (socket.AF_INET, socket.AF_INET6):
        try:
            return socket.inet_pton(family, a) == socket.inet_pton(family, b)
        except (OSError, ValueError):
            continue
    return False


def _run_command(cmd, timeout=5):
    """静默执行外部命令，任何失败都返回空串（绝不向外抛异常）。"""
    try:
        kwargs = {}
        if os.name == "nt":
            kwargs["creationflags"] = CREATE_NO_WINDOW
            startupinfo = subprocess.STARTUPINFO()
            startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            startupinfo.wShowWindow = 0
            kwargs["startupinfo"] = startupinfo
        completed = subprocess.run(cmd, stdout=subprocess.PIPE,
                                   stderr=subprocess.DEVNULL, timeout=timeout,
                                   **kwargs)
        return completed.stdout.decode("utf-8", "replace")
    except Exception:
        return ""


def _run_powershell(script, timeout=6):
    """执行 PowerShell 脚本片段，失败返回空串（绝不向外抛异常）。"""
    return _run_command(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
        timeout=timeout)


# ==================== 本机标识 ====================


def local_ip_for(portal_ip):
    """UDP connect 技巧取访问门户时内核会选用的源 IP；无路由返回 None。

    注意: UDP connect 不发送任何报文，只是让内核完成路由选路。
    """
    target = _strip_host(portal_ip)
    if not target:
        return None
    sock = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(0.5)
        sock.connect((target, 9))
        address = sock.getsockname()[0]
        return address or None
    except (OSError, ValueError):
        return None
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def route_dev_for(target_ip, source_ip=None):
    """Linux 只读查询到目标地址的路由网卡；其他平台或查询失败返回空串。

    ip route get 只读取内核路由表，不发送探测包，也不修改路由或防火墙。
    """
    if not sys.platform.startswith("linux"):
        return ""
    target = _strip_host(target_ip)
    if not target:
        return ""
    cmd = ["ip", "-4", "route", "get", target]
    if source_ip:
        cmd.extend(["from", str(source_ip).strip()])
    output = _run_command(cmd)
    match = re.search(r"(?:^|\s)dev\s+(\S+)", output)
    return match.group(1) if match else ""


def _linux_read_if_inet6():
    """/proc/net/if_inet6 -> [(网卡名, 地址, scope)]；读不到返回空列表。"""
    entries = []
    try:
        with open("/proc/net/if_inet6", "r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                parts = line.split()
                if len(parts) < 6:
                    continue
                raw_hex, _ifindex, _plen, scope, _flags, ifname = parts[:6]
                if len(raw_hex) != 32:
                    continue
                try:
                    address = socket.inet_ntop(socket.AF_INET6, bytes.fromhex(raw_hex))
                    scope_value = int(scope, 16)
                except (OSError, ValueError):
                    continue
                entries.append((ifname, address, scope_value))
    except OSError:
        return []
    return entries


def _linux_ifname_for_ipv4(ipv4):
    """Linux: 找出持有该 IPv4 的网卡名。"""
    target = (ipv4 or "").strip()
    if not target:
        return ""
    sock = None
    try:
        import fcntl  # 仅 Linux 存在，延迟导入
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        for _index, name in socket.if_nameindex():
            if name == "lo":
                continue
            ifreq = struct.pack("256s", name.encode("utf-8", "replace")[:15])
            try:
                result = fcntl.ioctl(sock.fileno(), _SIOCGIFADDR, ifreq)
            except OSError:
                continue
            address = socket.inet_ntoa(result[20:24])
            if address == target:
                return name
    except Exception:
        pass
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass

    # 兜底: 解析 ip 命令输出
    output = _run_command(["ip", "-o", "-4", "addr", "show"], timeout=3)
    for line in output.splitlines():
        match = re.match(r"^\d+:\s+(\S+)\s+inet\s+([0-9.]+)/", line.strip())
        if match and match.group(2) == target:
            return match.group(1)
    return ""


def _linux_mac_for_ifname(ifname):
    path = "/sys/class/net/%s/address" % ifname
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            return handle.read().strip().lower()
    except OSError:
        return ""


def _linux_mac_for_ip(target):
    if ":" in target:
        # IPv6: 从 /proc/net/if_inet6 反查网卡
        for ifname, address, _scope in _linux_read_if_inet6():
            if _ip_equal(address, target):
                return _linux_mac_for_ifname(ifname)
        return ""
    ifname = _linux_ifname_for_ipv4(target)
    if not ifname:
        return ""
    return _linux_mac_for_ifname(ifname)


# 这些网卡上的 IPv6 与校园网出口无关，绝不能当成 eportal 的 IPv6 上报
_VIRTUAL_V6_ALIAS_MARKS = (
    "tailscale", "zerotier", "wireguard", "openvpn", "vethernet", "vmware",
    "virtualbox", "hyper-v", "loopback", "isatap", "teredo", "bluetooth",
)


def _windows_ipv6_for(portal_ip):
    """Windows: 先按 IPv4 反查 InterfaceAlias，再取【同一块网卡】上的全局 IPv6。

    实测教训（2026-12）：

      * WLAN（10.200.48.84）在该网络下根本没有 IPv6，本函数必须返回空串；
      * 早期实现有一条"兜底：任取一块网卡的全局 IPv6"，会把 Tailscale 的
        fd7a:115c:a1e0::2 报成 eportal 的 IPv6 —— 这是跨网卡的错误地址，
        比留空更糟：eportal 会拿它去 Radius 取授权码，导致认证失败或串号。

    因此这里【不做跨网卡兜底】：反查不到与目标 IPv4 同网卡的 IPv6 时返回 ""
    （eportal 对空 IPv6 是容忍的，build_state 里也允许空）。
    """
    ipv4 = local_ip_for(portal_ip)
    if not ipv4 or not re.match(r"^\d{1,3}(\.\d{1,3}){3}$", ipv4):
        return ""

    # 反查该 IPv4 所属网卡名，并连同该网卡上的候选 IPv6 一起返回，
    # 用网卡别名过滤掉虚拟网卡，避免任何形式的跨网卡取值。
    script = (
        "$ErrorActionPreference='SilentlyContinue';"
        "$alias=(Get-NetIPAddress -AddressFamily IPv4 -IPAddress '%s' | "
        "Select-Object -First 1 -ExpandProperty InterfaceAlias);"
        "if($alias){"
        "  $rows = Get-NetIPAddress -AddressFamily IPv6 -InterfaceAlias $alias | "
        "    Where-Object {$_.AddressState -eq 'Preferred' -and "
        "$_.IPAddress -notlike 'fe80*' -and $_.IPAddress -ne '::1'};"
        "  foreach($r in $rows){ $alias + '|' + $r.IPAddress }"
        "}"
    ) % ipv4

    output = _run_powershell(script).strip()
    if not output:
        return ""

    for line in output.splitlines():
        line = line.strip()
        if "|" not in line:
            continue
        alias, _, address = line.partition("|")
        alias_l = alias.strip().lower()
        address = address.strip()
        if not address or ":" not in address:
            continue
        if any(mark in alias_l for mark in _VIRTUAL_V6_ALIAS_MARKS):
            continue
        return address
    return ""


def local_ipv6_for(portal_ip):
    """与来源 IPv4 同网卡的全局 IPv6 地址；没有则返回空串（需求 7）。"""
    try:
        if sys.platform.startswith("win"):
            return _windows_ipv6_for(portal_ip)
        if sys.platform.startswith("linux"):
            entries = [item for item in _linux_read_if_inet6()
                       if item[2] == 0 and not item[1].lower().startswith("fe80")]
            if not entries:
                return ""
            # 调用方传入本机源 IPv4 时直接反查其网卡；仅在门户地址等非本机目标上
            # 才按默认路由选源，避免双网卡默认路由选错网卡。
            target = (portal_ip or "").strip()
            ifname = _linux_ifname_for_ipv4(target)
            if not ifname:
                ipv4 = local_ip_for(portal_ip)
                if not ipv4:
                    return ""
                ifname = _linux_ifname_for_ipv4(ipv4)
            if not ifname:
                return ""
            if any(mark in ifname.lower() for mark in _VIRTUAL_V6_ALIAS_MARKS):
                return ""
            for entry in entries:
                if entry[0] == ifname:
                    return entry[1]
            return ""
    except Exception:
        return ""
    return ""


# ---- Windows GetAdaptersAddresses 结构定义 ----
# 与 nau_autologin.pyw 的历史实现同源，但这里改成"按 IP 匹配网卡"的版本，
# 因为 F12 实测按网卡名或 uuid 模块的 getnode() 在双网卡机器上会取错。


class _SOCKET_ADDRESS(ctypes.Structure):
    _fields_ = [
        ("lpSockaddr", ctypes.c_void_p),
        ("iSockaddrLength", ctypes.c_int),
    ]


class _SockaddrIn(ctypes.Structure):
    """IPv4 sockaddr: 前两字节是 family。"""

    _fields_ = [
        ("sin_family", ctypes.c_ushort),
        ("sin_port", ctypes.c_ushort),
        ("sin_addr", ctypes.c_ubyte * 4),
        ("sin_zero", ctypes.c_ubyte * 8),
    ]


class _SockaddrIn6(ctypes.Structure):
    """IPv6 sockaddr: family / port / flowinfo / 16 字节地址 / scope_id。"""

    _fields_ = [
        ("sin6_family", ctypes.c_ushort),
        ("sin6_port", ctypes.c_ushort),
        ("sin6_flowinfo", ctypes.c_uint32),
        ("sin6_addr", ctypes.c_ubyte * 16),
        ("sin6_scope_id", ctypes.c_uint32),
    ]


class _IP_ADAPTER_UNICAST_ADDRESS(ctypes.Structure):
    pass


_IP_ADAPTER_UNICAST_ADDRESS._fields_ = [
    ("Length", ctypes.c_ulong),
    ("Flags", ctypes.c_ulong),
    ("Next", ctypes.POINTER(_IP_ADAPTER_UNICAST_ADDRESS)),
    ("Address", _SOCKET_ADDRESS),
]


class _IP_ADAPTER_ADDRESSES(ctypes.Structure):
    pass


_IP_ADAPTER_ADDRESSES._fields_ = [
    ("Length", ctypes.c_ulong),
    ("IfIndex", ctypes.c_ulong),
    ("Next", ctypes.POINTER(_IP_ADAPTER_ADDRESSES)),
    ("AdapterName", ctypes.c_char_p),
    ("FirstUnicastAddress", ctypes.POINTER(_IP_ADAPTER_UNICAST_ADDRESS)),
    ("FirstAnycastAddress", ctypes.c_void_p),
    ("FirstMulticastAddress", ctypes.c_void_p),
    ("FirstDnsServerAddress", ctypes.c_void_p),
    ("DnsSuffix", ctypes.c_wchar_p),
    ("Description", ctypes.c_wchar_p),
    ("FriendlyName", ctypes.c_wchar_p),
    ("PhysicalAddress", ctypes.c_ubyte * 8),
    ("PhysicalAddressLength", ctypes.c_ulong),
    ("Flags", ctypes.c_ulong),
    ("Mtu", ctypes.c_ulong),
    ("IfType", ctypes.c_ulong),
    ("OperStatus", ctypes.c_ulong),
    ("Ipv6IfIndex", ctypes.c_ulong),
    ("ZoneIndices", ctypes.c_ulong * 16),
    ("FirstPrefix", ctypes.c_void_p),
    ("TransmitLinkSpeed", ctypes.c_uint64),
    ("ReceiveLinkSpeed", ctypes.c_uint64),
    ("FirstWinsServerAddress", ctypes.c_void_p),
    ("FirstGatewayAddress", ctypes.c_void_p),
]


_iphlpapi = None


def _get_iphlpapi():
    """延迟加载 iphlpapi.dll，保证本模块在 Linux 上也能正常导入。"""
    global _iphlpapi
    if _iphlpapi is None:
        _iphlpapi = ctypes.WinDLL("iphlpapi.dll")
        _iphlpapi.GetAdaptersAddresses.restype = ctypes.c_ulong
        _iphlpapi.GetAdaptersAddresses.argtypes = [
            ctypes.c_ulong, ctypes.c_ulong, ctypes.c_void_p,
            ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulong),
        ]
    return _iphlpapi


def _windows_iter_adapters():
    """遍历 GetAdaptersAddresses，产出 (网卡名, MAC, [本网卡的 IP 字符串])。

    缓冲区不足时按系统回填的 size 重试，不依赖 GetAdaptersAddresses 的
    MiErrorLayout（在 <3.3 与 >=3.3 上 error_code 的字段顺序不同），
    因此这里只判断返回值非 0 且 size 增长。
    """
    try:
        iphlpapi = _get_iphlpapi()
    except Exception:
        return

    size = ctypes.c_ulong(16 * 1024)
    result = None
    for _attempt in range(6):
        previous_size = size.value
        buffer = ctypes.create_string_buffer(size.value)
        code = iphlpapi.GetAdaptersAddresses(AF_UNSPEC, GAA_FLAGS, None,
                                             ctypes.byref(buffer), ctypes.byref(size))
        if code == 0:
            result = buffer
            break
        if size.value <= previous_size:
            return
    if result is None:
        return

    pointer = ctypes.cast(result, ctypes.POINTER(_IP_ADAPTER_ADDRESSES))
    while pointer:
        adapter = pointer.contents
        names = []
        unicast = adapter.FirstUnicastAddress
        while unicast:
            sockaddr_ptr = unicast.contents.Address.lpSockaddr
            if sockaddr_ptr:
                family = ctypes.cast(sockaddr_ptr, ctypes.POINTER(ctypes.c_ushort)).contents.value
                if family == AF_INET:
                    sockaddr4 = ctypes.cast(sockaddr_ptr, ctypes.POINTER(_SockaddrIn)).contents
                    names.append(".".join(str(byte) for byte in sockaddr4.sin_addr))
                elif family == AF_INET6:
                    sockaddr6 = ctypes.cast(sockaddr_ptr, ctypes.POINTER(_SockaddrIn6)).contents
                    try:
                        text = socket.inet_ntop(socket.AF_INET6, bytes(sockaddr6.sin6_addr))
                        if sockaddr6.sin6_scope_id:
                            text = "%s%%%d" % (text, sockaddr6.sin6_scope_id)
                        names.append(text)
                    except OSError:
                        pass
            unicast = unicast.contents.Next

        mac = ""
        try:
            length = int(adapter.PhysicalAddressLength)
            if 0 < length <= 8:
                # PhysicalAddress 是字节数组，注意按无符号输出
                mac = "".join("%02x" % (adapter.PhysicalAddress[index] & 0xFF)
                              for index in range(length))
        except Exception:
            mac = ""

        yield (adapter.FriendlyName or ""), mac, names
        pointer = adapter.Next


def _windows_mac_for_ip(target):
    for _name, mac, addresses in _windows_iter_adapters():
        for address in addresses:
            if _ip_equal(address, target):
                normalized = _normalize_mac(mac)
                if normalized:
                    return normalized
    return ""


def mac_for_ip(ip):
    """按本机 IP 反查所属网卡的 MAC（12 位小写十六进制），取不到返回 ""。

    需求 6 / F12: 必须按 IP 匹配网卡，绝不退回 uuid 模块的 getnode()。
    """
    target = str(ip or "").strip()
    if not target:
        return ""
    try:
        if sys.platform.startswith("win"):
            return _normalize_mac(_windows_mac_for_ip(target))
        if sys.platform.startswith("linux"):
            return _normalize_mac(_linux_mac_for_ip(target))
    except Exception:
        return ""
    return ""


# ==================== 门户协议 ====================


def _require_ok(data, endpoint):
    """校验 result == 1，否则抛 PortalRejected。"""
    if not isinstance(data, dict):
        raise TransportError("%s 响应不是 JSON 对象" % endpoint)
    result = data.get("result")
    if result in (1, "1", "ok"):
        return data
    raise PortalRejected(result, data.get("msg") or data.get("message") or "", endpoint)


def list_sessions(*, api_base=DEFAULT_PORTAL_API, account="", source_ip=None,
                  timeout=DEFAULT_TIMEOUT, transport=None):
    """账号级全量在线会话 (F2)。

    返回原始行 dict 列表（可能为空）。result != 1 抛 PortalRejected，
    网络/解析失败抛 TransportError。
    """
    url = _api_url(api_base, "mac/find")
    params = {
        "callback": "cb",
        "user_account": account or "",
        "login_method": 1,
        "find_mac": 1,
        "wlan_user_ip": "",
        "wlan_user_mac": "",
        "jsVersion": "4.X",
        "lang": "zh",
    }
    send = transport or http_get
    _status, body, _final = send(url, params=params, source_ip=source_ip, timeout=timeout)
    parsed = parse_jsonp(body)
    try:
        data = _require_ok(parsed, "mac/find")
    except PortalRejected as exc:
        if exc.result in (0, "0") and "为空" in str(exc.msg):
            upper_account = (account or "").strip().upper()
            if account and upper_account != account:
                params["user_account"] = upper_account
                _status, body, _final = send(url, params=params, source_ip=source_ip, timeout=timeout)
                parsed = parse_jsonp(body)
                if parsed.get("result") in (0, "0") and "为空" in str(parsed.get("msg") or parsed.get("message") or ""):
                    return []
                data = _require_ok(parsed, "mac/find")
            else:
                return []
        else:
            raise

    rows = data.get("list")
    if rows is None:
        rows = []
    if not isinstance(rows, list):
        raise TransportError("mac/find 的 list 字段不是数组: %r" % (rows,))
    return [row for row in rows if isinstance(row, dict)]


def _online_list_query(*, api_base=DEFAULT_PORTAL_API, source_ip=None,
                       timeout=DEFAULT_TIMEOUT, transport=None, ac_ip=DEFAULT_AC_IP,
                       mac=None):
    """查询 online_list（来源 IP 级，F1/F10），返回 (rows, total, reason)。

    参数按门户原文传: 大写 MAC + base64 的 ip / ipv6 / ac_ip。
    实测这些参数不影响结果（服务端按来源 IP 反查），保持一致只为不依赖其宽松实现。
    """
    bind_ip = (source_ip or "").strip()
    local_mac = _normalize_mac(mac) if mac else mac_for_ip(bind_ip)
    ipv6 = local_ipv6_for(bind_ip) if bind_ip else ""

    params = {
        "callback": "cb",
        "user_account": "",
        "user_password": "",
        "wlan_user_mac": (local_mac or "").upper(),
        "wlan_user_ip": _b64(bind_ip),
        "wlan_user_ipv6": _b64(ipv6),
        "jsVersion": "4.X",
        "uuid": _ZERO_UUID,
        "login_method": 1,
        "wlan_ac_ip": _b64(ac_ip or ""),
    }
    url = _api_url(api_base, "online_list")
    send = transport or http_get
    _status, body, _final = send(url, params=params, source_ip=bind_ip or None,
                                 timeout=timeout)
    data = parse_jsonp(body)
    if not isinstance(data, dict):
        raise TransportError("online_list 响应不是 JSON 对象")

    result = data.get("result")
    rows = data.get("list")
    if rows is None:
        rows = []

    # 关键语义（实测 2026-12）：未认证/未在线的 IP，门户返回
    #   {"result":0,"msg":"获取用户在线信息数据为空！","list":[],"total":0}
    # 这里的 result=0 表示"查不到在线记录"，是【正常的未在线】，不是接口错误。
    # 若把它当 PortalRejected 抛出，调用方会把"未在线"误判成"查询失败(QUERY_ERROR)"，
    # 从而永远不触发自动登录 —— 这是比误报更严重的失效方向。
    if result in (1, "1", "ok"):
        pass
    elif result in (0, "0") and not rows:
        return [], 0, "online_list 无在线记录（未认证）"
    else:
        raise PortalRejected(result, data.get("msg") or data.get("message") or "",
                             "online_list")

    if not isinstance(rows, list):
        raise TransportError("online_list 的 list 字段不是数组: %r" % (rows,))
    rows = [row for row in rows if isinstance(row, dict)]
    total = data.get("total")
    if total is None:
        total = len(rows)
    return rows, total, "online_list total=%s" % (total,)


def local_session(*, api_base=DEFAULT_PORTAL_API, source_ip=None,
                  timeout=DEFAULT_TIMEOUT, transport=None, ac_ip=DEFAULT_AC_IP,
                  mac=None):
    """来源 IP 级的自身在线行（online_list）。找到返回该行 dict，否则 None。"""
    bind_ip = (source_ip or "").strip()
    if not bind_ip:
        # 没有目标 IP 就无法从返回行里认出"自己"，安全起见返回 None
        return None
    rows, _total, _reason = _online_list_query(api_base=api_base, source_ip=bind_ip,
                                              timeout=timeout, transport=transport,
                                              ac_ip=ac_ip, mac=mac)
    for row in rows:
        if _ip_equal(row.get("online_ip"), bind_ip):
            return row
    return None


def _is_nat_private_ip(ip_str):
    """识别家用路由器 NAT 后的 IPv4 私网地址，排除校园网直连 10.0.0.0/8。"""
    try:
        addr = ipaddress.ip_address(str(ip_str or "").strip())
    except ValueError:
        return False
    if addr.version != 4 or addr in ipaddress.ip_network("10.0.0.0/8"):
        return False
    return any(addr in network for network in (
        ipaddress.ip_network("192.168.0.0/16"),
        ipaddress.ip_network("172.16.0.0/12"),
    ))


def is_online(ip, *, api_base=DEFAULT_PORTAL_API, source_ip=None, timeout=DEFAULT_TIMEOUT,
              transport=None, ac_ip=DEFAULT_AC_IP, mac=None, account=None,
              expected_wan_ip=None):
    """真实认证判定（需求 8）：以 online_list 为准，返回 (online, row, reason)。

    source_ip 缺省时用 ip 本身绑定（F10: 不绑源时双网卡必然误判）。
    TransportError 会向外抛，调用方据此区分"查询失败"与"未在线"。
    禁止用 3.htm / Dr.COMWebLoginID_3 / Gno 等静态标记判定（F6）。
    """
    target = str(ip or "").strip()
    bind_ip = (str(source_ip).strip() if source_ip else "") or target
    if not bind_ip:
        return False, None, "未提供 IP，无法查询 online_list"

    rows, total, base_reason = _online_list_query(
        api_base=api_base, source_ip=bind_ip, timeout=timeout,
        transport=transport, ac_ip=ac_ip, mac=mac)

    for row in rows:
        if _ip_equal(row.get("online_ip"), target):
            row_account = str(row.get("user_account") or "").strip()
            expected_account = str(account or "").strip()
            acct_note = ""
            if row_account and expected_account and row_account.casefold() != expected_account.casefold():
                acct_note = " account=%s(与预期 %s 不同)" % (
                    mask_account(row_account), mask_account(expected_account))
            elif row_account:
                acct_note = " account=%s" % mask_account(row_account)
            return True, row, "%s 命中目标 %s (session=%s)%s" % (
                base_reason, target, row.get("online_session"), acct_note)

    # 家用路由器 NAT 后，门户按请求来源反查并返回 WAN 地址，而不是本机私网 IP。
    # 仅对 RFC1918 私网目标放宽，且必须有账号或预期 WAN 证据；空记录绝不代表在线。
    if _is_nat_private_ip(target):
        expected_account = str(account or "").strip()
        expected_wan = str(expected_wan_ip or "").strip()
        if not expected_account and not expected_wan:
            return False, None, ("%s NAT 判活缺少 account/expected_wan_ip 校验依据，"
                                 "拒绝仅凭 total 判在线" % base_reason)
        saw_missing_account = False
        saw_account_mismatch = False
        for row in rows:
            wan_ip = str(row.get("online_ip") or "").strip()
            try:
                ipaddress.ip_address(wan_ip)
            except ValueError:
                continue
            row_account = str(row.get("user_account") or "").strip()
            if expected_account:
                if not row_account:
                    saw_missing_account = True
                    continue
                if row_account.casefold() != expected_account.casefold():
                    saw_account_mismatch = True
                    continue
            if expected_wan and not _ip_equal(wan_ip, expected_wan):
                continue
            return True, row, "%s NAT 出口在线: online_ip=%s account=%s target=%s" % (
                base_reason, wan_ip, row_account or "未提供", target)
        if expected_account and saw_account_mismatch and not saw_missing_account:
            return False, None, "%s NAT 出口在线记录账号不匹配 (target=%s)" % (base_reason, target)
        if expected_account and saw_missing_account and not saw_account_mismatch:
            return False, None, "%s NAT 出口在线记录缺少 user_account 字段 (target=%s)" % (base_reason, target)
        if expected_account and saw_missing_account and saw_account_mismatch:
            return False, None, "%s NAT 出口在线记录账号不匹配或缺少 user_account (target=%s)" % (base_reason, target)
        return False, None, "%s NAT 出口无匹配在线记录 (target=%s)" % (base_reason, target)

    return False, None, "%s 不含目标 %s" % (base_reason, target)


def logout(ip, mac, *, api_base=DEFAULT_PORTAL_API, source_ip=None,
           timeout=DEFAULT_TIMEOUT, verify=True, transport=None, account="",
           verify_attempts=3, verify_delay=2.0):
    """定向注销单条会话（需求 3），返回 (ok, msg)。

    硬约束:
      * ip 或 mac 为空 -> ValueError，且**不发任何请求**（F3: 匿名 logout 会注销
        账号下全部会话）。
      * 请求必须同时带 wlan_user_ip 与 wlan_user_mac（F4 才只注销这一条）。
      * 服务端返回值不可信（F5）-> verify=True 时重新 list_sessions() 复核:
        目标 (ip,mac) 已消失算成功，仍在则返回 False。
      * 复核阶段的异常一律转成 (False, 原因)，不外抛。

    复核为什么必须带 account:
      复核用 mac/find。user_account 为空时服务端退化为按【请求来源 IP】反查，
      若 logout 的目标不是默认路由那块网卡（典型场景: 有线在线时清理 WLAN 的旧 IP），
      复核查的是有线出口的会话，永远看不到目标行 -> 会误报"已注销成功"。
      传 account 才拿到账号级全量列表，复核才可信。
    """
    target_ip = str(ip or "").strip()
    target_mac = _normalize_mac(mac)
    if not target_ip or not target_mac:
        raise ValueError("logout 需要 ip 与 mac，拒绝匿名注销（会注销账号下全部会话）")

    url = _api_url(api_base, "logout")
    params = {
        "callback": "cb",
        "login_method": 1,
        "jsVersion": "4.X",
        "lang": "zh",
        "uuid": _ZERO_UUID,
        "wlan_user_ip": target_ip,
        "wlan_user_mac": target_mac.upper(),
    }
    send = transport or http_get

    server_msg = ""
    server_ok = False
    try:
        _status, body, _final = send(url, params=params,
                                     source_ip=(source_ip or None), timeout=timeout)
        try:
            data = parse_jsonp(body)
            server_ok = data.get("result") in (1, "1", "ok")
            server_msg = str(data.get("msg") or data.get("message") or "").strip()
        except PortalError as exc:
            server_msg = "响应无法解析: %s" % exc
    except PortalError as exc:
        server_msg = "注销请求失败: %s" % exc

    server_note = "服务端返回: %s" % (server_msg or ("result=%s" % ("1" if server_ok else "未知")))

    if not verify:
        if server_ok:
            return True, "已发送定向注销请求（未复核）；%s" % server_note
        return False, "已发送定向注销请求但服务端未报成功（未复核）；%s" % server_note

    # 实测结论（2026-12）：logout 是**异步生效**的。服务端立即返回
    # "Radius注销成功！"，但 mac/find 列表里那一行要过几秒才消失。
    # 因此复核必须允许等待重试，否则会把"已生效但还没同步"误判成失败，
    # 进而导致 cleanup_stale 每周期重复注销同一条会话。
    attempts = max(1, int(verify_attempts))
    last_reason = ""
    for index in range(attempts):
        if index and verify_delay > 0:
            time.sleep(verify_delay)
        try:
            rows = list_sessions(api_base=api_base, account=account or "",
                                 source_ip=None, timeout=timeout,
                                 transport=transport)
        except PortalError as exc:
            return False, "复核失败: %s；%s" % (exc, server_note)
        except Exception as exc:
            return False, "复核失败: %s；%s" % (_describe_error(exc), server_note)

        survivor = None
        for row in rows:
            if _ip_equal(row.get("online_ip"), target_ip) and \
                    _normalize_mac(row.get("online_mac")) == target_mac:
                survivor = row
                break

        if survivor is None:
            waited = "" if index == 0 else "（等待 %d 次 x %.1fs 后确认）" % (
                index, verify_delay)
            return True, "已注销并复核通过%s；%s" % (waited, server_note)
        last_reason = "会话仍在线 (session=%s)" % survivor.get("online_session")

    return False, "服务端返回成功但复核（%d 次）仍发现会话在线: %s；%s" % (
        attempts, last_reason, server_note)


# ==================== 本地状态与 IP 交接清理 ====================


def default_state_path():
    """默认状态文件: %USERPROFILE%/.nau-autologin/state.json（Linux 用 ~）。"""
    home = os.environ.get("USERPROFILE") or os.path.expanduser("~")
    return os.path.join(home, ".nau-autologin", "state.json")


def load_state(state_path=None):
    """读取状态文件；不存在或损坏时返回空 dict（绝不抛异常）。"""
    path = state_path or default_state_path()
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def save_state(state_path, state):
    """原子写入状态文件；失败时返回 False（绝不抛异常）。"""
    path = state_path or default_state_path()
    try:
        directory = os.path.dirname(path)
        if directory:
            os.makedirs(directory, exist_ok=True)
        temp_path = path + ".tmp"
        with open(temp_path, "w", encoding="utf-8") as handle:
            json.dump(state, handle, ensure_ascii=False, indent=2)
        os.replace(temp_path, path)
        return True
    except Exception:
        return False


def _default_logger(level, message):
    """未注入日志函数时的降级输出（stderr，不落盘）。"""
    try:
        print("[%s] %s" % (level, message), file=sys.stderr)
    except Exception:
        pass


def _state_entry_key(adapter_key, account=""):
    """构造按 (adapter_key, account) 隔离的 state.json 存储键。"""
    key = str(adapter_key or "").strip()
    acct = str(account or "").strip()
    if not acct:
        return key
    return "%s::%s" % (key, acct.lower())


def _parse_state_entry(entry):
    """兼容 dict 与旧字符串列表两种 state.json 条目格式，返回 (previous_ip, recent_ips)。"""
    previous_ip = ""
    raw_recent = []
    if isinstance(entry, dict):
        previous_ip = str(entry.get("current_ip") or "").strip()
        raw_recent = entry.get("recent_ips") or []
    elif isinstance(entry, list):
        raw_recent = entry

    recent = []
    for item in raw_recent:
        text = str(item or "").strip()
        if text and text not in recent:
            recent.append(text)
    return previous_ip, recent


def cleanup_stale(adapter_key, current_ip, *, state_path=None,
                  api_base=DEFAULT_PORTAL_API, account="", enabled=True, recent_max=5,
                  logger=None, transport=None, timeout=DEFAULT_TIMEOUT,
                  verify_attempts=3, verify_delay=2.0, migrate_legacy=True):
    """IP 交接清理（需求 13）：只定向注销 state 里记录的历史 IP。

    安全约束:
      * 历史 IP 记忆按 (adapter_key, account) 维度隔离，兼容迁移旧无账号条目；
        独立无线账号传入 migrate_legacy=False 时绝不认领旧无主条目；
      * 当前 IP 永不进入注销列表；
      * 旧 IP 的 MAC 只能从 list_sessions() 的账号列表里查，查不到就跳过（绝不猜）；
      * 每条独立 try/except，任何失败只记日志；
      * IP 未变化时零 HTTP（稳态零开销）。
    """
    log = logger or _default_logger
    if not enabled:
        return

    current = str(current_ip or "").strip()
    if not current:
        return

    acct = str(account or "").strip()
    key = str(adapter_key or "").strip()
    scoped_key = _state_entry_key(key, acct)

    path = state_path or default_state_path()
    try:
        max_ips = int(recent_max or 5)
    except (TypeError, ValueError):
        max_ips = 5
    if max_ips <= 0:
        max_ips = 5

    try:
        state = load_state(path)
        entry = None
        migrated_from_legacy = False
        if scoped_key in state:
            entry = state.get(scoped_key)
        elif scoped_key != key and migrate_legacy and key in state:
            legacy = state.get(key)
            if isinstance(legacy, dict):
                legacy_acct = str(legacy.get("account") or "").strip()
                if not legacy_acct or legacy_acct.casefold() == acct.casefold():
                    entry = legacy
                    migrated_from_legacy = True
            elif isinstance(legacy, list):
                entry = legacy
                migrated_from_legacy = True

        previous_ip, recent = _parse_state_entry(entry)

        # 稳态零 HTTP: 当前 IP 未变且没有别的历史 IP 需要善后时，直接返回。
        # 若 recent_ips 里仍留着旧 IP（上一轮查询失败 / 刻意延后一轮），继续清理，
        # 否则会永远遗留幽灵会话。
        if previous_ip == current and not [item for item in recent if item != current]:
            return

        # 上一轮记录的 current_ip 本轮先不动: 它可能是刚完成交接、门户侧会话尚未落到
        # 新 IP 的那一条；留到下一轮（此时它已进入 recent_ips 且不再是 current）再定向
        # 注销。当前 IP 则永远不进候选集。
        deferred_ip = previous_ip if previous_ip and previous_ip != current else ""
        stale = [item for item in recent if item != current and item != deferred_ip]

        # 已被确认消失 / 已成功注销的 IP 从 recent_ips 中移除，保证后续周期零开销
        cleared = set()

        if stale:
            rows = None
            try:
                rows = list_sessions(api_base=api_base, account=acct,
                                     source_ip=None, timeout=timeout,
                                     transport=transport)
            except Exception as exc:
                log("WARN", "[会话交接] 查询账号在线会话失败，本次跳过清理: %s" % exc)

            if rows is not None:
                for old_ip in stale:
                    if old_ip == current:
                        # 双保险: 当前 IP 无论如何都不注销
                        continue
                    try:
                        row = None
                        for candidate in rows:
                            if _ip_equal(candidate.get("online_ip"), old_ip):
                                row = candidate
                                break
                        if row is None:
                            log("INFO", "[会话交接] 旧 IP %s 不在本账号(%s)在线列表，跳过"
                                % (old_ip, mask_account(acct)))
                            cleared.add(old_ip)
                            continue
                        old_mac = _normalize_mac(row.get("online_mac"))
                        if not old_mac:
                            log("WARN", "[会话交接] 旧 IP %s 的会话无 MAC，跳过（绝不猜）" % old_ip)
                            continue
                        ok, message = logout(old_ip, old_mac, api_base=api_base,
                                            source_ip=None, timeout=timeout,
                                            verify=True, transport=transport,
                                            account=acct,
                                            verify_attempts=verify_attempts,
                                            verify_delay=verify_delay)
                    except Exception as exc:
                        log("WARN", "[会话交接] 注销旧 IP %s 异常: %s" % (old_ip, exc))
                        continue
                    if ok:
                        log("INFO", "[会话交接] 已定向注销旧 IP %s (%s, account=%s): %s"
                            % (old_ip, old_mac, mask_account(acct), message))
                        cleared.add(old_ip)
                    else:
                        log("WARN", "[会话交接] 旧 IP %s 注销未通过（下轮重试）: %s"
                            % (old_ip, message))

        merged = [current]
        for item in recent:
            if item == current or item in cleared or item in merged:
                continue
            merged.append(item)
        record = {
            "current_ip": current,
            "recent_ips": merged[:max_ips],
            "updated": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        }
        if acct:
            record["account"] = acct
        state[scoped_key] = record
        if migrated_from_legacy and scoped_key != key:
            state.pop(key, None)
        if not save_state(path, state):
            log("WARN", "[会话交接] 状态文件写入失败: %s" % path)
    except Exception as exc:
        log("WARN", "[会话交接] 清理流程异常（不影响主流程）: %s" % exc)
