# -*- coding: utf-8 -*-
"""NAU-AutoLogin 的 CAS OAuth 认证层（全项目唯一认证实现）。

设计约束（见 docs/FIX_SPEC_2026-12.md 第四节）：
  * requests / Crypto / PIL / ddddocr 全部在本模块的函数内部延迟导入，
    因此即使一个第三方库都没装，本模块仍可被 import、判活仍可用。
  * 本模块只负责"拿票"（CAS 的 CASTGC / TGC）。是否真的放行由 nau_core.is_online()
    判定（需求 8：禁止用 3.htm / Dr.COMWebLoginID_3 / Gno 等静态页标记判断）。
  * 门户是内网，且本机装有 Clash（127.0.0.1:7890）监听系统代理，
    因此默认关闭代理（需求 1），并在需要时把整条链路绑定到指定源 IP（需求 4）。

对外接口（不得变更）：
  DEFAULT_CAS_BASE / DEFAULT_CLIENT_ID / DEFAULT_OAUTH_CB
  AuthConfig / AuthResult
  load_config(env=None)
  login(cfg, *, source_ip=None, verbose=False, session_factory=None)
  ensure_online(cfg, *, source_ip=None, force=False, verbose=False)

认证流程：
  1. 打开 CAS 登录页，取 execution / pwdEncryptSalt / lt；
     若页面已不是登录页（URL 落到 callbackAuthorize / oauth/login / code=），
     说明已持票，直接视为成功。
  2. 循环 max_captcha_retry 轮，每轮都重新 GET 登录页取新 token（F7：execution 一次性），
     再取验证码图片、OCR 识别、AES 加密密码后提交。
  3. 会话里出现 CASTGC 或 TGC 即拿到票；随后可选落盘 cookie，
     并以 nau_core.is_online() 做真实判活。
"""

import base64
import ipaddress
import os
import random
import re
import socket
from contextlib import contextmanager, nullcontext
from dataclasses import dataclass, field
from io import BytesIO
from urllib.parse import quote, urlsplit

# ---------------------------------------------------------------------------
# 默认端点（2026-12 现状，非敏感，可内置）
# ---------------------------------------------------------------------------

# 与 nau_core 契约保持一致；nau_core 缺失时本模块自带同名兜底常量
try:
    from nau_core import (  # type: ignore
        DEFAULT_AC_IP as DEFAULT_AC_IP,
        DEFAULT_AC_NAME as DEFAULT_AC_NAME,
        DEFAULT_PORTAL_IP as DEFAULT_PORTAL_IP,
    )
except Exception:  # pragma: no cover - nau_core 暂不存在时走兜底
    DEFAULT_PORTAL_IP = "10.255.252.12"
    DEFAULT_AC_IP = "10.255.255.22"
    DEFAULT_AC_NAME = "bras"

DEFAULT_CAS_BASE = "https://cas.nau.edu.cn"
DEFAULT_CLIENT_ID = "1567822621675417600"
DEFAULT_OAUTH_CB = "http://10.255.252.12:801/eportal/portal/oauth/login"

# CAS 登录页隐藏字段所在的 URL 后缀
CAS_LOGIN_PATH = "/authserver/login"
# 验证码接口（与登录页同源同 session）
CAS_CAPTCHA_PATH = "/authserver/getCaptcha.htl"

# AES 密码加密用的随机字符表，与 authserver/encrypt.js 保持一致
AES_CHARS = "ABCDEFGHJKMNPQRSTWXYZabcdefhijkmnprstwxyz2345678"

# 浏览器 UA（CAS 会按 UA 下发不同页面结构，固定为常见桌面 Chrome）
HEADERS = {
    "User-Agent": ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                   "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "zh-CN,zh;q=0.9",
}

# 判定"已持票"的 URL 痕迹：CAS 直接 302 到 OAuth 回调时会带上这几个特征
_ALREADY_TICKET_MARKS = ("callbackAuthorize", "oauth/login", "code=")

# 真值字符串集合（NAU_USE_PROXY 解析）
_TRUE_TOKENS = ("1", "true", "yes", "on")


# ---------------------------------------------------------------------------
# 配置与结果
# ---------------------------------------------------------------------------

@dataclass
class AuthConfig:
    """一次认证所需的全部参数。use_proxy 默认 False（需求 1）。"""

    username: str
    password: str
    cas_base: str = DEFAULT_CAS_BASE
    client_id: str = DEFAULT_CLIENT_ID
    oauth_callback: str = DEFAULT_OAUTH_CB
    portal_ip: str = DEFAULT_PORTAL_IP
    ac_ip: str = DEFAULT_AC_IP
    ac_name: str = DEFAULT_AC_NAME
    max_captcha_retry: int = 15
    use_proxy: bool = False
    cookie_file: str = ""


@dataclass
class AuthResult:
    """认证结果。ok 只表示 CAS 是否拿到票，门户是否放行看 detail["verified"]。"""

    ok: bool
    msg: str
    detail: dict = field(default_factory=dict)


# ---------------------------------------------------------------------------
# .env 与环境变量
# ---------------------------------------------------------------------------

def _module_dir():
    """本模块所在目录（不依赖 __file__，便于被打包/冻结后仍可用）。"""
    try:
        return os.path.dirname(os.path.abspath(__file__))
    except NameError:  # pragma: no cover
        return os.getcwd()


def _read_dotenv(path):
    """极简 .env 解析：KEY=VALUE，忽略注释与空行，去掉成对引号。"""
    data = {}
    try:
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, value = line.split("=", 1)
                key = key.strip()
                value = value.strip()
                # 只处理成对引号，保留值里的其余字符
                if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
                    value = value[1:-1]
                if key:
                    data[key] = value
    except OSError:
        pass
    return data


def _find_env_file():
    """按优先级找 .env：脚本同目录 -> 用户目录 ~/.nau-autologin/.env。"""
    home = os.path.expanduser("~")
    candidates = (
        os.path.join(_module_dir(), ".env"),
        os.path.join(home, ".nau-autologin", ".env"),
    )
    for path in candidates:
        if os.path.isfile(path):
            return path
    return None


def _parse_bool(value, default=False):
    """把 "1/true/yes/on" 解析为 True，其余（含空与非法值）为 False。"""
    if value is None:
        return default
    token = str(value).strip().lower()
    if not token:
        return default
    return token in _TRUE_TOKENS


def _parse_int(value, default):
    """解析整数，失败回落默认值（防止 .env 里写脏数据让认证直接崩）。"""
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return default


def load_config(env=None):
    """组装 AuthConfig。

    优先级：显式传入的 env dict > 进程环境变量 > .env 文件 > 默认值。
    use_proxy 读 NAU_USE_PROXY，接受 1/true/yes/on，其余一律 False。
    """
    file_env = {}
    env_path = _find_env_file()
    if env_path:
        file_env = _read_dotenv(env_path)

    injected = dict(env or {})

    def pick(env_key, fallback):
        """按三级优先级取字符串值，空字符串视为未设置。"""
        if env_key in injected:
            value = injected[env_key]
            if value is not None and str(value).strip() != "":
                return str(value).strip()
        value = os.environ.get(env_key)
        if value is not None and str(value).strip() != "":
            return str(value).strip()
        value = file_env.get(env_key)
        if value is not None and str(value).strip() != "":
            return str(value).strip()
        return fallback

    defaults = AuthConfig(username="", password="")

    fields = {
        "username": pick("NAU_USERNAME", defaults.username),
        "password": pick("NAU_PASSWORD", defaults.password),
        "cas_base": pick("NAU_CAS_BASE", defaults.cas_base),
        "client_id": pick("NAU_OAUTH_CLIENT_ID", defaults.client_id),
        "oauth_callback": pick("NAU_OAUTH_CALLBACK", defaults.oauth_callback),
        "portal_ip": pick("NAU_PORTAL_IP", defaults.portal_ip),
        "ac_ip": pick("NAU_WLAN_AC_IP", defaults.ac_ip),
        "ac_name": pick("NAU_WLAN_AC_NAME", defaults.ac_name),
        "cookie_file": pick("NAU_COOKIE_FILE", defaults.cookie_file),
        "max_captcha_retry": _parse_int(
            pick("NAU_MAX_CAPTCHA_RETRY", ""), defaults.max_captcha_retry),
        # 需求 1：默认关闭代理，非法值回落 False
        "use_proxy": _parse_bool(pick("NAU_USE_PROXY", ""), defaults.use_proxy),
    }
    return AuthConfig(**fields)


# ---------------------------------------------------------------------------
# 需求 4：绑源 IP 的 HTTPAdapter
# ---------------------------------------------------------------------------

def _build_bound_adapter(source_ip):
    """生成一个把所有连接绑定到 source_ip 的 HTTPAdapter 实例。

    为什么必须绑：本机多网卡（有线 + WLAN + Clash 虚拟网卡），不绑源地址时
    内核按路由表选源地址，判活与登录可能走到错的网卡（F10：online_list 按来源 IP 反查）。
    """
    from requests.adapters import HTTPAdapter

    class _BoundSourceAdapter(HTTPAdapter):
        """连接池与管理连接池都注入 source_address，覆盖 HTTP 与 HTTPS。"""

        def __init__(self, *args, **kwargs):
            self._bound_source_ip = source_ip
            super().__init__(*args, **kwargs)

        def init_poolmanager(self, *args, **kwargs):
            kwargs["source_address"] = (self._bound_source_ip, 0)
            return super().init_poolmanager(*args, **kwargs)

        def proxy_manager_for(self, proxy, **kwargs):
            kwargs["source_address"] = (self._bound_source_ip, 0)
            return super().proxy_manager_for(proxy, **kwargs)

    return _BoundSourceAdapter()


def _config_proxy_policy(session, use_proxy):
    """按需求 1 设置代理策略。

    use_proxy=False（默认）时彻底关掉环境代理继承：
      本机 Clash 监听 127.0.0.1:7890，CAS 是内网可达的直连目标；
      一旦绑了 source_ip 再走代理，源地址与代理不在同一网卡，recv/send 会直接
      报 WinError 10049（F9）。
    use_proxy=True 时保持 trust_env=True，允许继承系统/环境代理。
    """
    if use_proxy:
        session.trust_env = True
        return
    session.trust_env = False
    session.proxies = {}


def build_session(cfg=None, source_ip=None, session_factory=None, verbose=False):
    """构造认证用 session。

    session_factory 供单元测试注入假 session（签名 session_factory()），
    为 None 时创建真实 requests.Session 并套用代理策略与绑源 IP。
    """
    if session_factory is not None:
        # 单测注入路径：不碰 requests，直接返回假 session
        return session_factory()

    import requests

    session = requests.Session()
    session.headers.update(HEADERS)
    _config_proxy_policy(session, bool(getattr(cfg, "use_proxy", False)))

    # 需求 4：source_ip 非空时把 HTTP 与 HTTPS 都绑上
    if source_ip:
        adapter = _build_bound_adapter(source_ip)
        session.mount("http://", adapter)
        session.mount("https://", adapter)
        if verbose:
            print("[*] 已绑定源 IP:", source_ip)
    elif verbose:
        print("[*] 未绑定源 IP，由内核选路")

    return session


@contextmanager
def _campus_dns_fallback(cas_host, source_ip=None):
    """CAS 域名系统解析失败时，仅对该域名透明回退到校内 DNS。"""
    original_getaddrinfo = socket.getaddrinfo
    target_host = str(cas_host or "").strip().rstrip(".").lower()
    if not target_host:
        yield
        return

    def fallback_getaddrinfo(host, port, family=0, type=0, proto=0, flags=0):
        requested_host = host.decode("ascii", "replace") if isinstance(host, bytes) else str(host)
        try:
            return original_getaddrinfo(host, port, family, type, proto, flags)
        except socket.gaierror:
            if requested_host.strip().rstrip(".").lower() != target_host:
                raise
            if family not in (0, getattr(socket, "AF_UNSPEC", 0), socket.AF_INET):
                raise
            safe_port = None
            if port is None or port == "":
                safe_port = 0
            elif isinstance(port, int):
                safe_port = port
            elif isinstance(port, bytes):
                service = port.decode("ascii", "replace").lower()
                if service.isdigit():
                    safe_port = int(service)
                elif service in ("https", "http"):
                    safe_port = 443 if service == "https" else 80
            elif isinstance(port, str):
                service = port.strip().lower()
                if service.isdigit():
                    safe_port = int(service)
                elif service in ("https", "http"):
                    safe_port = 443 if service == "https" else 80
            if safe_port is None:
                try:
                    safe_port = socket.getservbyname(
                        port.decode("ascii") if isinstance(port, bytes) else str(port))
                except (OSError, UnicodeError, TypeError):
                    safe_port = None
            if safe_port is None:
                raise
            try:
                from nau_core import resolve_host_via_dns
                addresses = resolve_host_via_dns(target_host, source_ip=source_ip)
            except Exception:
                addresses = []
            if not addresses:
                raise
            return [
                (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (ip, safe_port))
                for ip in addresses
            ]

    socket.getaddrinfo = fallback_getaddrinfo
    try:
        yield
    finally:
        socket.getaddrinfo = original_getaddrinfo


# ---------------------------------------------------------------------------
# NAT 出口识别
# ---------------------------------------------------------------------------

def _is_nat_private_ip(ip):
    """委托 nau_core 识别 RFC1918 NAT 地址，校园网直连 10.x 不算。"""
    try:
        from nau_core import _is_nat_private_ip as check
        return bool(check(ip))
    except Exception:
        return False


def detect_portal_wan_ip(portal_ip, session=None, source_ip=None, timeout=5):
    """从门户首页回显中取真实 WAN IPv4；失败返回空串，不影响原登录链路。"""
    owned_session = session is None
    try:
        if owned_session:
            session = build_session(source_ip=source_ip)
        response = session.get("http://%s/" % str(portal_ip).strip().strip("/"),
                               timeout=timeout)
        html = getattr(response, "text", "") or ""
        pattern = (r"\b(?:v4ip|ss5|wlanuserip)\b\s*=\s*['\"]"
                   r"([0-9]+(?:\.[0-9]+){3})['\"]")
        for match in re.finditer(pattern, html, re.IGNORECASE):
            value = match.group(1)
            try:
                addr = ipaddress.ip_address(value)
            except ValueError:
                continue
            if addr.version != 4 or addr.is_loopback or addr.is_unspecified or \
                    addr.is_multicast or addr.is_link_local:
                continue
            if any(addr in network for network in (
                    ipaddress.ip_network("192.168.0.0/16"),
                    ipaddress.ip_network("172.16.0.0/12"))):
                continue
            return value
    except Exception:
        return ""
    finally:
        if owned_session and session is not None:
            try:
                session.close()
            except Exception:
                pass
    return ""


# ---------------------------------------------------------------------------
# 通用小工具
# ---------------------------------------------------------------------------

def rand_str(n):
    """生成 n 位随机串（AES 加密的 padding 与 IV 用）。"""
    return "".join(random.choice(AES_CHARS) for _ in range(n))


def encrypt_password(password, salt):
    """复刻 authserver/encrypt.js：

    AES-CBC-PKCS7(randomString(64) + password, key=salt, iv=random16)
    """
    from Crypto.Cipher import AES
    from Crypto.Util.Padding import pad

    key = salt.encode()
    iv = rand_str(16).encode()
    cipher = AES.new(key, AES.MODE_CBC, iv)
    data = pad((rand_str(64) + password).encode(), 16)
    return base64.b64encode(cipher.encrypt(data)).decode()


def parse_hidden(html, name):
    """从登录页取隐藏字段值（execution / lt / pwdEncryptSalt）。"""
    if not html:
        return ""
    for pattern in (r'name="%s"[^>]*value="([^"]*)"', r'id="%s"[^>]*value="([^"]*)"'):
        m = re.search(pattern % re.escape(name), html)
        if m:
            return m.group(1)
    return ""


def extract_error(text):
    """CAS 各版本错误元素不同，多正则兜底，再退回中文关键词扫描。"""
    if not text:
        return ""
    for pattern in (r'id="msgContent"[^>]*>([^<]*)<',
                    r'class="auth_error[^"]*"[^>]*>([^<]*)<',
                    r'id="errorMsg"[^>]*>([^<]*)<',
                    r'id="captchaResponse"[^>]*>([^<]*)<'):
        m = re.search(pattern, text)
        if m and m.group(1).strip():
            return m.group(1).strip()
    m = re.search(r'>([^<>]*(?:错误|失败|不正确|验证码)[^<>]*)<', text)
    return m.group(1).strip() if m else ""


def remove_color_lines(img):
    """去彩色干扰线：字符为深色（明度低），干扰线为亮彩色（明度高）。

    逐像素判断 max(r, g, b) < 150 则保留为黑，否则置白。
    深色字符被完整保留，亮彩色线条被滤掉。
    """
    from PIL import Image

    rgb = img.convert("RGB")
    width, height = rgb.size
    pixels = rgb.load()
    out = Image.new("RGB", (width, height), (255, 255, 255))
    out_pixels = out.load()
    for y in range(height):
        for x in range(width):
            r, g, b = pixels[x, y]
            if max(r, g, b) < 150:
                out_pixels[x, y] = (0, 0, 0)
    return out


_OCR_INSTANCE = None


def _get_ocr():
    """惰性初始化 ddddocr（模型体积大，--status 流程不应加载它）。"""
    global _OCR_INSTANCE
    if _OCR_INSTANCE is None:
        import ddddocr
        _OCR_INSTANCE = ddddocr.DdddOcr(show_ad=False)
    return _OCR_INSTANCE


def recognize_captcha(img_bytes):
    """双路 OCR：去干扰线图 + 原图，取字符数更多的那个结果。

    去线图可能把粘连字符一并削掉，原图可能把干扰线读成字符；
    取较长者是对这两类误判最稳的折中。
    """
    from PIL import Image

    ocr = _get_ocr()
    image = Image.open(BytesIO(img_bytes))

    cleaned = remove_color_lines(image)
    buf = BytesIO()
    cleaned.save(buf, format="PNG")
    result_clean = ocr.classification(buf.getvalue()).strip()
    result_raw = ocr.classification(img_bytes).strip()

    if len(result_clean) < len(result_raw):
        return result_raw
    return result_clean or result_raw


# ---------------------------------------------------------------------------
# eportal state 与 CAS 登录 URL
# ---------------------------------------------------------------------------

def build_state(cfg, local_ip, local_ipv6=""):
    """构造 eportal 的 state：base64("1|0|ip|ipv6|00000000000||acip|acname|")。

    IPv6 位不可省略（真实请求里带全局 IPv6），缺省时 eportal 可能取不到 Radius 授权码。
    """
    raw = "1|0|%s|%s|00000000000||%s|%s|" % (
        local_ip, local_ipv6 or "", cfg.ac_ip, cfg.ac_name)
    return base64.b64encode(raw.encode("utf-8")).decode()


def build_cas_login_url(cfg, state):
    """构造 CAS 登录 URL。

    service 指向 CAS 的 oauth2.0/callbackAuthorize，参数顺序与真实请求一致：
      client_id -> redirect_uri -> response_type=code -> state -> client_name=CasOAuthClient
    末尾的 client_name 不能省，缺了 CAS 不认这个 OAuth 客户端。
    整个 service 值再 quote 一次后接到 /authserver/login?service= 上。
    """
    callback = ("%s/authserver/oauth2.0/callbackAuthorize"
                "?client_id=%s"
                "&redirect_uri=%s"
                "&response_type=code"
                "&state=%s"
                "&client_name=CasOAuthClient"
                % (cfg.cas_base, cfg.client_id,
                   quote(cfg.oauth_callback, safe=""), state))
    return "%s%s?service=%s" % (cfg.cas_base, CAS_LOGIN_PATH, quote(callback, safe=""))


# ---------------------------------------------------------------------------
# 本机标识与判活（委托 nau_core）
# ---------------------------------------------------------------------------

def _local_ip_for(portal_ip):
    """访问门户时内核会选用的本机源 IP；拿不到返回 None。"""
    try:
        from nau_core import local_ip_for
        return local_ip_for(portal_ip)
    except Exception:
        return None


def _local_ipv6_for(ipv4):
    """取与 ipv4 同网卡的全局 IPv6；无则返回空串。

    必须按 ipv4 反查网卡，不能用 portal_ip 走路由选路：路由只会选中默认路由
    那块网卡，WLAN 掉线、有线仍在线时拿到的是【有线网卡的 IPv6】——跨网卡地址
    比留空更糟，eportal 会拿它去 Radius 取授权码，导致认证失败或串号。

    实现交给 nau_core.local_ipv6_for(ip)：它对 Windows/Linux 分别做了
    "按 IPv4 反查 InterfaceAlias / ifname，再取该网卡上的全局 IPv6"，
    并且不做跨网卡兜底。
    """
    if not ipv4:
        return ""
    try:
        from nau_core import local_ipv6_for
        return local_ipv6_for(ipv4) or ""
    except Exception:
        return ""


def _is_online(ip, portal_ip, source_ip=None, account=None):
    """委托 nau_core.is_online 做真实判活；目标 IP 与绑定源 IP 可以不同。

    NAT 场景下 ip 是门户返回的 WAN 地址，source_ip 才是可 bind 的本机私网地址。
    返回 (verified, reason)。verified 为三态：True / False / None(查询失败)。
    """
    try:
        from nau_core import is_online
    except Exception as exc:
        return None, "nau_core 不可用，跳过判活: %s" % exc

    try:
        online, row, reason = is_online(ip, source_ip=source_ip or ip, account=account)
        return bool(online), str(reason or "")
    except Exception as exc:
        # 判活失败不等于未在线，单独标注，绝不冒充"未在线"
        return None, "判活查询失败: %s" % exc


def _write_cookie_file(session, path):
    """把会话 cookie 落到 cookie_file（空则跳过）。返回 (written, note)。"""
    if not path:
        return False, "cookie_file 为空，不落盘"
    try:
        import json
        import requests

        jar = requests.utils.dict_from_cookiejar(session.cookies)
        directory = os.path.dirname(os.path.abspath(path))
        if directory and not os.path.isdir(directory):
            os.makedirs(directory, exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(jar, f, indent=2, ensure_ascii=False)
        return True, path
    except Exception as exc:
        return False, "cookie 写入失败: %s" % exc


def _has_ticket(session):
    """会话里是否已出现 CAS 票据（CASTGC 或 TGC）。"""
    try:
        names = {cookie.name for cookie in session.cookies}
    except Exception:
        return False
    return "CASTGC" in names or "TGC" in names


def _current_url(obj):
    """取响应对象的 url 属性；假 session 无该属性时返回空串。"""
    return str(getattr(obj, "url", "") or "")


def _landed_eportal(url):
    """CAS POST 的最终 URL 是否已进入 ePortal OAuth 流程。"""
    return any(mark in (url or "") for mark in ("oauth/login", "code=", "2.htm", "3.htm"))


def _looks_ticketed(url):
    """根据最终 URL 判断是否已经持有票据。

    注意：CAS 登录页本身的 URL 形如
      https://cas.nau.edu.cn/authserver/login?service=<quote 过的 callbackAuthorize 及其余参数>
    其中 "callbackAuthorize" 未经编码会原样出现，直接做子串匹配会把普通登录页
    误判成"已持票"。因此先排除路径仍是 /authserver/login 的情况，只认真正的落地页。
    """
    if not url:
        return False
    # 只看路径部分，忽略 query 里的 service 参数
    path = url.split("?", 1)[0].split("#", 1)[0]
    if path.rstrip("/").endswith(CAS_LOGIN_PATH):
        return False
    return any(mark in url for mark in _ALREADY_TICKET_MARKS)


# 公开别名：供单元测试与诊断脚本直接验证"是否已持票"的判定
looks_ticketed = _looks_ticketed


# ---------------------------------------------------------------------------
# 单轮登录页解析
# ---------------------------------------------------------------------------

def _fetch_login_form(session, login_url):
    """GET 登录页并解析本轮需要的 token。

    返回 dict：
      status    : "form" 拿到登录表单 / "ticketed" 已是票据态 / "error" 失败
      execution / salt / lt / url / html / error
    """
    page = {"status": "error", "execution": "", "salt": "", "lt": "",
            "url": "", "html": "", "error": "", "transport_error": False}

    try:
        resp = session.get(login_url, timeout=20)
    except Exception as exc:
        page["transport_error"] = True
        page["error"] = "打开 CAS 登录页失败: %s" % exc
        return page

    html = getattr(resp, "text", "") or ""
    url = _current_url(resp)

    execution = parse_hidden(html, "execution")
    if execution:
        page["status"] = "form"
        page["execution"] = execution
        page["salt"] = parse_hidden(html, "pwdEncryptSalt")
        page["lt"] = parse_hidden(html, "lt")
        page["url"] = url
        page["html"] = html
        return page

    # 没解析到 execution：可能是因为 CAS 已持票并直接 302 到 OAuth 回调
    if _looks_ticketed(url):
        page["status"] = "ticketed"
        page["url"] = url
        page["html"] = html
        return page

    page["url"] = url
    page["html"] = html
    page["error"] = "CAS 登录页未找到 execution（HTML 长度 %d，落地 %s）" % (
        len(html), (url or "未知")[:120])
    return page


def _fetch_captcha(session, captcha_url):
    """取验证码图片字节。

    必须与登录 POST 同一 session（服务端按会话绑定验证码），
    并附加随机 query 绕过中间层缓存。
    """
    resp = session.get(captcha_url, params={str(random.random()): ""}, timeout=15)
    return resp.content


# ---------------------------------------------------------------------------
# 主流程
# ---------------------------------------------------------------------------

def login(cfg, source_ip=None, verbose=False, session_factory=None):
    """走一遍 CAS OAuth 登录，返回 AuthResult。

    ok       : CAS 是否拿到票（CASTGC / TGC）
    detail   : attempts / local_ip / local_ipv6 / final_url / verified / cookie 等诊断字段
    verified : nau_core.is_online 的真实判活结果 True/False/None（None=判活查询失败）
    """
    try:
        return _login_impl(cfg, source_ip=source_ip, verbose=verbose,
                           session_factory=session_factory)
    except Exception as exc:  # 兜底：任何异常都不得逃逸，守护进程不能因此崩溃
        return AuthResult(False, "登录流程异常: %s" % exc,
                          {"attempts": [], "verified": None, "error": repr(exc)})


def _login_impl(cfg, source_ip=None, verbose=False, session_factory=None):
    detail = {"attempts": [], "verified": None, "final_url": "", "cookie": ""}

    if not cfg.username or not cfg.password:
        return AuthResult(False, "缺少凭据：请设置 NAU_USERNAME / NAU_PASSWORD", detail)

    # 源 IP：显式给了就用它（判活也用同一地址，保证与登录链路一致，F10）
    local_ip = source_ip or _local_ip_for(cfg.portal_ip)
    if not local_ip:
        return AuthResult(False, "无法确定本机出口 IP（portal_ip=%s）" % cfg.portal_ip,
                          detail)
    detail["source_ip"] = local_ip
    detail["bind_source_ip"] = bool(source_ip)
    detail["use_proxy"] = bool(cfg.use_proxy)

    try:
        session = build_session(cfg, source_ip=source_ip,
                                session_factory=session_factory, verbose=verbose)
    except Exception as exc:
        return AuthResult(False, "创建 HTTP 会话失败: %s" % exc, detail)

    try:
        dns_context = nullcontext()
        if session_factory is None:
            cas_host = urlsplit(cfg.cas_base).hostname or ""
            dns_context = _campus_dns_fallback(cas_host, source_ip=source_ip)
        with dns_context:
            return _login_with_session(cfg, session, detail,
                                       source_ip=source_ip, local_ip=local_ip,
                                       verbose=verbose)
    finally:
        close_fn = getattr(session, "close", None)
        if callable(close_fn):
            try:
                close_fn()
            except Exception:
                pass


def _login_with_session(cfg, session, detail, source_ip=None, local_ip=None,
                        verbose=False):
    """持有已创建 session 完成认证；由 _login_impl 保证最终关闭。"""

    # 家用路由器 NAT 下，门户只认真实 WAN IP；必须用绑定本机私网地址的
    # session 读取回显，不能拿 WAN 地址当本机源地址去 bind。
    state_ip = local_ip
    if _is_nat_private_ip(local_ip):
        wan_ip = detect_portal_wan_ip(cfg.portal_ip, session=session)
        if wan_ip:
            state_ip = wan_ip
    # WAN 地址不属于本机网卡，无法据此取得同网卡 IPv6，NAT state 的 IPv6 留空。
    # 直连场景仍按本机源 IPv4 反查，避免跨网卡串号。
    local_ipv6 = _local_ipv6_for(local_ip) if state_ip == local_ip else ""
    state_ipv6 = local_ipv6 if state_ip == local_ip else ""
    detail["local_ip"] = local_ip
    detail["local_ipv6"] = local_ipv6
    detail["state_ip"] = state_ip
    detail["state_ipv6"] = state_ipv6

    state = build_state(cfg, state_ip, state_ipv6)
    login_url = build_cas_login_url(cfg, state)
    captcha_url = cfg.cas_base + CAS_CAPTCHA_PATH

    def verify_online():
        if state_ip == local_ip:
            return _is_online(state_ip, cfg.portal_ip, account=cfg.username)
        return _is_online(state_ip, cfg.portal_ip, source_ip=local_ip,
                          account=cfg.username)

    if verbose:
        print("[*] 源 IP:", local_ip, "| state IP:", state_ip,
              "| IPv6:", state_ipv6 or "(无)",
              "| 代理:", "启用" if cfg.use_proxy else "关闭")

    # ---- 首轮探测：只用于判断"是否已持票"，不能当作循环里那次表单 ----
    first_page = _fetch_login_form(session, login_url)
    consecutive_transport_errors = 1 if first_page.get("transport_error") else 0
    if first_page["status"] == "ticketed":
        if verbose:
            print("[+] CAS 已有票据，直接授权 ->", first_page["url"][:120])
        detail["final_url"] = first_page["url"]
        written, note = _write_cookie_file(session, cfg.cookie_file)
        detail["cookie"] = note
        detail["cookie_written"] = written
        # 需求 8：即使"已持票"也以门户判活确认
        verified, reason = verify_online()
        detail["verified"] = verified
        detail["verify_reason"] = reason
        return AuthResult(True, "已有 CAS 票据，直接授权成功", detail)

    # 首轮解析失败（网络抖动等）不判死：循环里还会重新 GET
    precheck_note = first_page["error"] if first_page["status"] == "error" else ""
    if precheck_note and verbose:
        print("[!] 首轮探测:", precheck_note)

    # ---- 验证码重试循环（需求 2）----
    retry_limit = max(1, int(cfg.max_captcha_retry))

    for attempt in range(1, retry_limit + 1):
        attempt_info = {"attempt": attempt, "execution": "", "ocr": "",
                        "ok": False, "reason": ""}

        # a) 每轮都重新 GET 登录页取新的 execution / salt / lt。
        #    关键：execution 是一次性的（F7），复用上一轮 token 提交必失败，
        #    因此绝不能把 execution 提到循环外。
        page = _fetch_login_form(session, login_url)

        if page["status"] == "ticketed":
            # 中途发现已持票（上一轮其实已成功），按成功收尾
            detail["final_url"] = page["url"]
            written, note = _write_cookie_file(session, cfg.cookie_file)
            detail["cookie"] = note
            detail["cookie_written"] = written
            verified, reason = verify_online()
            detail["verified"] = verified
            detail["verify_reason"] = reason
            attempt_info["ok"] = True
            attempt_info["reason"] = "已持票"
            detail["attempts"].append(attempt_info)
            return AuthResult(True, "CAS 已持有票据，授权成功", detail)

        if page["status"] != "form":
            attempt_info["reason"] = page["error"] or "登录页解析失败"
            detail["attempts"].append(attempt_info)
            if page.get("transport_error"):
                consecutive_transport_errors += 1
                if consecutive_transport_errors >= 2:
                    detail["error_kind"] = "transport"
            if verbose:
                print("  尝试 %d: %s" % (attempt, attempt_info["reason"]))
            if detail.get("error_kind") == "transport":
                break
            continue

        execution = page["execution"]
        salt = page["salt"]
        lt = page["lt"]
        attempt_info["execution"] = execution

        # b) 同一 session 取验证码
        try:
            image_bytes = _fetch_captcha(session, captcha_url)
        except Exception as exc:
            attempt_info["reason"] = "验证码获取失败: %s" % exc
            detail["attempts"].append(attempt_info)
            consecutive_transport_errors += 1
            if verbose:
                print("  尝试 %d: %s" % (attempt, attempt_info["reason"]))
            if consecutive_transport_errors >= 2:
                detail["error_kind"] = "transport"
                break
            continue

        # c) OCR 识别（双路取较长结果）
        try:
            captcha_code = recognize_captcha(image_bytes)
        except Exception as exc:
            attempt_info["reason"] = "验证码识别失败: %s" % exc
            detail["attempts"].append(attempt_info)
            if verbose:
                print("  尝试 %d: %s" % (attempt, attempt_info["reason"]))
            continue

        attempt_info["ocr"] = captcha_code
        if not captcha_code:
            attempt_info["reason"] = "OCR 返回空串"
            detail["attempts"].append(attempt_info)
            if verbose:
                print("  尝试 %d: OCR 未识别出字符" % attempt)
            continue

        # d) 用本轮刚取的 execution / salt / lt 提交
        try:
            encrypted = encrypt_password(cfg.password, salt) if salt else cfg.password
        except Exception as exc:
            attempt_info["reason"] = "密码加密失败: %s" % exc
            detail["attempts"].append(attempt_info)
            if verbose:
                print("  尝试 %d: %s" % (attempt, attempt_info["reason"]))
            continue

        payload = {
            "username": cfg.username,
            "password": encrypted,
            "captcha": captcha_code,
            "rememberMe": "true",
            "_eventId": "submit",
            # 与登录页 pwdFromId 表单的隐藏字段保持一致（实测 2026-12）：
            #   <input id="cllt" name="cllt" value="userNameLogin">
            #   <input id="dllt" name="dllt" value="generalLogin">
            # 旧值 usernamePassword / userNamePasswordLogin 在整个页面里都不存在，
            # 目前服务端容忍，但 CAS 一旦收紧校验就会静默失败。
            "cllt": "userNameLogin",
            "dllt": "generalLogin",
            "lt": lt,
            "execution": execution,
        }

        try:
            post_resp = session.post(login_url, data=payload, timeout=20,
                                     allow_redirects=True)
        except Exception as exc:
            attempt_info["reason"] = "提交失败: %s" % exc
            detail["attempts"].append(attempt_info)
            consecutive_transport_errors += 1
            if verbose:
                print("  尝试 %d: %s" % (attempt, attempt_info["reason"]))
            if consecutive_transport_errors >= 2:
                detail["error_kind"] = "transport"
                break
            continue

        consecutive_transport_errors = 0
        final_url = _current_url(post_resp)
        detail["final_url"] = final_url

        # 成功的本质标准：拿到 CASTGC/TGC 票
        if _has_ticket(session):
            attempt_info["ok"] = True
            attempt_info["reason"] = "已获取 CASTGC/TGC"
            detail["attempts"].append(attempt_info)
            if verbose:
                print("[+] CAS 登录成功（第 %d 次尝试，已获取 CASTGC）" % attempt)

            written, note = _write_cookie_file(session, cfg.cookie_file)
            detail["cookie"] = note
            detail["cookie_written"] = written

            # CAS POST 偶尔只设票而未走完 OAuth 四跳；用同一带票 session 补跳。
            detail["landed_eportal"] = _landed_eportal(final_url)
            if not detail["landed_eportal"]:
                detail["oauth_retry"] = True
                try:
                    oauth_resp = session.get(login_url, allow_redirects=True, timeout=15)
                    final_url = _current_url(oauth_resp)
                    detail["final_url"] = final_url
                    detail["landed_eportal"] = _landed_eportal(final_url)
                except Exception as exc:
                    detail["oauth_retry_error"] = str(exc)

            # 需求 8：最终判活以 nau_core.is_online 为准
            verified, reason = verify_online()
            detail["verified"] = verified
            if verified is not True:
                reason = "%s (final_url=%s)" % (reason, (final_url or "(空)")[:200])
            detail["verify_reason"] = reason
            if verbose:
                print("[*] 判活:", {True: "在线", False: "离线", None: "查询失败"}[verified],
                      "|", reason)

            return AuthResult(True, "CAS 登录成功（已获取 CASTGC）", detail)

        # 未拿到票：记录本轮失败原因，下一轮重新取 token
        error_text = extract_error(getattr(post_resp, "text", ""))
        attempt_info["reason"] = error_text or "未获取到 CASTGC（HTTP %s）" % getattr(
            post_resp, "status_code", "?")
        detail["attempts"].append(attempt_info)
        if verbose:
            print("  [-] 尝试 %d 失败: %s" % (attempt, attempt_info["reason"]))

        fatal_auth_markers = (
            "密码错误", "密码不正确", "用户名或密码", "账号或密码",
            "锁定", "冻结", "禁用", "停用",
        )
        if "验证码" not in error_text and any(marker in error_text for marker in fatal_auth_markers):
            detail["error_kind"] = "auth_rejected"
            break

    if precheck_note:
        detail["precheck_error"] = precheck_note

    last_reason = detail["attempts"][-1]["reason"] if detail["attempts"] else (
        precheck_note or "未知")
    tried_count = len(detail["attempts"]) or 1
    if detail.get("error_kind") == "transport":
        return AuthResult(
            False,
            "网络传输不可达，尝试 %d 次后快速中止（最后一次原因：%s）" % (tried_count, last_reason),
            detail)
    if detail.get("error_kind") == "auth_rejected":
        return AuthResult(
            False,
            "认证被服务端拒绝，尝试 %d 次后立即中止（原因：%s）" % (tried_count, last_reason),
            detail)
    return AuthResult(
        False,
        "验证码重试 %d 次仍未通过（最后一次原因：%s）" % (retry_limit, last_reason),
        detail)


def ensure_online(cfg, source_ip=None, force=False, verbose=False):
    """确保门户在线：先判活，在线直接返回；否则走 CAS 登录。

    force=True 时跳过前置判活，强制走一遍认证。
    """
    probe = {"verified": None, "verify_reason": ""}

    if not force:
        probe_ip = source_ip or _local_ip_for(cfg.portal_ip)
        if not probe_ip:
            probe["verify_reason"] = "无法确定本机出口 IP"
            if verbose:
                print("[!] 无法确定本机出口 IP，直接尝试登录")
        else:
            online, reason = _is_online(probe_ip, cfg.portal_ip, account=cfg.username)
            probe["verified"] = online
            probe["verify_reason"] = reason
            probe["source_ip"] = probe_ip
            if verbose:
                label = {True: "在线", False: "离线", None: "查询失败"}[online]
                print("[*] 在线检测 (%s): %s -> %s" % (probe_ip, label, reason))
            if online is True:
                return AuthResult(True, "已在线，无需登录", probe)

    auth_result = login(cfg, source_ip=source_ip, verbose=verbose)

    # 把前置判活信息合并进登录结果，调用方一次就能看到全貌
    merged = dict(auth_result.detail or {})
    for key, value in probe.items():
        merged.setdefault(key, value)
    auth_result.detail = merged

    if auth_result.ok and merged.get("verified") is False:
        auth_result.msg = "CAS 已拿到票，但门户判活仍为离线（%s）" % merged.get(
            "verify_reason", "")
    return auth_result


__all__ = [
    "DEFAULT_CAS_BASE",
    "DEFAULT_CLIENT_ID",
    "DEFAULT_OAUTH_CB",
    "DEFAULT_PORTAL_IP",
    "DEFAULT_AC_IP",
    "DEFAULT_AC_NAME",
    "AuthConfig",
    "AuthResult",
    "load_config",
    "login",
    "ensure_online",
    "build_state",
    "build_cas_login_url",
    "build_session",
    "detect_portal_wan_ip",
    "parse_hidden",
    "extract_error",
    "looks_ticketed",
    "encrypt_password",
    "rand_str",
    "remove_color_lines",
    "recognize_captcha",
]
