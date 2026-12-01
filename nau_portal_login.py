# -*- coding: utf-8 -*-
"""
南审校园网 eportal 门户自动登录（CAS 统一身份认证 + OAuth）

复用自 nau-login/nau_auto_login.py 的 CAS 凭据处理逻辑：
  - AES-CBC 复刻 authserver encrypt.js 加密密码
  - ddddocr + 彩色干扰线去除识别验证码
  - 成功的本质标准：会话里出现 CASTGC/TGC 票

与参考脚本的差异：
  参考脚本面向 my.nau.edu.cn（自服务门户）；
  本脚本面向 eportal 认证系统（10.255.252.12），
  走 CAS OAuth2 授权码流程，需要 client_id 与 redirect_uri。

流程：
  1. 探测是否已在线（调 mac/find）
  2. 不在线则构造 CAS OAuth 登录 URL
  3. CAS 登录（AES 密码 + 验证码 OCR + execution token）
  4. 跟随 302 拿授权码 code
  5. 回调 eportal/oauth/login?code=...&state=... 完成认证

用法：
  python nau_portal_login.py            # 检查在线，不在线则自动登录
  python nau_portal_login.py --force    # 强制重新走一遍 CAS OAuth
  python nau_portal_login.py --status   # 只检查在线状态
"""
import argparse
import base64
import json
import os
import random
import re
import sys
from io import BytesIO
from urllib.parse import quote, unquote, urlparse, parse_qs

import requests
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad
from PIL import Image

# ---------------------------------------------------------------------------
# 配置
# ---------------------------------------------------------------------------
#
# 凭据一律来自 .env / 环境变量，代码内不保存真实值。
# 查找顺序：环境变量 -> 脚本同目录 .env -> 用户目录 .env
# 可选项也可写在 nau-portal-login.json（不含凭据）。

DEFAULT_CONFIG = {
    # 凭据：留空，由 .env 注入
    "username": "",
    "password": "",
    # 端点与协议参数（非敏感，可直接内置默认值）
    "portal_ip": "10.255.252.12",
    "portal_api": "http://10.255.252.12:803/eportal/portal/",
    "cas_base": "https://cas.nau.edu.cn",
    "oauth_client_id": "1567822621675417600",
    # eportal 的 OAuth 回调端点（注意是 801，不是 803）
    "eportal_oauth_login": "http://10.255.252.12:801/eportal/portal/oauth/login",
    "wlan_ac_ip": "10.255.255.22",
    "wlan_ac_name": "bras",
    "cookie_file": os.path.join(os.path.dirname(os.path.abspath(__file__)), "cas_cookies.json"),
    "max_captcha_retry": 15,
}

HEADERS = {
    "User-Agent": ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                   "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "zh-CN,zh;q=0.9",
}

AES_CHARS = "ABCDEFGHJKMNPQRSTWXYZabcdefhijkmnprstwxyz2345678"

_ocr = None


def get_ocr():
    """惰性初始化 ddddocr，避免 --status 也去加载 300MB 模型。"""
    global _ocr
    if _ocr is None:
        import ddddocr
        _ocr = ddddocr.DdddOcr(show_ad=False)
    return _ocr


def _read_dotenv(path):
    """极简 .env 解析：KEY=VALUE，忽略注释与空行，去引号。"""
    data = {}
    try:
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                k = k.strip()
                v = v.strip().strip('"').strip("'")
                if k:
                    data[k] = v
    except OSError:
        pass
    return data


def _find_env_file():
    """按优先级找 .env：脚本同目录 -> 用户目录。"""
    here = os.path.dirname(os.path.abspath(__file__))
    for cand in (
        os.path.join(here, ".env"),
        os.path.join(os.path.expanduser("~"), ".nau-autologin", ".env"),
    ):
        if os.path.exists(cand):
            return cand
    return None


def load_config():
    """
    组装配置：默认值 -> .env -> 可选 JSON（不含凭据部分）。

    优先级：环境变量 > .env 文件 > DEFAULT_CONFIG。
    JSON 覆盖文件仅用于调参，凭据不从 JSON 读取以避免误入库。
    """
    cfg = dict(DEFAULT_CONFIG)

    env_path = _find_env_file()
    env = _read_dotenv(env_path) if env_path else {}

    def pick(env_key, cur):
        """环境变量 > .env > 默认值。"""
        val = os.environ.get(env_key)
        if val is None or val == "":
            val = env.get(env_key)
        return val if (val is not None and val != "") else cur

    cfg["username"] = pick("NAU_USERNAME", cfg["username"])
    cfg["password"] = pick("NAU_PASSWORD", cfg["password"])
    cfg["portal_ip"] = pick("NAU_PORTAL_IP", cfg["portal_ip"])
    cfg["portal_api"] = pick("NAU_PORTAL_API", cfg["portal_api"])
    cfg["cas_base"] = pick("NAU_CAS_BASE", cfg["cas_base"])
    cfg["oauth_client_id"] = pick("NAU_OAUTH_CLIENT_ID", cfg["oauth_client_id"])
    cfg["wlan_ac_ip"] = pick("NAU_WLAN_AC_IP", cfg["wlan_ac_ip"])

    # 非敏感调参覆盖
    json_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "nau-portal-login.json")
    try:
        with open(json_path, encoding="utf-8") as f:
            extra = json.load(f)
        for k, v in extra.items():
            # 凭据不允许从 JSON 覆盖，避免明文入库
            if k in ("username", "password"):
                continue
            cfg[k] = v
    except (OSError, json.JSONDecodeError):
        pass

    return cfg


def require_credentials(cfg):
    """校验凭据存在，缺失时给出明确指引。返回 (ok, msg)。"""
    if not cfg.get("username") or not cfg.get("password"):
        return False, (
            "缺少凭据：请在 .env 中设置 NAU_USERNAME / NAU_PASSWORD，"
            "或设置同名环境变量。参考 .env.example。"
        )
    return True, "ok"


# ---------------------------------------------------------------------------
# CAS 凭据处理（复用自 nau_auto_login.py）
# ---------------------------------------------------------------------------

def rand_str(n):
    return "".join(random.choice(AES_CHARS) for _ in range(n))


def encrypt_password(pwd, salt):
    """
    复刻 authserver encrypt.js：
    AES-CBC-PKCS7(randomString(64) + pwd, key=salt, iv=random16)
    """
    key = salt.encode()
    iv = rand_str(16).encode()
    cipher = AES.new(key, AES.MODE_CBC, iv)
    data = pad((rand_str(64) + pwd).encode(), 16)
    return base64.b64encode(cipher.encrypt(data)).decode()


def remove_color_lines(img):
    """去彩色干扰线：字符为深色（明度低），干扰线为亮彩色（明度高）。"""
    rgb = img.convert("RGB")
    w, h = rgb.size
    px = rgb.load()
    out = Image.new("RGB", (w, h), (255, 255, 255))
    po = out.load()
    for y in range(h):
        for x in range(w):
            r, g, b = px[x, y]
            if max(r, g, b) < 150:
                po[x, y] = (0, 0, 0)
    return out


def recognize_captcha(img_bytes):
    """原始图 + 去线图双路 OCR，去线后字符变少说明削掉了字符，改用原始识别。"""
    ocr = get_ocr()
    img = Image.open(BytesIO(img_bytes))
    cleaned = remove_color_lines(img)
    buf = BytesIO()
    cleaned.save(buf, format="PNG")
    r_clean = ocr.classification(buf.getvalue()).strip()
    r_raw = ocr.classification(img_bytes).strip()
    if len(r_clean) < len(r_raw):
        return r_raw
    return r_clean or r_raw


# ---------------------------------------------------------------------------
# 门户在线检测
# ---------------------------------------------------------------------------

def get_local_ip_for_portal(cfg):
    """
    取访问门户时实际使用的本机源 IP。
    用 UDP connect 技巧，不发包也能让内核选好路由与源地址。
    """
    import socket
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(1)
        s.connect((cfg["portal_ip"], 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return None


def get_local_ipv6_for_portal(cfg):
    """
    取本机与该出口网卡对应的全局 IPv6 地址。

    真实 state 里这一位带 IPv6（如 2001:da8:1014:30::1b55），
    不带时 eportal 可能取不到 Radius 授权码。取不到就返回空串。
    """
    import subprocess
    try:
        # 先按 IPv4 反查网卡名，再取该网卡的全局 IPv6
        alias = subprocess.run(
            ["powershell", "-NoProfile", "-Command",
             "(Get-NetIPAddress -AddressFamily IPv4 -IPAddress '%s' -ErrorAction SilentlyContinue).InterfaceAlias"
             % get_local_ip_for_portal(cfg)],
            capture_output=True, text=True, timeout=10,
        ).stdout.strip()
        if not alias:
            return ""
        out = subprocess.run(
            ["powershell", "-NoProfile", "-Command",
             "(Get-NetIPAddress -InterfaceAlias '%s' -AddressFamily IPv6 -ErrorAction SilentlyContinue | "
             "Where-Object { $_.IPAddress -notlike 'fe80::*' } | Select-Object -First 1).IPAddress" % alias],
            capture_output=True, text=True, timeout=10,
        ).stdout.strip()
        return out
    except Exception:
        return ""


def get_local_mac_for_ip(ip):
    """按本机 IP 反查网卡 MAC（12 位小写），双网卡必须按 IP 匹配。"""
    try:
        import subprocess
        out = subprocess.run(
            ["powershell", "-NoProfile", "-Command",
             "(Get-NetIPAddress -IPAddress '%s' -ErrorAction SilentlyContinue).InterfaceAlias" % ip],
            capture_output=True, text=True, timeout=10,
        ).stdout.strip()
        if not out:
            return ""
        out2 = subprocess.run(
            ["powershell", "-NoProfile", "-Command",
             "(Get-NetAdapter -Name '%s' -ErrorAction SilentlyContinue).MacAddress" % out],
            capture_output=True, text=True, timeout=10,
        ).stdout.strip()
        return out2.replace("-", "").replace(":", "").lower()
    except Exception:
        return ""


def _parse_jsonp(text):
    if not text:
        return None
    s = text.strip()
    m = re.match(r"^\s*[A-Za-z_][A-Za-z0-9_]*\s*\((.*)\)\s*;?\s*$", s, re.S)
    return json.loads(m.group(1) if m else s)


def check_online_exact(cfg, session=None):
    """
    用 online_list 做**本机精确**在线判定（推荐用于掉线检测与登录后复核）。

    2026-12-01 逆向自 a41.js 的 checkStatus()：当 check_online_method == 1 时，
    门户自己就是调这个接口判断在线，所以它是最权威的判据。

    与 mac/find 的关键区别（实测）：
      - online_list 服务端按**请求来源 IP** 反查，天然只返回本机（total=1）
      - mac/find 按 user_account 过滤，会带上同账号其他设备（本机实测 total=2），
        必须额外按 IP 过滤才能用于掉线检测

    关于参数：门户原文传的是大写 MAC + base64 编码的 IP/IPv6/ACIP。
    逐项实测表明这些参数其实**不影响结果**——服务端按来源 IP 反查，参数基本被忽略
    （MAC 小写、MAC 全零、account 为空，total 恒为 1）。
    这里仍按门户原文传参，是为了与页面行为保持一致、不依赖服务端的宽松实现。

    返回 (online: bool, ip: str, detail: str)。
    """
    ip = get_local_ip_for_portal(cfg)
    if not ip:
        return False, None, "无法确定本机出口 IP"
    mac = get_local_mac_for_ip(ip)
    if not mac:
        return False, ip, "无法取得本机 MAC，改用 mac/find"
    ipv6 = get_local_ipv6_for_portal(cfg)

    def b64(s):
        return base64.b64encode((s or "").encode("utf-8")).decode()

    s = session or requests.Session()
    s.headers.update(HEADERS)
    params = {
        "callback": "cb",
        "user_account": "",
        "user_password": "",
        "wlan_user_mac": mac.upper(),
        "wlan_user_ip": b64(ip),
        "wlan_user_ipv6": b64(ipv6),
        "jsVersion": "4.X",
        "uuid": "00000000-0000-0000-0000-000000000000",
        "login_method": 1,
        "wlan_ac_ip": b64(cfg.get("wlan_ac_ip", "")),
    }
    try:
        r = s.get(cfg["portal_api"] + "online_list", params=params, timeout=10)
    except Exception as e:
        return False, ip, "online_list 请求异常: %s" % e

    try:
        data = _parse_jsonp(r.text)
    except Exception:
        # 超时/空响应是最常见的失败形态，给出可诊断信息
        return False, ip, "online_list 无有效 JSONP 响应（检查 MAC 大写与 base64 编码）"

    if not isinstance(data, dict):
        return False, ip, "online_list 返回非 JSON 对象"
    if data.get("result") != 1:
        return False, ip, "online_list result=%s msg=%s" % (
            data.get("result"), data.get("msg"))

    for row in (data.get("list") or []):
        if str(row.get("online_ip", "")).strip() == ip:
            return True, ip, "online session=%s mac=%s time_long=%s分" % (
                row.get("online_session"), row.get("online_mac"), row.get("time_long"))
    return False, ip, "online_list total=%s，不含 %s" % (data.get("total"), ip)


def check_online(cfg, session=None):
    """
    判断本机是否在线。

    优先用 online_list（精确到 MAC+IP+AC），失败时退回 mac/find（按账号）。
    返回 (online: bool, ip: str, detail: str)。
    """
    online, ip, detail = check_online_exact(cfg, session=session)
    if online:
        return online, ip, detail

    # online_list 不可用（接口变更/参数异常）时退回账号级判定
    return _check_online_by_account(cfg, session=session)


def _check_online_by_account(cfg, session=None):
    """按账号查询在线列表（mac/find），会包含同账号的其他设备。"""
    ip = get_local_ip_for_portal(cfg)
    if not ip:
        return False, None, "无法确定本机出口 IP"
    mac = get_local_mac_for_ip(ip)
    s = session or requests.Session()
    s.headers.update(HEADERS)
    params = {
        "callback": "cb",
        "user_account": cfg["username"],
        "login_method": 1,
        "find_mac": 1,
        "wlan_user_ip": ip,
        "wlan_user_mac": mac,
        "jsVersion": "4.X",
        "lang": "zh",
    }
    try:
        r = s.get(cfg["portal_api"] + "mac/find", params=params, timeout=10)
        data = _parse_jsonp(r.text)
        if not isinstance(data, dict):
            return False, ip, "mac/find 返回非 JSON 对象"
        if data.get("result") != 1:
            return False, ip, "mac/find result=%s msg=%s" % (data.get("result"), data.get("msg"))
        for row in (data.get("list") or []):
            if str(row.get("online_ip", "")).strip() == ip:
                return True, ip, "online session=%s mac=%s" % (
                    row.get("online_session"), row.get("online_mac"))
        return False, ip, "在线列表 %d 条，不含 %s" % (len(data.get("list") or []), ip)
    except Exception as e:
        return False, ip, "mac/find 请求异常: %s" % e


# ---------------------------------------------------------------------------
# CAS OAuth 登录
# ---------------------------------------------------------------------------

def build_state(cfg, local_ip, local_ipv6=""):
    """
    构造 eportal 的 state 参数。

    实测解码格式（从浏览器历史精确还原）：
      1|0|<userip>|<useripv6>|<zeros>||<acip>|<acname>|
    base64 编码后作为 state 传给 CAS。

    IPv6 位不可省略：真实请求里它带全局 IPv6 地址，
    缺省时 eportal 可能无法从 Radius 取到授权码。
    """
    raw = "1|0|%s|%s|00000000000||%s|%s|" % (
        local_ip, local_ipv6 or "", cfg["wlan_ac_ip"], cfg["wlan_ac_name"])
    return base64.b64encode(raw.encode("utf-8")).decode()


def build_cas_login_url(cfg, state):
    """
    构造 CAS 登录 URL。

    service 指向 CAS 的 oauth2.0/callbackAuthorize，参数顺序与真实请求一致：
      client_id -> redirect_uri -> response_type=code -> state -> client_name
    末尾的 client_name=CasOAuthClient 不能省，缺了 CAS 不认这个 OAuth 客户端。
    """
    redirect_uri = cfg["eportal_oauth_login"]
    callback = ("%s/authserver/oauth2.0/callbackAuthorize"
                "?client_id=%s"
                "&redirect_uri=%s"
                "&response_type=code"
                "&state=%s"
                "&client_name=CasOAuthClient"
                % (cfg["cas_base"], cfg["oauth_client_id"],
                   quote(redirect_uri, safe=""), state))
    return "%s/authserver/login?service=%s" % (cfg["cas_base"], quote(callback, safe=""))


def parse_hidden(html, name):
    """从登录页取隐藏字段值（execution / lt / pwdEncryptSalt）。"""
    for pat in (r'name="%s"[^>]*value="([^"]*)"', r'id="%s"[^>]*value="([^"]*)"'):
        m = re.search(pat % re.escape(name), html)
        if m:
            return m.group(1)
    return ""


def extract_error(resp):
    """CAS 各版本错误元素不同，多正则兜底 + 中文关键词扫描。"""
    for pat in (r'id="msgContent"[^>]*>([^<]*)<',
                r'class="auth_error[^"]*"[^>]*>([^<]*)<',
                r'id="errorMsg"[^>]*>([^<]*)<',
                r'id="captchaResponse"[^>]*>([^<]*)<'):
        m = re.search(pat, resp.text)
        if m and m.group(1).strip():
            return m.group(1).strip()
    m = re.search(r'>([^<>]*(?:错误|失败|不正确|验证码)[^<>]*)<', resp.text)
    return m.group(1).strip() if m else ""


def save_cookies(session, path):
    try:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(requests.utils.dict_from_cookiejar(session.cookies), f, indent=2)
    except OSError as e:
        print("[!] cookie 写入失败:", e)


def cas_oauth_login(cfg, verbose=True):
    """
    完整走一遍 CAS OAuth2 授权码流程登录 eportal。

    返回 (ok: bool, msg: str)。
    """
    s = requests.Session()
    s.headers.update(HEADERS)

    local_ip = get_local_ip_for_portal(cfg)
    if not local_ip:
        return False, "无法确定本机出口 IP"
    local_ipv6 = get_local_ipv6_for_portal(cfg)
    state = build_state(cfg, local_ip, local_ipv6)
    login_url = build_cas_login_url(cfg, state)

    if verbose:
        print("[*] 本机出口 IP:", local_ip, "| IPv6:", local_ipv6 or "(无)")
        print("[*] 构造 CAS OAuth 登录 URL")

    # 1) 打开登录页拿 execution / salt
    try:
        r = s.get(login_url, timeout=20)
        r.raise_for_status()
    except requests.RequestException as e:
        return False, "打开 CAS 登录页失败: %s" % e

    html = r.text
    execution = parse_hidden(html, "execution")
    salt = parse_hidden(html, "pwdEncryptSalt")
    lt = parse_hidden(html, "lt")

    # 已经登录过（CAS 有 TGT 且 service 已授权）会直接 302 到 eportal，页面不是登录页
    if not execution:
        if "callbackAuthorize" in r.url or "oauth/login" in r.url or "code=" in r.url:
            if verbose:
                print("[+] CAS 已有有效票据，直接完成授权 ->", r.url[:120])
            save_cookies(s, cfg["cookie_file"])
            return True, "已有 CAS 票据，直接授权成功"
        return False, "CAS 登录页解析失败：未找到 execution（HTML 长度 %d）" % len(html)

    if verbose:
        print("[*] execution=%s salt=%s" % (execution[:12] + "..." if execution else "无",
                                            salt or "无"))

    captcha_url = cfg["cas_base"] + "/authserver/getCaptcha.htl"

    # 2) 验证码 OCR + 提交，重试直到拿到 CASTGC
    for attempt in range(1, int(cfg["max_captcha_retry"]) + 1):
        try:
            # 验证码与登录必须同一会话
            cr = s.get(captcha_url, params={str(random.random()): ""}, timeout=15)
            code = recognize_captcha(cr.content)
        except Exception as e:
            if verbose:
                print("  尝试 %d: 验证码获取失败 %s" % (attempt, e))
            continue

        if verbose:
            print("  尝试 %d: OCR = %s" % (attempt, code))

        payload = {
            "username": cfg["username"],
            "password": encrypt_password(cfg["password"], salt) if salt else cfg["password"],
            "captcha": code,
            "rememberMe": "true",
            "_eventId": "submit",
            "cllt": "usernamePassword",
            "dllt": "userNamePasswordLogin",
            "lt": lt,
            "execution": execution,
        }
        try:
            pr = s.post(login_url, data=payload, timeout=20, allow_redirects=True)
        except requests.RequestException as e:
            if verbose:
                print("  尝试 %d: 提交失败 %s" % (attempt, e))
            continue

        # 成功的本质标准：拿到 CASTGC/TGC 票
        names = {c.name for c in s.cookies}
        if "CASTGC" in names or "TGC" in names:
            if verbose:
                print("[+] CAS 登录成功（已获取 CASTGC）")
            save_cookies(s, cfg["cookie_file"])

            # 3) 确认最终落到了 eportal 完成认证
            final = pr.url or ""
            if verbose:
                print("[*] 最终落地:", final[:160])
            if "oauth/login" in final or "code=" in final or "3.htm" in final:
                return True, "CAS 登录并完成 eportal 授权"
            # 拿到票但没落到 eportal，主动跟随一次
            try:
                fr = s.get(final, timeout=20, allow_redirects=True)
                if verbose:
                    print("[*] 跟随落地:", fr.url[:160])
                if "oauth/login" in fr.url or "3.htm" in fr.url:
                    return True, "CAS 登录并完成 eportal 授权"
            except requests.RequestException:
                pass
            return True, "CAS 登录成功（CASTGC 已获取），eportal 落地待确认"

        err = extract_error(pr)
        if verbose:
            print("  [-] 失败: %s" % (err or "未知原因(HTTP %d)" % pr.status_code))

    return False, "验证码重试 %d 次仍未通过" % cfg["max_captcha_retry"]


# ---------------------------------------------------------------------------
# 入口
# ---------------------------------------------------------------------------

def ensure_online(cfg, force=False, verbose=True):
    """确保门户在线：先查在线状态，不在线则走 CAS OAuth 登录。"""
    if not force:
        online, ip, detail = check_online(cfg)
        if verbose:
            print("[*] 在线检测 (%s): %s -> %s" % (ip, "在线" if online else "离线", detail))
        if online:
            return True, "已在线，无需登录"

    ok, msg = cas_oauth_login(cfg, verbose=verbose)
    if not ok:
        return False, msg

    # 登录后复核在线状态
    online, ip, detail = check_online(cfg)
    if verbose:
        print("[*] 登录后复核 (%s): %s -> %s" % (ip, "在线" if online else "离线", detail))
    return online, ("登录成功且在线" if online else "登录成功但门户仍显示离线: %s" % detail)


def main():
    ap = argparse.ArgumentParser(description="南审 eportal 自动登录（CAS OAuth）")
    ap.add_argument("--force", action="store_true", help="忽略在线状态，强制重新登录")
    ap.add_argument("--status", action="store_true", help="只检查在线状态")
    ap.add_argument("--exact", action="store_true", help="用 online_list 做本机精确判定")
    ap.add_argument("--quiet", action="store_true", help="减少输出")
    args = ap.parse_args()

    cfg = load_config()

    if args.status:
        if args.exact:
            online, ip, detail = check_online_exact(cfg)
        else:
            online, ip, detail = check_online(cfg)
        print("在线" if online else "离线", "| IP=%s" % ip, "|", detail)
        return 0 if online else 1

    # 登录才需要凭据；status 不需要
    ok_cred, cred_msg = require_credentials(cfg)
    if not ok_cred:
        print("[FAIL] " + cred_msg)
        return 2

    ok, msg = ensure_online(cfg, force=args.force, verbose=not args.quiet)
    print(("[OK] " if ok else "[FAIL] ") + msg)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
