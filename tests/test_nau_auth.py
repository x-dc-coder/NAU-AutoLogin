# -*- coding: utf-8 -*-
"""nau_auth 单元测试：验证代理开关与验证码重试一致性。

覆盖规范第七节 8、9、10 项：
  8. use_proxy 默认 False；NAU_USE_PROXY 解析
  9. 验证码重试每轮重取 execution token（F7）
  10. 代理开关真正作用于 session
"""
import base64
import os
import sys
from urllib.parse import parse_qs, urlsplit

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)


# ---------------------------------------------------------------------------
# 8. use_proxy 默认与解析（需求 1）
# ---------------------------------------------------------------------------


def test_authconfig_use_proxy_default_false():
    import nau_auth
    cfg = nau_auth.AuthConfig(username='u', password='p')
    assert cfg.use_proxy is False


def test_authconfig_defaults():
    import nau_auth
    cfg = nau_auth.AuthConfig(username='u', password='p')
    assert cfg.cas_base == 'https://cas.nau.edu.cn'
    assert cfg.client_id == '1567822621675417600'
    assert cfg.max_captcha_retry == 15
    assert '.nau.edu.cn' in cfg.cas_base


@pytest.mark.parametrize('raw,expected', [
    ('1', True), ('true', True), ('TRUE', True), ('yes', True), ('on', True),
    ('0', False), ('false', False), ('False', False), ('no', False), ('off', False),
    ('', False), ('garbage', False), ('2', False),
])
def test_load_config_use_proxy_parsing(monkeypatch, raw, expected):
    monkeypatch.setenv('NAU_USE_PROXY', raw)
    monkeypatch.setenv('NAU_USERNAME', 'u')
    monkeypatch.setenv('NAU_PASSWORD', 'p')
    import nau_auth
    cfg = nau_auth.load_config()
    assert cfg.use_proxy is expected


def test_load_config_use_proxy_default_off(monkeypatch):
    monkeypatch.delenv('NAU_USE_PROXY', raising=False)
    monkeypatch.setenv('NAU_USERNAME', 'u')
    monkeypatch.setenv('NAU_PASSWORD', 'p')
    import nau_auth
    cfg = nau_auth.load_config()
    assert cfg.use_proxy is False


def test_load_config_env_overrides_file(monkeypatch):
    monkeypatch.setenv('NAU_USERNAME', 'from_env')
    monkeypatch.setenv('NAU_PASSWORD', 'pw')
    import nau_auth
    cfg = nau_auth.load_config(env={'NAU_USERNAME': 'from_arg', 'NAU_PASSWORD': 'pw2'})
    assert cfg.username == 'from_arg'
    assert cfg.password == 'pw2'


# ---------------------------------------------------------------------------
# 10. 代理开关作用于 session（需求 1）
# ---------------------------------------------------------------------------


def test_proxy_disabled_sets_trust_env_false():
    import nau_auth
    cfg = nau_auth.AuthConfig(username='u', password='p', use_proxy=False)
    session = nau_auth.build_session(cfg)
    assert session.trust_env is False
    assert session.proxies == {}


def test_proxy_enabled_keeps_trust_env():
    import nau_auth
    cfg = nau_auth.AuthConfig(username='u', password='p', use_proxy=True)
    session = nau_auth.build_session(cfg)
    assert session.trust_env is True


def test_source_ip_mounts_adapters():
    """需求 4：source_ip 必须挂上真正绑定源地址的 adapter。"""
    import nau_auth
    cfg = nau_auth.AuthConfig(username='u', password='p', use_proxy=False)
    session = nau_auth.build_session(cfg, source_ip='10.0.0.9')
    http_ad = session.get_adapter('http://10.255.252.12/')
    https_ad = session.get_adapter('https://cas.nau.edu.cn/')
    assert getattr(http_ad, '_bound_source_ip', None) == '10.0.0.9'
    assert getattr(https_ad, '_bound_source_ip', None) == '10.0.0.9'


# ---------------------------------------------------------------------------
# 9. 验证码重试一致性（需求 2，F7）
# ---------------------------------------------------------------------------


class FakeCasSession:
    """模拟 CAS：每次 GET 登录页返回不同的 execution token；
    只有用「当轮最新的 execution」提交才会成功。"""

    def __init__(self, succeed_on_attempt=3, rotate=True):
        self.succeed_on_attempt = succeed_on_attempt
        self.rotate = rotate
        self.counter = 0
        self.get_count = 0
        self.posts = []
        self.post_urls = []
        self.headers = {}
        self.cookies = _FakeCookies()
        self.proxies = {}
        self.trust_env = False
        self._current_token = None
        self._issued = []

    def get(self, url, **kw):
        self.get_count += 1
        if 'getCaptcha' in url:
            return _FakeResp('<captcha-image-bytes>', 'http://cas/getCaptcha')
        self.counter += 1
        token = 'e1s%d' % self.counter
        self._current_token = token
        self._issued.append(token)
        html = ('<input type="hidden" name="execution" value="%s"/>'
                '<input type="hidden" name="pwdEncryptSalt" value="SALT%d"/>'
                '<input type="hidden" name="lt" value="LT"/>') % (token, self.counter)
        return _FakeResp(html, url)

    def post(self, url, data=None, **kw):
        data = data or {}
        self.posts.append(dict(data))
        self.post_urls.append(url)
        used = data.get('execution')
        # 只有本轮最新 token 且达到次数才成功
        ok = (used == self._current_token
              and len(self.posts) >= self.succeed_on_attempt)
        if ok:
            self.cookies.set('CASTGC', 'TGT-fake')
            return _FakeResp('ok', 'http://10.255.252.12/3.htm')
        # 失败后轮换 token（模拟真实行为）
        self.counter += 1
        new_token = 'e1s%d' % self.counter
        if self.rotate:
            self._current_token = new_token
        return _FakeResp('<div>验证码错误</div>', url)

    def mount(self, prefix, adapter):
        pass


class _FakeCookies:
    def __init__(self):
        self._d = {}
    def set(self, k, v):
        self._d[k] = v
    def __iter__(self):
        return iter([_C(k) for k in self._d])
    def get_dict(self):
        return dict(self._d)

class _C:
    def __init__(self, name):
        self.name = name

class _FakeResp:
    def __init__(self, text, url, status=200, content=None):
        self.text = text
        self.url = url
        self.status_code = status
        self.content = content if content is not None else text.encode()
    def raise_for_status(self):
        pass


def _patch_auth_deps(monkeypatch):
    """绕开第三方依赖：伪造 OCR 与加密。"""
    import nau_auth
    monkeypatch.setattr(nau_auth, 'recognize_captcha', lambda data: 'abcd', raising=False)
    monkeypatch.setattr(nau_auth, 'encrypt_password', lambda pwd, salt: 'ENC', raising=False)
    monkeypatch.setattr(nau_auth, 'parse_hidden', nau_auth.parse_hidden, raising=False)
    return nau_auth


def test_captcha_retry_refetches_token_each_attempt(monkeypatch):
    """每轮必须重新 GET 登录页取新 execution，且 POST 用的是同轮 token（F7）。"""
    import nau_auth
    _patch_auth_deps(monkeypatch)
    monkeypatch.setattr(nau_auth, '_local_ip_for', lambda ip: '10.0.0.9', raising=False)
    monkeypatch.setattr(nau_auth, '_local_ipv6_for', lambda ip: '', raising=False)
    monkeypatch.setattr(nau_auth, '_is_online', lambda ip, p, **kw: (True, 'ok'), raising=False)

    fake = FakeCasSession(succeed_on_attempt=3)
    cfg = nau_auth.AuthConfig(username='u', password='p', max_captcha_retry=5)

    result = nau_auth.login(cfg, source_ip='10.0.0.9', session_factory=lambda: fake)

    # 3 次 POST 才成功
    assert len(fake.posts) == 3, '应当尝试 3 次，实际 %d' % len(fake.posts)
    # 每次 POST 的 execution 必须各不相同（说明每轮都重取了）
    used = [p.get('execution') for p in fake.posts]
    assert len(set(used)) == 3, '每次 POST 必须使用独立的新 execution，实际: %s' % used
    assert result.ok is True


def test_captcha_retry_fails_fast_when_token_never_rotates(monkeypatch):
    """反证：若不重取 token（全部复用同一个），应失败。"""
    import nau_auth
    _patch_auth_deps(monkeypatch)
    monkeypatch.setattr(nau_auth, '_local_ip_for', lambda ip: '10.0.0.9', raising=False)
    monkeypatch.setattr(nau_auth, '_local_ipv6_for', lambda ip: '', raising=False)
    monkeypatch.setattr(nau_auth, '_is_online', lambda ip, p, **kw: (True, 'ok'), raising=False)

    fake = FakeCasSession(succeed_on_attempt=99)
    cfg = nau_auth.AuthConfig(username='u', password='p', max_captcha_retry=3)
    result = nau_auth.login(cfg, source_ip='10.0.0.9', session_factory=lambda: fake)

    assert result.ok is False
    assert len(fake.posts) == 3
    used = [p.get('execution') for p in fake.posts]
    assert len(set(used)) == 3, '重试时 token 必须轮换，实际: %s' % used


def test_login_records_attempts(monkeypatch):
    import nau_auth
    _patch_auth_deps(monkeypatch)
    monkeypatch.setattr(nau_auth, '_local_ip_for', lambda ip: '10.0.0.9', raising=False)
    monkeypatch.setattr(nau_auth, '_local_ipv6_for', lambda ip: '', raising=False)
    monkeypatch.setattr(nau_auth, '_is_online', lambda ip, p, **kw: (True, 'ok'), raising=False)

    fake = FakeCasSession(succeed_on_attempt=99)
    cfg = nau_auth.AuthConfig(username='u', password='p', max_captcha_retry=2)
    result = nau_auth.login(cfg, source_ip='10.0.0.9', session_factory=lambda: fake)
    assert 'attempts' in result.detail
    assert len(result.detail['attempts']) == 2


def test_login_requires_credentials():
    import nau_auth
    cfg = nau_auth.AuthConfig(username='', password='')
    result = nau_auth.login(cfg, session_factory=lambda: None)
    assert result.ok is False
    assert '凭据' in result.msg or 'credential' in result.msg.lower()


def test_ensure_online_short_circuits_when_online(monkeypatch):
    """已在线时不应触发登录。"""
    import nau_auth
    monkeypatch.setattr(nau_auth, '_is_online',
                        lambda ip, p, **kw: (True, 'ok'), raising=False)
    called = []
    monkeypatch.setattr(nau_auth, 'login',
                        lambda *a, **kw: called.append(1), raising=False)
    cfg = nau_auth.AuthConfig(username='u', password='p')
    res = nau_auth.ensure_online(cfg, source_ip='10.0.0.9')
    assert res.ok is True
    assert called == []


# ---------------------------------------------------------------------------
# NAT WAN IP 反射与 CASTGC 后的 OAuth 补跳
# ---------------------------------------------------------------------------


class PortalPageSession:
    def __init__(self, html, error=None):
        self.html = html
        self.error = error
        self.calls = []

    def get(self, url, **kwargs):
        self.calls.append((url, kwargs))
        if self.error:
            raise self.error
        return _FakeResp(self.html, url)


@pytest.mark.parametrize('html', [
    "<script>var v4ip='10.100.104.68';</script>",
    '<script>var v4ip="10.100.104.68";</script>',
    '<script>var v4ip = "10.100.104.68";</script>',
])
def test_detect_portal_wan_ip_extracts_v4ip(html):
    import nau_auth
    session = PortalPageSession(html)
    assert nau_auth.detect_portal_wan_ip(
        '10.255.252.12', session=session, source_ip='192.168.2.20') == '10.100.104.68'
    assert session.calls == [('http://10.255.252.12/', {'timeout': 5})]


@pytest.mark.parametrize('html', [
    "v4ip='192.168.2.20'",
    "ss5='172.16.1.2'",
    'wlanuserip="127.0.0.1"',
    "v4ip='999.1.2.3'",
    '<html>no address</html>',
])
def test_detect_portal_wan_ip_rejects_invalid_or_private(html):
    import nau_auth
    assert nau_auth.detect_portal_wan_ip(
        '10.255.252.12', session=PortalPageSession(html)) == ''


def test_detect_portal_wan_ip_swallows_request_errors():
    import nau_auth
    assert nau_auth.detect_portal_wan_ip(
        '10.255.252.12', session=PortalPageSession('', TimeoutError('timeout'))) == ''


class NatCasSession(FakeCasSession):
    """NAT 门户回显 WAN IP；CAS POST 可停在未落 eportal 的页面。"""

    def __init__(self, portal_html, post_final_url,
                 retry_final_url='http://10.255.252.12:801/eportal/portal/oauth/login?code=ok'):
        super().__init__(succeed_on_attempt=1)
        self.portal_url = 'http://10.255.252.12/'
        self.portal_html = portal_html
        self.post_final_url = post_final_url
        self.retry_final_url = retry_final_url
        self.ticketed = False
        self.retry_url = ''
        self.get_calls = []

    def get(self, url, **kw):
        self.get_calls.append((url, kw))
        if url == self.portal_url:
            return _FakeResp(self.portal_html, url)
        if self.ticketed:
            self.retry_url = url
            return _FakeResp('', self.retry_final_url)
        return super().get(url, **kw)

    def post(self, url, data=None, **kw):
        response = super().post(url, data=data, **kw)
        if 'CASTGC' in self.cookies.get_dict():
            self.ticketed = True
            return _FakeResp('ok', self.post_final_url)
        return response


def _state_from_login_url(login_url):
    service = parse_qs(urlsplit(login_url).query)['service'][0]
    state = parse_qs(urlsplit(service).query)['state'][0]
    return base64.b64decode(state).decode()


def test_nat_login_uses_wan_state_ip_but_binds_online_check_to_private_ip(monkeypatch):
    import nau_auth
    import nau_core
    _patch_auth_deps(monkeypatch)
    monkeypatch.setattr(nau_auth, '_local_ipv6_for',
                        lambda ip: '2001:db8::20', raising=False)
    online_calls = []

    def check_online(ip, *, source_ip=None, account=None):
        online_calls.append((ip, source_ip))
        return True, None, 'ok'

    monkeypatch.setattr(nau_core, 'is_online', check_online)
    fake = NatCasSession("v4ip='10.100.104.68'", 'https://cas.nau.edu.cn/authserver/login')
    cfg = nau_auth.AuthConfig(username='u', password='p')

    result = nau_auth.login(cfg, source_ip='192.168.2.20', session_factory=lambda: fake)

    assert result.ok is True
    state = _state_from_login_url(fake.post_urls[0])
    assert '|10.100.104.68||' in state
    assert '192.168.2.20' not in state
    assert '2001:db8::20' not in state
    assert result.detail['source_ip'] == '192.168.2.20'
    assert result.detail['state_ip'] == '10.100.104.68'
    assert result.detail['state_ipv6'] == ''
    assert online_calls == [('10.100.104.68', '192.168.2.20')]
    assert result.detail['landed_eportal'] is True
    assert len([url for url, kw in fake.get_calls
                if url == fake.retry_url and kw.get('allow_redirects') is True]) == 1


def test_castgc_retries_oauth_once_and_reports_final_url_when_still_offline(monkeypatch):
    import nau_auth
    _patch_auth_deps(monkeypatch)
    monkeypatch.setattr(nau_auth, '_local_ipv6_for', lambda ip: '', raising=False)
    monkeypatch.setattr(nau_auth, '_is_online', lambda *args, **kwargs: (False, 'offline'))
    final_url = 'http://10.255.252.12:801/eportal/portal/oauth/login?code=unconfirmed'
    fake = NatCasSession("v4ip='10.100.104.68'", 'https://cas.nau.edu.cn/authserver/login',
                         retry_final_url=final_url)
    cfg = nau_auth.AuthConfig(username='u', password='p')

    result = nau_auth.login(cfg, source_ip='192.168.2.20', session_factory=lambda: fake)

    assert result.ok is True
    assert result.detail['verified'] is False
    assert result.detail['final_url'] == final_url
    assert result.detail['landed_eportal'] is True
    assert final_url in result.detail['verify_reason']
    assert fake.retry_url == fake.post_urls[0]
    retry_calls = [kw for url, kw in fake.get_calls
                   if url == fake.retry_url and kw.get('allow_redirects') is True]
    assert retry_calls == [{'timeout': 15, 'allow_redirects': True}]


def test_nat_login_falls_back_to_private_state_when_wan_probe_fails(monkeypatch):
    import nau_auth
    _patch_auth_deps(monkeypatch)
    monkeypatch.setattr(nau_auth, '_local_ipv6_for', lambda ip: '', raising=False)
    monkeypatch.setattr(nau_auth, '_is_online', lambda *args, **kwargs: (False, 'offline'))
    fake = NatCasSession("v4ip='192.168.2.20'", 'http://10.255.252.12/3.htm')
    cfg = nau_auth.AuthConfig(username='u', password='p')

    result = nau_auth.login(cfg, source_ip='192.168.2.20', session_factory=lambda: fake)

    assert '|192.168.2.20||' in _state_from_login_url(fake.post_urls[0])
    assert result.detail['state_ip'] == '192.168.2.20'
    assert fake.retry_url == ''


# ---------------------------------------------------------------------------
# Session 生命周期、校内 DNS 回退与快速失败
# ---------------------------------------------------------------------------


class _CloseTrackingSession(FakeCasSession):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.close_calls = 0

    def close(self):
        self.close_calls += 1


def _patch_login_environment(monkeypatch):
    nau_auth = _patch_auth_deps(monkeypatch)
    monkeypatch.setattr(nau_auth, '_local_ipv6_for', lambda _ip: '', raising=False)
    monkeypatch.setattr(nau_auth, '_is_online', lambda *args, **kwargs: (True, 'ok'))
    return nau_auth


@pytest.mark.parametrize('mode', ['success', 'failure', 'exception'])
def test_login_always_closes_session(monkeypatch, mode):
    nau_auth = _patch_login_environment(monkeypatch)
    fake = _CloseTrackingSession(succeed_on_attempt=1 if mode == 'success' else 99)
    cfg = nau_auth.AuthConfig(username='u', password='p', max_captcha_retry=1)

    if mode == 'exception':
        def boom(*_args, **_kwargs):
            raise RuntimeError('unexpected login failure')
        monkeypatch.setattr(nau_auth, '_fetch_login_form', boom)

    result = nau_auth.login(cfg, source_ip='10.0.0.9', session_factory=lambda: fake)

    assert fake.close_calls == 1
    assert result.ok is (mode == 'success')


def test_campus_dns_fallback_only_rewrites_cas_host(monkeypatch):
    import socket
    import nau_auth
    import nau_core

    original = socket.getaddrinfo
    resolved = []

    def system_lookup(host, *_args):
        if host == 'cas.nau.edu.cn':
            raise socket.gaierror(-2, 'system DNS failed')
        if host == 'other.nau.edu.cn':
            raise socket.gaierror(-2, 'other host must not use campus fallback')
        return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, '', ('127.0.0.1', 80))]

    def campus_lookup(host, *, source_ip=None):
        resolved.append((host, source_ip))
        return ['10.200.3.4', '10.200.3.5']

    monkeypatch.setattr(socket, 'getaddrinfo', system_lookup)
    monkeypatch.setattr(nau_core, 'resolve_host_via_dns', campus_lookup)

    with nau_auth._campus_dns_fallback('CAS.NAU.EDU.CN', source_ip='10.200.3.8'):
        rows = socket.getaddrinfo('cas.nau.edu.cn', 443, socket.AF_INET, socket.SOCK_STREAM)
        assert rows == [
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, '', ('10.200.3.4', 443)),
            (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, '', ('10.200.3.5', 443)),
        ]
        assert socket.getaddrinfo('example.test', 80)[0][4] == ('127.0.0.1', 80)
        with pytest.raises(socket.gaierror):
            socket.getaddrinfo('other.nau.edu.cn', 443)

    assert resolved == [('cas.nau.edu.cn', '10.200.3.8')]
    assert socket.getaddrinfo is system_lookup


@pytest.mark.parametrize('port,expected', [
    (None, 0), ('', 0), (443, 443), ('443', 443), (b'443', 443),
    ('https', 443), (b'https', 443), ('http', 80), (b'http', 80),
])
def test_campus_dns_fallback_normalizes_service_port(monkeypatch, port, expected):
    import socket
    import nau_auth
    import nau_core

    def system_lookup(*_args):
        raise socket.gaierror(-2, 'system DNS failed')

    monkeypatch.setattr(socket, 'getaddrinfo', system_lookup)
    monkeypatch.setattr(nau_core, 'resolve_host_via_dns',
                        lambda *_a, **_kw: ['10.200.3.4'])
    with nau_auth._campus_dns_fallback('cas.nau.edu.cn'):
        rows = socket.getaddrinfo('cas.nau.edu.cn', port)
    assert rows[0][4] == ('10.200.3.4', expected)


def test_auth_nat_verification_passes_username(monkeypatch):
    import nau_auth
    import nau_core
    seen = []

    def fake_online(ip, **kwargs):
        seen.append((ip, kwargs))
        return True, {}, "ok"

    monkeypatch.setattr(nau_core, "is_online", fake_online)
    assert nau_auth._is_online(
        "10.100.104.68", "10.255.252.12", source_ip="192.168.2.20",
        account="20261225") == (True, "ok")
    assert seen[0][1]["account"] == "20261225"
    assert seen[0][1]["source_ip"] == "192.168.2.20"


def test_campus_dns_fallback_rejects_ipv6_and_unknown_service(monkeypatch):
    import socket
    import nau_auth
    import nau_core

    original_error = socket.gaierror(-2, 'system DNS failed')

    def system_lookup(*_args):
        raise original_error

    monkeypatch.setattr(socket, 'getaddrinfo', system_lookup)
    monkeypatch.setattr(nau_core, 'resolve_host_via_dns',
                        lambda *_a, **_kw: pytest.fail('不得回退非 IPv4 请求'))
    with nau_auth._campus_dns_fallback('cas.nau.edu.cn'):
        with pytest.raises(socket.gaierror) as caught:
            socket.getaddrinfo('cas.nau.edu.cn', 443, socket.AF_INET6)
        assert caught.value is original_error

    monkeypatch.setattr(nau_core, 'resolve_host_via_dns',
                        lambda *_a, **_kw: ['10.200.3.4'])
    monkeypatch.setattr(socket, 'getservbyname',
                        lambda *_a: (_ for _ in ()).throw(OSError('unknown service')))
    with nau_auth._campus_dns_fallback('cas.nau.edu.cn'):
        with pytest.raises(socket.gaierror) as caught:
            socket.getaddrinfo('cas.nau.edu.cn', 'not-a-service')
        assert caught.value is original_error

    with nau_auth._campus_dns_fallback('cas.nau.edu.cn'):
        with pytest.raises(socket.gaierror) as caught:
            socket.getaddrinfo('cas.nau.edu.cn', b'\xff')
        assert caught.value is original_error


def test_injected_session_factory_bypasses_global_dns_patch(monkeypatch):
    nau_auth = _patch_login_environment(monkeypatch)
    monkeypatch.setattr(nau_auth, '_campus_dns_fallback',
                        lambda *_a, **_kw: pytest.fail('单测会话不得修改全局 DNS'))
    fake = _CloseTrackingSession(succeed_on_attempt=1)
    result = nau_auth.login(
        nau_auth.AuthConfig(username='u', password='p'),
        source_ip='10.0.0.9', session_factory=lambda: fake)
    assert result.ok is True
    assert fake.close_calls == 1


class _OfflineCasSession:
    def __init__(self):
        self.cookies = _FakeCookies()
        self.close_calls = 0
        self.get_calls = 0

    def get(self, *_args, **_kwargs):
        self.get_calls += 1
        raise TimeoutError('CAS unreachable')

    def post(self, *_args, **_kwargs):
        raise AssertionError('离线路径不得执行 POST')

    def close(self):
        self.close_calls += 1


def test_transport_failures_stop_after_one_loop_attempt(monkeypatch):
    nau_auth = _patch_login_environment(monkeypatch)
    fake = _OfflineCasSession()
    cfg = nau_auth.AuthConfig(username='u', password='p', max_captcha_retry=15)

    result = nau_auth.login(cfg, source_ip='10.0.0.9', session_factory=lambda: fake)

    assert result.ok is False
    assert len(result.detail['attempts']) == 1
    assert result.detail['error_kind'] == 'transport'
    assert fake.get_calls == 2  # 首轮探测 + 循环内第一次重试
    assert fake.close_calls == 1


def test_captcha_then_post_transport_errors_fail_fast(monkeypatch):
    nau_auth = _patch_login_environment(monkeypatch)

    class CaptchaThenPostTimeout(FakeCasSession):
        def __init__(self):
            super().__init__(succeed_on_attempt=1)
            self.captcha_calls = 0

        def get(self, url, **kwargs):
            if 'getCaptcha' in url:
                self.captcha_calls += 1
                if self.captcha_calls == 1:
                    raise TimeoutError('captcha timeout')
            return super().get(url, **kwargs)

        def post(self, url, data=None, **kwargs):
            raise TimeoutError('post timeout')

    fake = CaptchaThenPostTimeout()
    result = nau_auth.login(
        nau_auth.AuthConfig(username='u', password='p', max_captcha_retry=5),
        source_ip='10.0.0.9', session_factory=lambda: fake)
    assert result.ok is False
    assert result.detail['error_kind'] == 'transport'
    assert len(result.detail['attempts']) == 2
    assert fake.captcha_calls == 2


class _RejectedCasSession(FakeCasSession):
    def __init__(self, error_text):
        super().__init__(succeed_on_attempt=99)
        self.error_text = error_text

    def post(self, url, data=None, **kwargs):
        self.posts.append(dict(data or {}))
        self.post_urls.append(url)
        return _FakeResp('<div id="msgContent">%s</div>' % self.error_text, url)


@pytest.mark.parametrize('error_text', ['密码错误', '用户名或密码不正确', '账号已锁定', '账号被冻结'])
def test_fatal_auth_rejection_stops_immediately(monkeypatch, error_text):
    nau_auth = _patch_login_environment(monkeypatch)
    fake = _RejectedCasSession(error_text)
    cfg = nau_auth.AuthConfig(username='u', password='p', max_captcha_retry=15)

    result = nau_auth.login(cfg, source_ip='10.0.0.9', session_factory=lambda: fake)

    assert result.ok is False
    assert len(fake.posts) == 1
    assert result.detail['error_kind'] == 'auth_rejected'


def test_captcha_error_still_uses_configured_retry_limit(monkeypatch):
    nau_auth = _patch_login_environment(monkeypatch)
    fake = _RejectedCasSession('验证码错误')
    cfg = nau_auth.AuthConfig(username='u', password='p', max_captcha_retry=3)

    result = nau_auth.login(cfg, source_ip='10.0.0.9', session_factory=lambda: fake)

    assert result.ok is False
    assert len(fake.posts) == 3
    assert result.detail.get('error_kind') is None
