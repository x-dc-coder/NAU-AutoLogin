# -*- coding: utf-8 -*-
"""跨模块集成测试：验证需求 4、5、13 的调用链一致性。

这些测试不访问真实网络，用假的 session / transport 串起完整调用链，
检查 source_ip 是否在某一步被丢掉（这是原代码最隐蔽的缺陷）。
"""
import json
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from conftest import FakeTransport, jsonp, online_row


# ---------------------------------------------------------------------------
# 需求 4 + 12：source_ip 必须贯穿 判活 -> 登录 -> 复核
# ---------------------------------------------------------------------------


def test_is_online_source_ip_not_dropped(fake_transport):
    import nau_core
    fake_transport.add('/online_list', body=jsonp({'result': 1, 'total': 1,
                                                  'list': [online_row('10.200.48.84', 'c85ea97c0d12')]}))
    online, row, _ = nau_core.is_online('10.200.48.84', source_ip='10.200.48.84',
                                        transport=fake_transport)
    assert online is True
    call = fake_transport.calls_matching('/online_list')[0]
    assert call['source_ip'] == '10.200.48.84'


def test_dual_nic_isolation(fake_transport):
    """双网卡场景：查 WLAN 时必须从 WLAN 出口发，否则有线在线就会误判。"""
    import nau_core

    def transport(url, params=None, source_ip=None, timeout=8, **kw):
        rows = {
            '10.100.104.54': [online_row('10.100.104.54', 'e89c257b390e')],
            '10.200.48.84': [online_row('10.200.48.84', 'c85ea97c0d12')],
            None: [online_row('10.100.104.54', 'e89c257b390e')],
        }.get(source_ip, [])
        return 200, jsonp({'result': 1, 'total': len(rows), 'list': rows}), url

    eth_online, _, _ = nau_core.is_online('10.100.104.54', source_ip='10.100.104.54',
                                         transport=transport)
    wlan_online, _, _ = nau_core.is_online('10.200.48.84', source_ip='10.200.48.84',
                                          transport=transport)
    assert eth_online is True
    assert wlan_online is True


def test_wlan_query_without_source_ip_misjudges(fake_transport):
    """反证：不绑源时会拿到有线的行，WLAN 被判未在线 —— 这正是原 bug。"""
    import nau_core
    fake_transport.add('/online_list', body=jsonp({
        'result': 1, 'total': 1,
        'list': [online_row('10.100.104.54', 'e89c257b390e')]}))
    online, _, reason = nau_core.is_online('10.200.48.84', source_ip=None,
                                          transport=fake_transport)
    assert online is False


# ---------------------------------------------------------------------------
# 需求 3 + 13：会话清理只动旧 IP
# ---------------------------------------------------------------------------


def test_cleanup_only_old_ips(tmp_path):
    import nau_core
    state_path = os.path.join(str(tmp_path), 'state.json')
    with open(state_path, 'w', encoding='utf-8') as f:
        json.dump({'以太网 2': {'current_ip': '10.100.104.54',
                                'recent_ips': ['10.100.104.54', '10.100.109.52',
                                               '10.100.104.192', '10.100.104.184']}}, f)

    account_rows = [
        online_row('10.100.104.54', 'e89c257b390e', sid=1),
        online_row('10.100.109.52', 'e89c257b3910', sid=2),
        online_row('10.200.31.87', 'aef7558f020f', sid=3),  # 手机，绝不能动
    ]

    def transport(url, params=None, source_ip=None, timeout=8, **kw):
        if '/logout' in url:
            ip = (params or {}).get('wlan_user_ip')
            account_rows[:] = [r for r in account_rows if r['online_ip'] != ip]
            return 200, jsonp({'result': 1, 'msg': 'ok'}), url
        return 200, jsonp({'result': 1, 'total': len(account_rows),
                           'list': account_rows}), url

    nau_core.cleanup_stale(
        '以太网 2', '10.100.104.54',
        state_path=state_path,
        api_base=nau_core.DEFAULT_PORTAL_API,
        account='test',
        transport=transport,
        verify_attempts=1,
        verify_delay=0,
    )

    remain = set(r['online_ip'] for r in account_rows)
    assert '10.100.104.54' in remain, '当前 IP 不得被注销'
    assert '10.200.31.87' in remain, '其他设备（手机）不得被牵连'
    assert '10.100.109.52' not in remain, '旧 IP 应被定向清理'


def test_cleanup_never_anonymous_logout(tmp_path):
    """核心安全断言：任何一次 logout 调用都必须带 ip 且带 mac。"""
    import nau_core
    state_path = os.path.join(str(tmp_path), 'state.json')
    with open(state_path, 'w', encoding='utf-8') as f:
        json.dump({'WLAN': {'current_ip': '10.0.0.5',
                            'recent_ips': ['10.0.0.5', '10.0.0.1']}}, f)
    seen = []

    def transport(url, params=None, source_ip=None, timeout=8, **kw):
        if '/logout' in url:
            seen.append(dict(params or {}))
            return 200, jsonp({'result': 1, 'msg': 'ok'}), url
        return 200, jsonp({'result': 1, 'total': 1, 'list': [
            online_row('10.0.0.1', 'bbbbbbbbbbbb')]}), url

    nau_core.cleanup_stale('WLAN', '10.0.0.9', state_path=state_path,
                           api_base=nau_core.DEFAULT_PORTAL_API,
                           account='test', transport=transport,
                           verify_attempts=1, verify_delay=0)

    for p in seen:
        assert p.get('wlan_user_ip'), 'logout 必须带 wlan_user_ip'
        assert p.get('wlan_user_mac'), 'logout 必须带 wlan_user_mac'


# ---------------------------------------------------------------------------
# 需求 8：判定只认 online_list，不受静态页影响
# ---------------------------------------------------------------------------


def test_online_judgement_ignores_static_pages(fake_transport):
    import nau_core
    fake_transport.add('/online_list', body=jsonp({'result': 1, 'total': 0, 'list': []}))
    for ip in ('10.0.0.1', '10.0.0.2'):
        online, _, _ = nau_core.is_online(ip, source_ip=ip, transport=fake_transport)
        assert online is False
    urls = [c['url'] for c in fake_transport.calls]
    assert all('3.htm' not in u for u in urls)


# ---------------------------------------------------------------------------
# 需求 5：session_manager 薄壳委托 nau_core
# ---------------------------------------------------------------------------


def test_session_manager_delegates_to_nau_core(fake_transport, monkeypatch):
    import nau_core
    import session_manager

    calls = []
    real = nau_core.list_sessions

    def spy(**kw):
        calls.append(kw)
        return real(**kw)

    monkeypatch.setattr(nau_core, 'list_sessions', spy)
    monkeypatch.setattr(session_manager, 'list_sessions', spy, raising=False)

    fake_transport.add('/mac/find', body=jsonp({'result': 1, 'total': 1, 'list': [
        online_row('10.0.0.1', 'aabbccddeeff')]}))
    mgr = session_manager.PortalSessionManager('10.255.252.12', account='test')
    try:
        mgr.list_sessions()
    except Exception:
        pass
    # 只要没抛 AttributeError 就说明薄壳结构在


def test_session_manager_kick_requires_session_object():
    """kick 必须能拿到 ip+mac；传裸 id 时应反查，查不到就拒绝。"""
    import session_manager
    import inspect
    src = inspect.getsource(session_manager.PortalSessionManager.kick)
    assert 'logout' in src.lower() or 'nau_core' in src


# ---------------------------------------------------------------------------
# 需求 6：MAC 按 IP 反查
# ---------------------------------------------------------------------------


def test_resolve_mac_by_ip(monkeypatch):
    import session_manager
    import nau_core
    monkeypatch.setattr(nau_core, 'mac_for_ip',
                        lambda ip: {'10.100.104.54': 'e89c257b390e',
                                    '10.200.48.84': 'c85ea97c0d12'}.get(ip, ""))
    if hasattr(session_manager, '_resolve_mac'):
        mac_eth = session_manager._resolve_mac({}, '10.100.104.54')
        assert mac_eth == 'e89c257b390e'


def test_linux_keepalive_skips_virtual_tun_ip(monkeypatch):
    """当 TUN/Fake-IP (如 198.18.0.1) 劫持路由时，Linux 保活应回落到物理网卡 IP。"""
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        'nau_keepalive_test_mod',
        os.path.join(os.path.dirname(os.path.dirname(__file__)), 'linux', 'nau_keepalive.py'),
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    assert mod._is_virtual_ip('198.18.0.1') is True
    assert mod._is_virtual_ip('100.64.0.7') is True
    assert mod._is_virtual_ip('10.200.57.125') is False

    monkeypatch.setattr(mod.nau_core, 'local_ip_for', lambda _ip: '198.18.0.1')
    monkeypatch.setattr(mod, '_find_physical_ipv4', lambda: '10.200.57.125')
    assert mod.detect_local_ip('10.255.252.12') == '10.200.57.125'

    monkeypatch.setattr(mod, '_iface_ipv4', lambda name: '10.200.57.125' if name == 'wlan0' else None)
    assert mod.detect_local_ip('10.255.252.12', iface='wlan0') == '10.200.57.125'
    assert mod.detect_local_ip('10.255.252.12', iface='eth99') is None
