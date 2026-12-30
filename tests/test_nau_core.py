# -*- coding: utf-8 -*-
"""nau_core 单元测试：只测契约行为，不触网。

覆盖规范第七节 1-7、11、12 项。
"""
import json
import os
import socket
import struct
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from conftest import FakeTransport, jsonp, online_row


# ---------------------------------------------------------------------------
# 1. parse_jsonp
# ---------------------------------------------------------------------------


def test_parse_jsonp_standard():
    import nau_core
    body = jsonp({'result': 1, 'total': 1, 'list': []})
    data = nau_core.parse_jsonp(body)
    assert data['result'] == 1
    assert data['list'] == []


def test_parse_jsonp_plain_json():
    import nau_core
    data = nau_core.parse_jsonp('{"result": 1}')
    assert data['result'] == 1


def test_parse_jsonp_empty_raises():
    import nau_core
    with pytest.raises(nau_core.TransportError):
        nau_core.parse_jsonp('')


def test_parse_jsonp_garbage_raises():
    import nau_core
    with pytest.raises(nau_core.TransportError):
        nau_core.parse_jsonp('<html>not json</html>')


# ---------------------------------------------------------------------------
# 2. logout 参数守卫（需求 3 核心）
# ---------------------------------------------------------------------------


def test_logout_requires_ip(fake_transport):
    import nau_core
    with pytest.raises(ValueError):
        nau_core.logout('', 'aabbccddeeff', transport=fake_transport)
    assert fake_transport.call_count == 0


def test_logout_requires_mac(fake_transport):
    import nau_core
    with pytest.raises(ValueError):
        nau_core.logout('10.0.0.1', '', transport=fake_transport)
    assert fake_transport.call_count == 0


def test_logout_requires_both_none(fake_transport):
    import nau_core
    with pytest.raises(ValueError):
        nau_core.logout(None, None, transport=fake_transport)
    assert fake_transport.call_count == 0


def test_logout_sends_ip_and_mac(fake_transport):
    import nau_core
    fake_transport.add('/logout', body=jsonp({'result': 1, 'msg': 'ok'}))
    fake_transport.add('/mac/find', body=jsonp({'result': 1, 'total': 0, 'list': []}))
    ok, msg = nau_core.logout('10.0.0.9', 'AABBCCDDEEFF', transport=fake_transport, verify=True,
                             verify_attempts=1)
    logout_calls = fake_transport.calls_matching('/logout')
    assert len(logout_calls) == 1
    params = logout_calls[0]['params']
    assert params.get('wlan_user_ip') == '10.0.0.9'
    assert params.get('wlan_user_mac', '').lower() == 'aabbccddeeff'


# ---------------------------------------------------------------------------
# 3. logout 复核（F5：服务端返回值不可信）
# ---------------------------------------------------------------------------


def test_logout_verify_detects_survivor(fake_transport):
    import nau_core
    fake_transport.add('/logout', body=jsonp({'result': 1, 'msg': 'Radius注销成功！'}))
    fake_transport.add('/mac/find', body=jsonp({'result': 1, 'total': 1,
                                               'list': [online_row('10.0.0.9', 'aabbccddeeff')]}))
    ok, msg = nau_core.logout('10.0.0.9', 'aabbccddeeff', transport=fake_transport, verify=True,
                              verify_attempts=1)
    assert ok is False


def test_logout_verify_passes_when_gone(fake_transport):
    import nau_core
    fake_transport.add('/logout', body=jsonp({'result': 1, 'msg': 'ok'}))
    fake_transport.add('/mac/find', body=jsonp({'result': 1, 'total': 0, 'list': []}))
    ok, msg = nau_core.logout('10.0.0.9', 'aabbccddeeff', transport=fake_transport, verify=True,
                              verify_attempts=1)
    assert ok is True


# ---------------------------------------------------------------------------
# 4. 定向注销：只动目标
# ---------------------------------------------------------------------------


def test_logout_targets_only_requested_session():
    import nau_core
    rows = [
        online_row('10.0.0.9', 'aabbccddeeff', sid=1),
        online_row('10.0.0.10', '112233445566', sid=2),
        online_row('10.0.0.11', '778899aabbcc', sid=3),
    ]
    state = {'rows': list(rows)}

    def transport(url, params=None, source_ip=None, timeout=8, **kw):
        if '/logout' in url:
            tgt_ip = (params or {}).get('wlan_user_ip')
            tgt_mac = ((params or {}).get('wlan_user_mac') or '').lower()
            if tgt_ip and tgt_mac:
                state['rows'] = [r for r in state['rows']
                                 if not (r['online_ip'] == tgt_ip
                                         and r['online_mac'].lower() == tgt_mac)]
            else:
                state['rows'] = []
            return 200, jsonp({'result': 1, 'msg': 'ok'}), url
        return 200, jsonp({'result': 1, 'total': len(state['rows']),
                           'list': state['rows']}), url

    ok, _ = nau_core.logout('10.0.0.9', 'aabbccddeeff', transport=transport,
                    verify_attempts=1)
    assert ok is True
    remain = set(r['online_ip'] for r in state['rows'])
    assert remain == {'10.0.0.10', '10.0.0.11'}


# ---------------------------------------------------------------------------
# 5. is_online（需求 8）
# ---------------------------------------------------------------------------


def test_is_online_true_when_row_present(fake_transport):
    import nau_core
    fake_transport.add('/online_list', body=jsonp({'result': 1, 'total': 1,
                                                  'list': [online_row('10.0.0.9', 'aabbccddeeff')]}))
    online, row, reason = nau_core.is_online('10.0.0.9', transport=fake_transport)
    assert online is True
    assert row['online_ip'] == '10.0.0.9'


def test_is_online_false_when_row_absent(fake_transport):
    import nau_core
    fake_transport.add('/online_list', body=jsonp({'result': 1, 'total': 1,
                                                  'list': [online_row('10.9.9.9', 'ffffeeee')]}))
    online, row, reason = nau_core.is_online('10.0.0.9', transport=fake_transport)
    assert online is False
    assert row is None


def test_is_online_propagates_transport_error(fake_transport):
    import nau_core
    fake_transport.add('/online_list', body='<html>portal error</html>')
    with pytest.raises(nau_core.TransportError):
        nau_core.is_online('10.0.0.9', transport=fake_transport)


def test_is_online_passes_source_ip(fake_transport):
    import nau_core
    fake_transport.add('/online_list', body=jsonp({'result': 1, 'total': 1,
                                                  'list': [online_row('10.0.0.9', 'aabbccddeeff')]}))
    nau_core.is_online('10.0.0.9', source_ip='10.0.0.9', transport=fake_transport)
    calls = fake_transport.calls_matching('/online_list')
    assert len(calls) == 1
    assert calls[0]['source_ip'] == '10.0.0.9'


def test_is_online_static_marker_not_used(fake_transport):
    import nau_core
    fake_transport.add('/online_list', body=jsonp({'result': 1, 'total': 0, 'list': []}))
    online, _, _ = nau_core.is_online('10.0.0.9', transport=fake_transport)
    assert online is False
    for c in fake_transport.calls:
        assert '3.htm' not in c['url']
        assert '1.htm' not in c['url']


@pytest.mark.parametrize("target", ["192.168.2.10", "192.168.2.20", "172.16.3.4"])
def test_is_online_nat_private_target_accepts_wan_row(fake_transport, target):
    import nau_core
    wan_row = online_row("10.100.104.68", "aabbccddeeff")
    wan_row["user_account"] = "20261225"
    fake_transport.add("/online_list", body=jsonp({
        "result": 1, "total": 1, "list": [wan_row]}))

    online, row, reason = nau_core.is_online(
        target, transport=fake_transport, account="20261225")

    assert online is True
    assert row["online_ip"] == "10.100.104.68"
    assert "NAT 出口在线" in reason
    assert "10.100.104.68" in reason and target in reason
    assert fake_transport.calls_matching("/online_list")[0]["source_ip"] == target


def test_is_online_nat_total_without_rows_means_offline(fake_transport):
    import nau_core
    fake_transport.add("/online_list", body=jsonp({
        "result": 1, "total": 1, "list": []}))
    online, row, reason = nau_core.is_online(
        "192.168.2.20", transport=fake_transport, account="20261225")
    assert online is False
    assert row is None
    assert "NAT" in reason


@pytest.mark.parametrize("kwargs", [
    {},
    {"account": "other-user"},
    {"account": "20261225", "expected_wan_ip": "10.100.104.99"},
    {"account": "20261225", "expected_wan_ip": "not-an-ip"},
])
def test_is_online_nat_rejects_unproven_rows(fake_transport, kwargs):
    import nau_core
    row = online_row("10.100.104.68", "aabbccddeeff")
    row["user_account"] = "20261225"
    fake_transport.add("/online_list", body=jsonp({
        "result": 1, "total": 1, "list": [row]}))
    online, matched, reason = nau_core.is_online(
        "192.168.2.20", transport=fake_transport, **kwargs)
    assert online is False
    assert matched is None
    assert "NAT" in reason


@pytest.mark.parametrize("online_ip,user_account", [
    ("10.100.104.68", " 20261225 "),
    ("10.100.104.68", "20261225"),
])
def test_is_online_nat_accepts_matching_account_and_wan(fake_transport, online_ip, user_account):
    import nau_core
    row = online_row(online_ip, "aabbccddeeff")
    row["user_account"] = user_account
    fake_transport.add("/online_list", body=jsonp({
        "result": 1, "total": 2, "list": [row]}))
    online, matched, reason = nau_core.is_online(
        "192.168.2.20", transport=fake_transport, account="20261225",
        expected_wan_ip="10.100.104.68")
    assert online is True
    assert matched == row
    assert "NAT 出口在线" in reason


@pytest.mark.parametrize("bad_ip", ["", "not-an-ip"])
def test_is_online_nat_rejects_invalid_online_ip(fake_transport, bad_ip):
    import nau_core
    row = online_row(bad_ip, "aabbccddeeff")
    row["user_account"] = "20261225"
    fake_transport.add("/online_list", body=jsonp({
        "result": 1, "total": 1, "list": [row]}))
    assert nau_core.is_online("192.168.2.20", transport=fake_transport,
                              account="20261225")[0] is False


def test_is_online_nat_distinguishes_missing_account_and_mismatch_reason(fake_transport):
    import nau_core
    row_missing = online_row("10.100.104.68", "aabbccddeeff")
    row_missing.pop("user_account", None)
    fake_transport.add("/online_list", body=jsonp({
        "result": 1, "total": 1, "list": [row_missing]}))
    ok1, _r1, reason1 = nau_core.is_online(
        "192.168.2.20", transport=fake_transport, account="20261225")
    assert ok1 is False
    assert "缺少 user_account" in reason1

    t2 = fake_transport.__class__()
    row_other = online_row("10.100.104.68", "aabbccddeeff")
    row_other["user_account"] = "other-user"
    t2.add("/online_list", body=jsonp({
        "result": 1, "total": 1, "list": [row_other]}))
    ok2, _r2, reason2 = nau_core.is_online(
        "192.168.2.20", transport=t2, account="20261225")
    assert ok2 is False
    assert "账号不匹配" in reason2


def test_is_online_direct_campus_target_still_requires_exact_ip(fake_transport):
    import nau_core
    fake_transport.add("/online_list", body=jsonp({
        "result": 1, "total": 1,
        "list": [online_row("10.100.104.68", "aabbccddeeff")]}))
    online, row, reason = nau_core.is_online("10.200.3.4", transport=fake_transport)
    assert online is False
    assert row is None
    assert "不含目标" in reason


@pytest.mark.parametrize("value,expected", [
    ("192.168.2.20", True), ("172.31.255.254", True),
    ("10.200.3.4", False), ("127.0.0.1", False), ("bad", False), ("", False),
])
def test_is_nat_private_ip_boundaries(value, expected):
    import nau_core
    assert nau_core._is_nat_private_ip(value) is expected


# ---------------------------------------------------------------------------
# 6. mac_for_ip（需求 6）
# ---------------------------------------------------------------------------


def test_mac_for_ip_returns_hex_or_empty():
    import nau_core
    mac = nau_core.mac_for_ip('10.255.255.254')
    assert mac == '' or (len(mac) == 12 and all(c in '0123456789abcdef' for c in mac))


@pytest.mark.no_nic_stub
def test_mac_for_ip_never_uses_uuid_getnode(monkeypatch):
    import nau_core
    import uuid
    def boom():
        raise AssertionError('mac_for_ip 不得调用 uuid.getnode()')
    monkeypatch.setattr(uuid, 'getnode', boom)
    nau_core.mac_for_ip('10.255.255.254')


# ---------------------------------------------------------------------------
# 7. local_ipv6_for（需求 7）
# ---------------------------------------------------------------------------


def test_local_ipv6_returns_string():
    import nau_core
    v6 = nau_core.local_ipv6_for('10.255.252.12')
    assert isinstance(v6, str)


def test_local_ipv6_never_raises():
    import nau_core
    assert isinstance(nau_core.local_ipv6_for('192.0.2.1'), str)


# ---------------------------------------------------------------------------
# 11. cleanup_stale（需求 13）
# ---------------------------------------------------------------------------


def test_cleanup_never_logs_out_current_ip(tmp_path, fake_transport):
    import nau_core
    state_path = os.path.join(str(tmp_path), 'state.json')
    with open(state_path, 'w', encoding='utf-8') as f:
        json.dump({'WLAN': {'current_ip': '10.0.0.5',
                            'recent_ips': ['10.0.0.5', '10.0.0.1'],
                            'updated': '2026-01-01 00:00:00'}}, f)
    fake_transport.add('/mac/find', body=jsonp({'result': 1, 'total': 2, 'list': [
        online_row('10.0.0.5', 'aaaaaaaaaaaa', sid=5),
        online_row('10.0.0.1', 'bbbbbbbbbbbb', sid=1),
    ]}))
    fake_transport.add('/logout', body=jsonp({'result': 1, 'msg': 'ok'}))
    logged = []
    nau_core.cleanup_stale(
        'WLAN', '10.0.0.9',
        state_path=state_path,
        api_base=nau_core.DEFAULT_PORTAL_API,
        account='test',
        transport=fake_transport,
        logger=lambda lvl, m: logged.append(m),
        verify_attempts=1,
        verify_delay=0,
    )
    for c in fake_transport.calls_matching('/logout'):
        assert c['params'].get('wlan_user_ip') != '10.0.0.9'


def test_cleanup_noop_when_ip_unchanged(tmp_path, fake_transport):
    import nau_core
    state_path = os.path.join(str(tmp_path), 'state.json')
    with open(state_path, 'w', encoding='utf-8') as f:
        json.dump({'WLAN': {'current_ip': '10.0.0.5',
                            'recent_ips': ['10.0.0.5']}}, f)
    nau_core.cleanup_stale(
        'WLAN', '10.0.0.5',
        state_path=state_path,
        api_base=nau_core.DEFAULT_PORTAL_API,
        account='test',
        transport=fake_transport,
    )
    assert fake_transport.call_count == 0


def test_cleanup_skips_unknown_ip(tmp_path, fake_transport):
    import nau_core
    state_path = os.path.join(str(tmp_path), 'state.json')
    with open(state_path, 'w', encoding='utf-8') as f:
        json.dump({'WLAN': {'current_ip': '10.0.0.5',
                            'recent_ips': ['10.0.0.5', '10.0.0.99']}}, f)
    fake_transport.add('/mac/find', body=jsonp({'result': 1, 'total': 1, 'list': [
        online_row('10.0.0.5', 'aaaaaaaaaaaa', sid=5),
    ]}))
    nau_core.cleanup_stale(
        'WLAN', '10.0.0.8',
        state_path=state_path,
        api_base=nau_core.DEFAULT_PORTAL_API,
        account='test',
        transport=fake_transport,
    )
    assert fake_transport.calls_matching('/logout') == []


def test_cleanup_disabled_makes_no_calls(tmp_path, fake_transport):
    import nau_core
    state_path = os.path.join(str(tmp_path), 'state.json')
    nau_core.cleanup_stale(
        'WLAN', '10.0.0.5',
        state_path=state_path,
        api_base=nau_core.DEFAULT_PORTAL_API,
        account='test',
        enabled=False,
        transport=fake_transport,
    )
    assert fake_transport.call_count == 0

def test_logout_verify_uses_account_when_given(fake_transport):
    """复核必须用账号级列表。

    复审缺陷（已修）：user_account 为空时 mac/find 退化为按来源 IP 反查，
    目标是另一块网卡时永远看不到目标行，会误报"已注销成功"。
    """
    import nau_core

    fake_transport.add('/logout', body=jsonp({'result': 1, 'msg': 'ok'}))
    fake_transport.add('/mac/find', body=jsonp({'result': 1, 'total': 1,
                                               'list': [online_row('10.0.0.9', 'aabbccddeeff')]}))

    ok, msg = nau_core.logout('10.0.0.9', 'aabbccddeeff', transport=fake_transport,
                              verify=True, account='MP2609026')

    assert ok is False, '会话仍在时必须判失败'
    find_calls = fake_transport.calls_matching('/mac/find')
    assert find_calls, '复核必须查一次账号列表'
    assert find_calls[0]['params'].get('user_account') == 'MP2609026', \
        '复核必须带 account，否则会按来源 IP 误判'


def test_cleanup_passes_account_to_verify(tmp_path, fake_transport):
    """cleanup_stale 注销旧 IP 时，复核也要带 account。"""
    import nau_core

    state_path = os.path.join(str(tmp_path), 'state.json')
    with open(state_path, 'w', encoding='utf-8') as f:
        json.dump({'WLAN': {'current_ip': '10.0.0.5',
                            'recent_ips': ['10.0.0.5', '10.0.0.1']}}, f)

    fake_transport.add('/mac/find', body=jsonp({'result': 1, 'total': 1, 'list': [
        online_row('10.0.0.1', 'bbbbbbbbbbbb')]}))
    fake_transport.add('/logout', body=jsonp({'result': 1, 'msg': 'ok'}))

    nau_core.cleanup_stale('WLAN', '10.0.0.9', state_path=state_path,
                           api_base=nau_core.DEFAULT_PORTAL_API,
                           account='MP2609026', transport=fake_transport,
        verify_attempts=1, verify_delay=0)

    for c in fake_transport.calls_matching('/mac/find'):
        assert c['params'].get('user_account') == 'MP2609026'

@pytest.mark.no_nic_stub
def test_local_ipv6_never_returns_other_nic_address(monkeypatch):
    """回归：不得把别的网卡（如 Tailscale）的 IPv6 当成 eportal 的 IPv6。

    2026-12 实测：WLAN 网卡没有 IPv6，但旧实现有一条"任取一块网卡的全局 IPv6"
    兜底，把 Tailscale 的 fd7a:115c:a1e0::2 报给了 eportal。跨网卡地址比留空更糟：
    eportal 会拿它去 Radius 取授权码，导致认证失败或串号。
    """
    import nau_core

    # 模拟 Windows 分支：目标 IPv4 所属网卡没有 IPv6，但机器上别的网卡有
    monkeypatch.setattr(nau_core.sys, 'platform', 'win32')
    monkeypatch.setattr(nau_core, 'local_ip_for', lambda portal_ip: '10.200.48.84')
    monkeypatch.setattr(nau_core, '_run_powershell', lambda script, timeout=6: '')

    result = nau_core.local_ipv6_for('10.255.252.12')
    assert result == '', '同网卡无 IPv6 时必须返回空串，不得跨网卡兜底'


@pytest.mark.no_nic_stub
def test_local_ipv6_filters_virtual_adapters(monkeypatch):
    """即使同网卡名叫 Tailscale/vEthernet，也不得采纳其 IPv6。"""
    import nau_core

    monkeypatch.setattr(nau_core.sys, 'platform', 'win32')
    monkeypatch.setattr(nau_core, 'local_ip_for', lambda portal_ip: '100.64.0.2')
    monkeypatch.setattr(nau_core, '_run_powershell',
                        lambda script, timeout=6: 'Tailscale|fd7a:115c:a1e0::2')

    assert nau_core.local_ipv6_for('10.255.252.12') == '', \
        '虚拟网卡的 IPv6 不得作为出口 IPv6 上报'


@pytest.mark.no_nic_stub
def test_local_ipv6_accepts_real_campus_address(monkeypatch):
    """真正同网卡的校园网 IPv6 必须正常返回。"""
    import nau_core

    monkeypatch.setattr(nau_core.sys, 'platform', 'win32')
    monkeypatch.setattr(nau_core, 'local_ip_for', lambda portal_ip: '10.100.104.54')
    monkeypatch.setattr(nau_core, '_run_powershell',
                        lambda script, timeout=6: '以太网 2|2001:da8:1014:30::1b55')

    assert nau_core.local_ipv6_for('10.255.252.12') == '2001:da8:1014:30::1b55'


def test_virtual_adapter_marker_list_covers_tailscale():
    import nau_core
    marks = nau_core._VIRTUAL_V6_ALIAS_MARKS
    for name in ('tailscale', 'vmware', 'vethernet'):
        assert name in marks

def test_logout_verify_retries_for_async_propagation():
    """回归：logout 是异步生效的，复核必须允许等待后重试。

    2026-12 实测：服务端立刻返回 Radius注销成功！，但 mac/find 里那行要过几秒才消失。
    若只复核一次，会把"已生效未同步"误判为失败，导致 cleanup 每周期重复注销。
    """
    import nau_core

    polls = {'n': 0}

    def transport(url, params=None, source_ip=None, timeout=8, **kw):
        if '/logout' in url:
            return 200, jsonp({'result': 1, 'msg': 'Radius注销成功！'}), url
        polls['n'] += 1
        # 前两次仍能看到目标行，第三次消失（模拟传播延迟）
        rows = [online_row('10.0.0.9', 'aabbccddeeff')] if polls['n'] < 3 else []
        return 200, jsonp({'result': 1, 'total': len(rows), 'list': rows}), url

    ok, msg = nau_core.logout('10.0.0.9', 'aabbccddeeff', transport=transport,
                              verify=True, verify_attempts=3, verify_delay=0)
    assert ok is True, '等待后消失应判成功，实际: %s' % msg
    assert polls['n'] == 3


def test_logout_verify_fails_after_all_attempts():
    """三次复核都在线 -> 必须判失败。"""
    import nau_core

    def transport(url, params=None, source_ip=None, timeout=8, **kw):
        if '/logout' in url:
            return 200, jsonp({'result': 1, 'msg': 'ok'}), url
        return 200, jsonp({'result': 1, 'total': 1,
                           'list': [online_row('10.0.0.9', 'aabbccddeeff')]}), url

    ok, msg = nau_core.logout('10.0.0.9', 'aabbccddeeff', transport=transport,
                              verify=True, verify_attempts=3, verify_delay=0)
    assert ok is False
    assert '3 次' in msg or '仍发现会话在线' in msg

def test_is_online_empty_result_means_offline_not_error(fake_transport):
    """回归（真实缺陷）：未认证 IP 返回 result=0 "数据为空" 是"未在线"，不是接口错误。

    2026-12 实测门户对未认证 IP 返回：
        {"result":0,"msg":"获取用户在线信息数据为空！","list":[],"total":0}
    旧实现把它当 PortalRejected 抛出 -> 守护映射成 QUERY_ERROR(查询失败)
    -> WLAN 掉线时永远不触发自动登录（比误报更严重的失效方向）。
    """
    import nau_core

    fake_transport.add('/online_list', body=jsonp({
        'result': 0, 'msg': '获取用户在线信息数据为空！', 'list': [], 'total': 0}))

    online, row, reason = nau_core.is_online('10.0.0.9', source_ip='10.0.0.9',
                                             transport=fake_transport)
    assert online is False, '必须判未在线'
    assert row is None
    assert '未认证' in reason or '无在线记录' in reason


def test_is_online_still_raises_on_real_api_error(fake_transport):
    """result=0 且带有列表数据、或其它非 0/1 值，仍应视为真实错误。"""
    import nau_core

    fake_transport.add('/online_list', body=jsonp({
        'result': -9, 'msg': '内部错误', 'list': [], 'total': 0}))

    with pytest.raises(nau_core.PortalRejected):
        nau_core.is_online('10.0.0.9', source_ip='10.0.0.9', transport=fake_transport)


@pytest.mark.skipif(sys.platform != "win32",
                    reason="nau_autologin.pyw 模块级调用 ctypes.WinDLL(iphlpapi)，非 Windows 无法导入")
def test_check_tristate_mapping_offline_is_not_query_error():
    """守护层三态映射：未在线 -> NO_SESSION，不被误判成 QUERY_ERROR。

    跨平台说明（2026-12-01 修正）：
      原实现用 spec_from_file_location 加载 .pyw，在 Linux 上恒返回 None ——
      因为 Linux 的 importlib.machinery.SOURCE_SUFFIXES 只有 [".py"]，不含 ".pyw"。
      即使绕过这一点，nau_autologin.pyw 模块级就调用 ctypes.WinDLL("iphlpapi.dll")，
      非 Windows 必然 AttributeError。故该用例在非 Windows 平台跳过而非失败。
      加载方式同时改用 SourceFileLoader 显式指定后缀，不依赖 SOURCE_SUFFIXES。
    """
    import importlib.machinery
    import importlib.util

    pyw = os.path.join(ROOT, "nau_autologin.pyw")
    if not os.path.exists(pyw):
        pytest.skip("nau_autologin.pyw 不存在")

    # 显式指定加载器：.pyw 不在 SOURCE_SUFFIXES 里，不能用 spec_from_file_location
    loader = importlib.machinery.SourceFileLoader("_daemon_tristate", pyw)
    spec = importlib.util.spec_from_loader("_daemon_tristate", loader)
    assert spec is not None, "SourceFileLoader 应能为 .pyw 构造 spec"
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)

    orig = mod.nau_core.is_online
    try:
        mod.nau_core.is_online = lambda ip, **kw: (False, None,
                                                  "online_list 无在线记录（未认证）")
        state, row, reason = mod.check_portal_online(
            "10.255.252.12", "10.200.48.84", settings={"PORTAL_API": "http://x/"})
        assert state == mod.NO_SESSION
        assert state != mod.QUERY_ERROR
    finally:
        mod.nau_core.is_online = orig


# ---------------------------------------------------------------------------
# 校内 DNS 与纯 IP TCP 探针
# ---------------------------------------------------------------------------


class _FakeDNSSocket:
    def __init__(self, response):
        self.response = response
        self.sent = []
        self.bound = None
        self.timeout = None
        self.closed = False

    def settimeout(self, timeout):
        self.timeout = timeout

    def bind(self, address):
        self.bound = address

    def sendto(self, payload, address):
        self.sent.append((payload, address))

    def recvfrom(self, size):
        if isinstance(self.response, Exception):
            raise self.response
        return self.response, ("172.17.188.22", 53)

    def close(self):
        self.closed = True


def _dns_a_response(transaction_id, address="10.200.3.4", flags=0x8180):
    header = struct.pack("!HHHHHH", transaction_id, flags, 1, 1, 0, 0)
    qname = b"\x03cas\x03nau\x03edu\x00"
    question = qname + struct.pack("!HH", 1, 1)
    answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton(address)
    return header + question + answer


def test_resolve_host_via_dns_builds_query_and_parses_compressed_answer(monkeypatch):
    import nau_core
    sock = _FakeDNSSocket(b"placeholder")

    def recvfrom(_size):
        transaction_id = struct.unpack("!H", sock.sent[0][0][:2])[0]
        return _dns_a_response(transaction_id), ("172.17.188.22", 53)

    sock.recvfrom = recvfrom
    monkeypatch.setattr(nau_core.socket, "socket", lambda family, kind: sock)

    result = nau_core.resolve_host_via_dns(
        "cas.nau.edu.cn", source_ip="10.200.3.8", timeout=0.25)

    assert result == ["10.200.3.4"]
    payload, destination = sock.sent[0]
    transaction_id, flags, qdcount, ancount, nscount, arcount = struct.unpack("!HHHHHH", payload[:12])
    assert flags == 0x0100 and qdcount == 1
    assert ancount == nscount == arcount == 0
    assert payload[12] == 3 and payload[13:16] == b"cas"
    assert payload[-4:] == struct.pack("!HH", 1, 1)
    assert destination == ("172.17.188.22", 53)
    assert sock.bound == ("10.200.3.8", 0)
    assert sock.timeout == 0.25
    assert sock.closed is True


def test_resolve_host_via_dns_rejects_wrong_transaction_and_malformed_packet(monkeypatch):
    import nau_core
    wrong_id = _FakeDNSSocket(_dns_a_response(0x1234))
    monkeypatch.setattr(nau_core.socket, "socket", lambda _f, _t: wrong_id)
    assert nau_core.resolve_host_via_dns("cas.nau.edu.cn", dns_servers=("1.1.1.1",)) == []
    assert wrong_id.closed is True

    # 答案域名指针指向自身，必须受跳转上限保护而不能死循环。
    looping = _FakeDNSSocket(b"")

    def malformed(_size):
        transaction_id = struct.unpack("!H", looping.sent[0][0][:2])[0]
        packet = (struct.pack("!HHHHHH", transaction_id, 0x8180, 0, 1, 0, 0)
                  + b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 0, 4) + b"\x0a\x00\x00\x01")
        return packet, ("1.1.1.1", 53)

    looping.recvfrom = malformed
    monkeypatch.setattr(nau_core.socket, "socket", lambda _f, _t: looping)
    assert nau_core.resolve_host_via_dns("cas.nau.edu.cn", dns_servers=("1.1.1.1",)) == []
    assert looping.closed is True


def test_resolve_host_via_dns_literal_timeout_and_empty_result(monkeypatch):
    import nau_core
    monkeypatch.setattr(nau_core.socket, "socket",
                        lambda _f, _t: pytest.fail("IPv4 字面量不得创建 socket"))
    assert nau_core.resolve_host_via_dns("10.200.1.2") == ["10.200.1.2"]

    timed_out = _FakeDNSSocket(socket.timeout("timeout"))
    monkeypatch.setattr(nau_core.socket, "socket", lambda _f, _t: timed_out)
    assert nau_core.resolve_host_via_dns("cas.nau.edu.cn") == []
    assert timed_out.closed is True


def test_resolve_host_via_dns_rejects_rcode_and_ipv6_literal(monkeypatch):
    import nau_core
    packet = bytearray(_dns_a_response(0x1234, flags=0x8183))
    sock = _FakeDNSSocket(bytes(packet))
    monkeypatch.setattr(nau_core.socket, "socket", lambda _f, _t: sock)
    assert nau_core.resolve_host_via_dns(
        "cas.nau.edu.cn", dns_servers=("1.1.1.1",)) == []

    monkeypatch.setattr(nau_core.socket, "socket",
                        lambda _f, _t: pytest.fail("IPv6 字面量不得创建 DNS socket"))
    assert nau_core.resolve_host_via_dns("2001:db8::1") == []


class _FakeTCPSocket:
    def __init__(self, succeed=False):
        self.succeed = succeed
        self.bound = None
        self.connected = None
        self.closed = False

    def settimeout(self, _timeout):
        pass

    def bind(self, address):
        self.bound = address

    def connect(self, address):
        self.connected = address
        if not self.succeed:
            raise OSError("unreachable")

    def close(self):
        self.closed = True


def test_tcp_ping_probe_success_binds_source_and_closes(monkeypatch):
    import nau_core
    sock = _FakeTCPSocket(succeed=True)
    monkeypatch.setattr(nau_core.socket, "socket", lambda _f, _t: sock)
    ok, reason = nau_core.tcp_ping_probe(
        (("223.5.5.5", 53),), source_ip="10.200.3.8", timeout=0.5)
    assert ok is True and "223.5.5.5:53" in reason
    assert sock.bound == ("10.200.3.8", 0)
    assert sock.connected == ("223.5.5.5", 53)
    assert sock.closed is True


def test_tcp_ping_probe_failure_tries_all_and_closes(monkeypatch):
    import nau_core
    sockets = [_FakeTCPSocket(), _FakeTCPSocket()]
    created = iter(sockets)
    monkeypatch.setattr(nau_core.socket, "socket", lambda _f, _t: next(created))
    ok, reason = nau_core.tcp_ping_probe(
        (("223.5.5.5", 53), ("119.29.29.29", 53)))
    assert ok is False and "tcp probe unreachable" in reason
    assert all(sock.closed for sock in sockets)
    assert len([sock for sock in sockets if sock.connected]) == 2


# ---------------------------------------------------------------------------
# 多点外网探针 URL 解析（默认 >=2 独立端点 + 向后兼容单值）
# ---------------------------------------------------------------------------


def test_parse_detect_urls_defaults_and_delimiters():
    import nau_core
    assert len(nau_core.DEFAULT_DETECT_URLS) >= 2
    assert nau_core.parse_detect_urls() == nau_core.DEFAULT_DETECT_URLS
    parsed = nau_core.parse_detect_urls(
        "http://a.example/204, http://b.example/204\nhttp://a.example/204; http://c.example/204"
    )
    assert parsed == (
        "http://a.example/204",
        "http://b.example/204",
        "http://c.example/204",
    )


def test_parse_detect_urls_legacy_single_and_priority():
    import nau_core
    assert nau_core.parse_detect_urls("", legacy_url="http://legacy.example/204") == (
        "http://legacy.example/204",
    )
    assert nau_core.parse_detect_urls(
        "http://multi1.example/204,http://multi2.example/204",
        legacy_url="http://legacy.example/204",
    ) == (
        "http://multi1.example/204",
        "http://multi2.example/204",
    )


def test_nau_core_remains_python38_compatible():
    import ast
    source = (ROOT + "/nau_core.py")
    with open(source, "r", encoding="utf-8") as handle:
        ast.parse(handle.read(), feature_version=(3, 8))
