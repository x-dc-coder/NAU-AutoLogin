import pytest

# 固定路径：项目根目录（UNC 路径在 Windows 下可用）
import os, sys
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)


class FakeResponse:
    """最小化的假 HTTP 响应对象，模拟 urllib 返回三元组。"""

    def __init__(self, status=200, body="", url="http://fake/"):
        self.status = status
        self.body = body
        self.url = url


class FakeTransport:
    """可编程的假 transport，用于替换 nau_core 的真实 HTTP 层。

    记录所有调用，便于断言 source_ip 透传、URL、参数。
    routes 是一个 list，每项 (matcher, response)；matcher 可为 str 子串或 callable。
    """

    def __init__(self, routes=None):
        self.routes = list(routes or [])
        self.calls = []

    def add(self, matcher, status=200, body="", url=None):
        self.routes.append((matcher, FakeResponse(status, body, url or "http://fake/")))
        return self

    def __call__(self, url, params=None, source_ip=None, timeout=8, **kw):
        full = url
        if params:
            import urllib.parse
            qs = urllib.parse.urlencode(params, doseq=True)
            full = url + ("&" if "?" in url else "?") + qs
        self.calls.append({"url": full, "base": url, "params": dict(params or {}),
                           "source_ip": source_ip, "timeout": timeout, "kw": kw})
        for matcher, resp in self.routes:
            hit = (matcher in full) if isinstance(matcher, str) else matcher(full)
            if hit:
                return resp.status, resp.body, resp.url
        raise AssertionError("FakeTransport: 未匹配到路由: " + full)

    @property
    def call_count(self):
        return len(self.calls)

    def calls_matching(self, needle):
        return [c for c in self.calls if needle in c["url"]]


def jsonp(payload_obj, cb="dr0001"):
    """构造门户风格的 JSONP 响应体。"""
    import json
    return "%s(%s)" % (cb, json.dumps(payload_obj, ensure_ascii=False))


def online_row(ip, mac, sid=1, **extra):
    row = {"online_ip": ip, "online_mac": mac, "online_session": sid,
           "online_time": "2026-12-01 10:00:00", "time_long": "60",
           "uplink_bytes": "1", "downlink_bytes": "2", "user_account": "test"}
    row.update(extra)
    return row


@pytest.fixture
def fake_transport():
    return FakeTransport()

import pytest as _pytest


def pytest_configure(config):
    config.addinivalue_line(
        "markers", "no_nic_stub: 跳过全局网卡/IPv6 打桩，用于测试真实取值逻辑")


@_pytest.fixture(autouse=True)
def _no_real_network_lookup(request, monkeypatch):
    """单元测试一律不真查本机网卡/IPv6。

    nau_core 的 mac_for_ip / local_ipv6_for 在 Windows 下会起 PowerShell，
    单次 ~0.45s。测试只需要它们返回稳定的假值，避免整套测试被拖慢、
    也避免测试结果依赖运行机器有几块网卡。
    """
    if request.node.get_closest_marker("no_nic_stub"):
        return
    try:
        import nau_core
    except Exception:
        return
    monkeypatch.setattr(nau_core, "mac_for_ip",
                        lambda ip: "aabbccddeeff" if ip else "", raising=False)
    monkeypatch.setattr(nau_core, "local_ipv6_for", lambda portal_ip: "", raising=False)
