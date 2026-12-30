# -*- coding: utf-8 -*-
"""Windows 双通道路由 metric 辅助函数测试，不执行真实系统命令。"""
import importlib.machinery
import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
pytestmark = pytest.mark.skipif(
    __import__("sys").platform != "win32",
    reason="nau_autologin.pyw 依赖 Windows ctypes/iphlpapi")


@pytest.fixture
def mod():
    loader = importlib.machinery.SourceFileLoader(
        "nau_autologin_windows_failover_test", str(ROOT / "nau_autologin.pyw"))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    module._INTERFACE_METRIC_STATE.clear()
    return module


def test_interface_metric_debounces_and_reapplies_after_change(mod):
    calls = []

    def command(cmd):
        calls.append(cmd)
        return 0, ""

    assert mod.set_interface_metric("以太网 2", 25, command_fn=command) is True
    assert mod.set_interface_metric("以太网 2", 25, command_fn=command) is True
    assert len(calls) == 1
    assert "Set-NetIPInterface" in calls[0][-1]
    assert "-InterfaceAlias '以太网 2'" in calls[0][-1]
    assert "-AddressFamily IPv4 -AutomaticMetric Disabled -InterfaceMetric 25" in calls[0][-1]

    assert mod.set_interface_metric("以太网 2", 80, command_fn=command) is True
    assert mod.set_interface_metric("以太网 2", 25, command_fn=command) is True
    assert len(calls) == 3


def test_interface_metric_failure_is_retryable_and_does_not_raise(mod):
    calls = []

    def denied(cmd):
        calls.append(cmd)
        return 1, "access denied"

    assert mod.set_interface_metric("以太网 2", 25, command_fn=denied) is False
    assert mod.set_interface_metric("以太网 2", 25, command_fn=denied) is False
    assert len(calls) == 2
    assert mod.set_interface_metric("以太网 2", 25,
                                    command_fn=lambda _cmd: (_ for _ in ()).throw(OSError("boom"))) is False
    assert mod.set_interface_metric("以太网 2", 0,
                                    command_fn=denied) is False


def test_interface_metric_escapes_alias_and_load_setting(mod, monkeypatch, tmp_path):
    calls = []

    def command(cmd):
        calls.append(cmd)
        return 0, ""

    assert mod.set_interface_metric("Ethernet'2", 40, command_fn=command) is True
    assert "-InterfaceAlias 'Ethernet''2'" in calls[0][-1]

    (tmp_path / "config.ini").write_text(
        "[failover]\nmanage_route_metric = false\n", encoding="utf-8")
    monkeypatch.setattr(mod, "load_env", lambda: None)
    monkeypatch.setattr(mod, "get_script_dir", lambda: str(tmp_path))
    monkeypatch.setattr(mod, "get_default_user_dir", lambda: str(tmp_path))
    assert mod.load_settings()["MANAGE_ROUTE_METRIC"] is False


def _settings(mod, **overrides):
    values = {
        "ETH_NAME": "以太网 2", "WLAN_NAME": "WLAN", "WLAN_PROFILE": "i-NAU",
        "PORTAL_IP": "10.255.252.12", "PORTAL_API": mod.DEFAULT_PORTAL_API,
        "DETECT_URL": "http://probe.invalid/generate_204",
        "USERNAME": "test", "PASSWORD": "test", "CAS_BASE": mod._CAS_DEFAULT_BASE,
        "OAUTH_CLIENT_ID": mod._CAS_DEFAULT_CLIENT_ID,
        "OAUTH_CALLBACK": mod._CAS_DEFAULT_OAUTH_CB,
        "WLAN_AC_IP": mod.DEFAULT_AC_IP, "WLAN_AC_NAME": mod.DEFAULT_AC_NAME,
        "CAS_USE_PROXY": False, "MAX_CAPTCHA_RETRY": 15, "COOKIE_FILE": "",
        "CHECK_INTERVAL": 30, "FAIL_THRESHOLD": 2, "WIRED_STABLE_CYCLES": 2,
        "NO_SESSION_RECHECK_SECONDS": 3, "WIRED_AUTH_MODE": "auto",
        "STANDBY_DEFER_CYCLES": 2, "LOGIN_JITTER_SECONDS": 0,
        "LOGIN_WINDOW_SECONDS": 600, "MAX_LOGINS_PER_WINDOW": 3,
        "RELEASE_WLAN_SESSION_ON_WIRED_HEALTHY": True,
        "DISCONNECT_WLAN_WHEN_WIRED_HEALTHY": False,
        "ALLOW_OVERRIDE_OTHER_SSID": False, "MANAGE_ROUTE_METRIC": True,
        "ENABLE_SESSION_CLEANUP": False, "STATE_PATH": "",
        "ENABLE_AP_OPTIMIZE": False, "WEAK_SIGNAL_THRESHOLD": 45,
        "HIGH_RTT_THRESHOLD_MS": 150, "DEBOUNCE_CYCLES": 2,
        "HYSTERESIS_MARGIN": 15, "COOLDOWN_SECONDS": 300,
        "MAX_DAILY_REASSOCIATIONS": 15,
    }
    values.update(overrides)
    return values


def test_evaluate_link_state_probe_success_skips_online_list(mod):
    portal_calls = []
    state, reason = mod.evaluate_link_state(
        "10.255.252.12", "10.0.0.2", "http://probe.invalid", {},
        probe_fn=lambda *_a, **_kw: (True, "204 OK"),
        portal_check_fn=lambda *_a, **_kw: portal_calls.append(1),
        tcp_probe_fn=lambda **_kw: pytest.fail("探针成功不得调用 TCP"))
    assert state == mod.LINK_HEALTHY and "204" in reason
    assert portal_calls == []


def test_evaluate_link_state_dns_degraded_never_requests_login(mod):
    state, reason = mod.evaluate_link_state(
        "10.255.252.12", "10.0.0.2", "http://probe.invalid", {},
        probe_fn=lambda *_a, **_kw: (False, "HTTP failed"),
        portal_check_fn=lambda *_a, **_kw: (mod.SESSION_ACTIVE, None, "online"),
        tcp_probe_fn=lambda **_kw: (True, "tcp probe ok"))
    assert state == mod.LINK_DNS_DEGRADED
    assert "TCP" in reason


def test_evaluate_link_state_rechecks_transient_no_session(mod):
    probes = iter([(False, "first failed"), (True, "second 204")])
    portals = iter([(mod.NO_SESSION, None, "empty"), (mod.SESSION_ACTIVE, None, "online")])
    sleeps = []
    state, _reason = mod.evaluate_link_state(
        "10.255.252.12", "10.0.0.2", "http://probe.invalid",
        {"NO_SESSION_RECHECK_SECONDS": 3},
        probe_fn=lambda *_a, **_kw: next(probes),
        portal_check_fn=lambda *_a, **_kw: next(portals),
        sleep_fn=sleeps.append)
    assert state == mod.LINK_HEALTHY
    assert sleeps == [3]


def test_evaluate_link_state_portal_unreachable_is_not_login(mod):
    state, reason = mod.evaluate_link_state(
        "10.255.252.12", "192.168.2.20", "http://probe.invalid", {},
        probe_fn=lambda *_a, **_kw: (False, "failed"),
        portal_check_fn=lambda *_a, **_kw: (mod.QUERY_ERROR, None, "WAN down"))
    assert state == mod.LINK_PORTAL_UNREACHABLE
    assert "WAN down" in reason


def test_portal_login_rejects_ticket_without_portal_or_probe(mod, monkeypatch):
    class Result:
        ok = True
        msg = "ticket"
        detail = {"verified": False, "verify_reason": "offline", "attempts": [{}]}

    monkeypatch.setattr(mod.nau_auth, "login", lambda *_a, **_kw: Result())
    sleeps = []
    ok, message = mod.portal_login(
        "10.255.252.12", "10.0.0.2", _settings(mod),
        sleep_fn=sleeps.append,
        probe_fn=lambda *_a, **_kw: (False, "probe failed"),
        portal_check_fn=lambda *_a, **_kw: (mod.NO_SESSION, None, "not online"))
    assert ok is False
    assert "CAS 已取票但门户未放行且外网探针不通" in message
    assert sleeps == [1.5]


def test_login_guard_window_cooldown_and_healthy_reset(mod):
    now = [0.0]
    guard = mod.WindowsLoginGuard(
        login_window_seconds=600, max_logins_per_window=2,
        now_fn=lambda: now[0], sleep_fn=lambda _d: None,
        random_fn=lambda _a, _b: 0, logger=lambda *_a: None)
    guard.record_login("wired")
    guard.record_login("wlan")
    assert guard.can_login("wired")[0] is False
    now[0] = 601
    assert guard.can_login("wired")[0] is True
    guard.record_failure("wired")
    assert guard.can_login("wired")[0] is False
    now[0] += 60
    assert guard.can_login("wired")[0] is True
    guard.record_failure("wired")
    assert guard.cooldown_until["wired"] - now[0] == 180
    guard.mark_healthy("wired")
    assert guard.can_login("wired")[0] is True


def test_sync_adapter_metric_skips_disconnected_and_reapplies_after_reconnect(mod):
    calls = []
    mod.sync_adapter_metric(
        "WLAN", {"state": "disconnected", "ip": None}, 25,
        command_fn=lambda cmd: calls.append(cmd) or (0, ""))
    assert calls == []
    mod.sync_adapter_metric(
        "WLAN", {"state": "connected", "ip": "10.0.0.2"}, 25,
        command_fn=lambda cmd: calls.append(cmd) or (0, ""))
    assert len(calls) == 1


def test_run_silent_cmd_includes_stderr_on_failure(mod, monkeypatch):
    class Completed:
        returncode = 1
        stdout = b""
        stderr = "拒绝访问".encode("gbk")

    monkeypatch.setattr(mod.subprocess, "run", lambda *_a, **_kw: Completed())
    code, output = mod.run_silent_cmd(["powershell", "x"])
    assert code == 1
    assert "拒绝访问" in output


def test_controller_degrades_wired_for_two_cycles_then_uses_wlan_without_login(mod):
    adapters = {
        "以太网 2": {"state": "connected", "ip": "10.0.0.2"},
        "WLAN": {"state": "connected", "ip": "10.200.1.5"},
    }
    login_calls = []
    controller = mod.WindowsFailoverController(
        adapter_fn=lambda: adapters,
        wlan_detail_fn=lambda: {"connected": True, "ssid": "i-NAU"},
        evaluate_fn=lambda _portal, ip, *_a, **_kw: (
            mod.LINK_DNS_DEGRADED if ip == "10.0.0.2" else mod.LINK_HEALTHY,
            "fake"),
        login_fn=lambda *_a, **_kw: login_calls.append(1),
        metric_fn=lambda *_a: None, cleanup_fn=lambda *_a: None,
        sleep_fn=lambda _d: None, logger=lambda *_a: None)
    settings = _settings(mod)
    # 冷启动首轮有线不通不得延迟无线兜底。
    assert controller.step(settings) is True
    assert controller.wired_fail_cycles == 1
    assert controller.step(settings) is True
    assert login_calls == []


def test_controller_healthy_wired_debounce_does_not_reset_fail_count(mod):
    adapters = {
        "以太网 2": {"state": "connected", "ip": "10.0.0.2"},
        "WLAN": {"state": "connected", "ip": "10.200.1.5"},
    }
    wired_states = iter([mod.LINK_HEALTHY] + [mod.LINK_PORTAL_UNREACHABLE] * 5)
    wlan_checks = []

    def evaluate(_portal, ip, *_args, **_kwargs):
        if ip == "10.0.0.2":
            return next(wired_states), "fake"
        wlan_checks.append(ip)
        return mod.LINK_HEALTHY, "fake"

    controller = mod.WindowsFailoverController(
        adapter_fn=lambda: adapters,
        wlan_detail_fn=lambda: {"connected": True, "ssid": "i-NAU"},
        evaluate_fn=evaluate, metric_fn=lambda *_a: None,
        cleanup_fn=lambda *_a: None, sleep_fn=lambda _d: None,
        logger=lambda *_a: None)
    settings = _settings(mod, WIRED_STABLE_CYCLES=1,
                         RELEASE_WLAN_SESSION_ON_WIRED_HEALTHY=False)
    assert controller.step(settings) is True
    assert controller.step(settings) is True
    assert controller._degraded_pending is True
    assert controller.next_sleep_seconds(settings) == 5
    assert controller.step(settings) is True
    assert controller.step(settings) is True
    assert controller.wired_fail_cycles == 3
    assert wlan_checks == ["10.200.1.5", "10.200.1.5"]


def test_controller_next_sleep_only_quick_for_initial_dhcp_wait(mod):
    adapters = {
        "以太网 2": {"state": "disconnected", "ip": None},
        "WLAN": {"state": "disconnected", "ip": None},
    }
    controller = mod.WindowsFailoverController(
        adapter_fn=lambda: adapters,
        wlan_detail_fn=lambda: {"connected": False, "ssid": None},
        connect_fn=lambda _profile: True, sleep_fn=lambda _d: None,
        logger=lambda *_a: None)
    settings = _settings(mod)
    assert controller.step(settings) is False
    assert controller.next_sleep_seconds(settings) == 5
    assert controller.step(settings) is False
    assert controller.next_sleep_seconds(settings) == 60


def test_controller_hand_selected_wifi_wait_uses_normal_interval(mod):
    adapters = {
        "以太网 2": {"state": "disconnected", "ip": None},
        "WLAN": {"state": "connected", "ip": "192.168.1.5"},
    }
    controller = mod.WindowsFailoverController(
        adapter_fn=lambda: adapters,
        wlan_detail_fn=lambda: {"connected": True, "ssid": "OnePlus 13"},
        probe_fn=lambda *_a, **_kw: (False, "hotspot down"),
        connect_fn=lambda _profile: pytest.fail("不得强切用户热点"),
        logger=lambda *_a: None)
    settings = _settings(mod)
    assert controller.step(settings) is False
    assert controller.next_sleep_seconds(settings) == settings["CHECK_INTERVAL"]


@pytest.mark.parametrize("state", ["disconnected", "未连接", "已断开"])
def test_get_wlan_detail_does_not_match_disconnected_substring(mod, monkeypatch, state):
    outputs = iter([(0, "状态 : %s\n" % state), (1, "")])
    monkeypatch.setattr(mod, "run_silent_cmd", lambda *_a, **_kw: next(outputs))
    assert mod.get_wlan_detail()["connected"] is False


def test_get_wlan_detail_disconnected_netsh_is_not_overridden_by_profile(mod, monkeypatch):
    outputs = iter([(0, "状态 : disconnected\n"), (0, "WLAN")])
    monkeypatch.setattr(mod, "run_silent_cmd", lambda *_a, **_kw: next(outputs))
    assert mod.get_wlan_detail()["connected"] is False


def test_get_wlan_detail_powershell_uses_escaped_configured_alias(mod, monkeypatch):
    commands = []
    outputs = iter([(0, ""), (0, "CustomSSID")])

    def command(args, **_kwargs):
        commands.append(args)
        return next(outputs)

    monkeypatch.setattr(mod, "run_silent_cmd", command)
    detail = mod.get_wlan_detail("WLAN'2")
    assert detail["ssid"] == "CustomSSID"
    assert "-InterfaceAlias 'WLAN''2'" in commands[1][-1]


def test_controller_default_wlan_detail_receives_configured_alias(mod, monkeypatch):
    names = []
    monkeypatch.setattr(mod, "get_wlan_detail", lambda name: names.append(name) or {})
    controller = mod.WindowsFailoverController()
    controller.settings = {"WLAN_NAME": "无线网卡"}
    controller._wlan_detail()
    assert names == ["无线网卡"]


def test_controller_unknown_connected_ssid_only_probes(mod):
    adapters = {
        "以太网 2": {"state": "disconnected", "ip": None},
        "WLAN": {"state": "connected", "ip": "192.168.1.5"},
    }
    probes = []
    controller = mod.WindowsFailoverController(
        adapter_fn=lambda: adapters,
        wlan_detail_fn=lambda: {"connected": True, "ssid": None},
        probe_fn=lambda *args, **kwargs: probes.append((args, kwargs)) or (False, "down"),
        portal_check_fn=lambda *_a, **_kw: pytest.fail("SSID 未知时仅允许外网探测"),
        connect_fn=lambda _profile: pytest.fail("SSID 未知时不得强切"),
        login_fn=lambda *_a, **_kw: pytest.fail("SSID 未知时不得登录"),
        logger=lambda *_a: None)
    assert controller.step(_settings(mod)) is False
    assert len(probes) == 1 and probes[0][1]["source_ip"] == "192.168.1.5"


def test_wired_healthy_does_not_disconnect_user_selected_ssid(mod):
    adapters = {
        "以太网 2": {"state": "connected", "ip": "10.0.0.2"},
        "WLAN": {"state": "connected", "ip": "192.168.1.5"},
    }
    controller = mod.WindowsFailoverController(
        adapter_fn=lambda: adapters,
        wlan_detail_fn=lambda: {"connected": True, "ssid": "OnePlus 13"},
        evaluate_fn=lambda *_a, **_kw: (mod.LINK_HEALTHY, "ok"),
        disconnect_fn=lambda: pytest.fail("不得断开用户手选热点"),
        metric_fn=lambda *_a: None, cleanup_fn=lambda *_a: None,
        logger=lambda *_a: None)
    settings = _settings(mod, WIRED_STABLE_CYCLES=1,
                         DISCONNECT_WLAN_WHEN_WIRED_HEALTHY=True,
                         RELEASE_WLAN_SESSION_ON_WIRED_HEALTHY=False)
    assert controller.step(settings) is True


def test_login_guard_rejection_logs_reason(mod):
    class Guard:
        def before_login(self, *_args, **_kwargs):
            return False, "窗口熔断", False

    logs = []
    controller = mod.WindowsFailoverController(
        guard=Guard(), login_fn=lambda *_a, **_kw: pytest.fail("被拦截时不得登录"),
        logger=lambda *args: logs.append(args))
    allowed, reason = controller._login_channel("wired", "10.0.0.1", "10.0.0.2", _settings(mod))
    assert allowed is False and reason == "窗口熔断"
    assert any(level == "INFO" and "窗口熔断" in message for level, message in logs)


def test_release_wlan_session_skips_known_other_ssid(mod):
    controller = mod.WindowsFailoverController(
        portal_check_fn=lambda *_a, **_kw: pytest.fail("其他 SSID 不得复核或注销"))
    controller._release_wlan_session(
        _settings(mod), "WLAN", {"state": "connected", "ip": "10.200.1.5"}, "OnePlus 13")


def test_controller_never_overrides_user_hotspot_when_probe_fails(mod):
    adapters = {
        "以太网 2": {"state": "disconnected", "ip": None},
        "WLAN": {"state": "connected", "ip": "192.168.1.5"},
    }
    connect_calls = []
    login_calls = []
    controller = mod.WindowsFailoverController(
        adapter_fn=lambda: adapters,
        wlan_detail_fn=lambda: {"connected": True, "ssid": "OnePlus 13"},
        evaluate_fn=lambda *_a, **_kw: pytest.fail("其他 SSID 路径只使用绑源探针/门户复核"),
        login_fn=lambda *_a, **_kw: login_calls.append(1),
        probe_fn=lambda *_a, **_kw: (False, "hotspot down"),
        portal_check_fn=lambda *_a, **_kw: (mod.QUERY_ERROR, None, "portal unreachable"),
        connect_fn=lambda profile: connect_calls.append(profile),
        metric_fn=lambda *_a: None, cleanup_fn=lambda *_a: None,
        sleep_fn=lambda _d: None, logger=lambda *_a: None)
    assert controller.step(_settings(mod)) is False
    assert connect_calls == []
    assert login_calls == []


def test_controller_connects_i_nau_and_sets_failover_metrics(mod):
    adapters = {
        "以太网 2": {"state": "connected", "ip": "10.0.0.2"},
        "WLAN": {"state": "disconnected", "ip": None},
    }
    metrics = []
    connects = []
    logins = []

    def connect(profile):
        connects.append(profile)
        adapters["WLAN"] = {"state": "connected", "ip": "10.200.1.5"}
        return True

    def login(_portal, ip, _settings, **_kw):
        logins.append(ip)
        return ip == "10.200.1.5", "ok" if ip == "10.200.1.5" else "failed"

    controller = mod.WindowsFailoverController(
        adapter_fn=lambda: adapters,
        wlan_detail_fn=lambda: {"connected": False, "ssid": None},
        evaluate_fn=lambda _portal, ip, *_a, **_kw: (mod.LINK_NEED_LOGIN, "offline"),
        login_fn=login, connect_fn=connect,
        metric_fn=lambda iface, _info, metric: metrics.append((iface, metric)),
        cleanup_fn=lambda *_a: None, sleep_fn=lambda _d: None,
        logger=lambda *_a: None)
    assert controller.step(_settings(mod)) is True
    assert connects == ["i-NAU"]
    assert metrics == [("以太网 2", 80), ("WLAN", 25)]
    assert logins == ["10.0.0.2", "10.200.1.5"]
    assert controller.guard.failure_streaks.get("wired") == 1


def test_controller_releases_direct_wlan_session_once_after_wired_stable(mod, monkeypatch):
    adapters = {
        "以太网 2": {"state": "connected", "ip": "10.0.0.2"},
        "WLAN": {"state": "connected", "ip": "10.200.1.5"},
    }
    portal_calls = []
    logout_calls = []
    monkeypatch.setattr(mod.nau_core, "logout",
                        lambda *args, **kwargs: logout_calls.append((args, kwargs)) or (True, "ok"))
    controller = mod.WindowsFailoverController(
        adapter_fn=lambda: adapters,
        wlan_detail_fn=lambda: {"connected": True, "ssid": "i-NAU"},
        evaluate_fn=lambda *_a, **_kw: (mod.LINK_HEALTHY, "ok"),
        portal_check_fn=lambda *_a, **_kw: portal_calls.append(1) or (
            mod.SESSION_ACTIVE, {"online_mac": "aabbccddeeff"}, "online"),
        mac_fn=lambda _name: "aabbccddeeff",
        disconnect_fn=lambda: pytest.fail("默认配置不得断开 WLAN"),
        metric_fn=lambda *_a: None, cleanup_fn=lambda *_a: None,
        sleep_fn=lambda _d: None, logger=lambda *_a: None)
    settings = _settings(mod)
    assert controller.step(settings) is True
    assert logout_calls == []
    assert controller.step(settings) is True
    assert len(logout_calls) == 1
    args, kwargs = logout_calls[0]
    assert args == ("10.200.1.5", "aabbccddeeff")
    assert kwargs["api_base"] == mod.portal_api_base(settings)
    assert kwargs["account"] == "test"
    assert controller.released_wlan_ip == "10.200.1.5"
    assert controller.step(settings) is True
    assert len(logout_calls) == 1
    assert len(portal_calls) == 1


def test_controller_never_logs_out_nat_router_wifi(mod, monkeypatch):
    adapters = {
        "以太网 2": {"state": "connected", "ip": "10.0.0.2"},
        "WLAN": {"state": "connected", "ip": "192.168.2.5"},
    }
    monkeypatch.setattr(mod.nau_core, "logout",
                        lambda *_a, **_kw: pytest.fail("NAT 路由器 Wi-Fi 不得注销"))
    controller = mod.WindowsFailoverController(
        adapter_fn=lambda: adapters,
        wlan_detail_fn=lambda: {"connected": True, "ssid": "ZhiMingLou-220_5G"},
        evaluate_fn=lambda *_a, **_kw: (mod.LINK_HEALTHY, "ok"),
        portal_check_fn=lambda *_a, **_kw: pytest.fail("NAT Wi-Fi 不应进入释放复核"),
        metric_fn=lambda *_a: None, cleanup_fn=lambda *_a: None,
        sleep_fn=lambda _d: None, logger=lambda *_a: None)
    controller.step(_settings(mod))
    assert controller.step(_settings(mod)) is True


def test_login_guard_standby_defer_and_jitter_skip_without_quota(mod):
    now = [0.0]
    guard = mod.WindowsLoginGuard(
        now_fn=lambda: now[0], sleep_fn=lambda _d: None,
        random_fn=lambda _a, _b: 1, logger=lambda *_a: None)
    standby = _settings(mod, WIRED_AUTH_MODE="standby", STANDBY_DEFER_CYCLES=2)
    assert guard.before_login("wired", "192.168.2.20", standby)[0] is False
    assert guard.before_login("wired", "192.168.2.20", standby)[0] is False
    assert guard.before_login("wired", "192.168.2.20", standby)[0] is True

    auto = _settings(mod, WIRED_AUTH_MODE="auto", LOGIN_JITTER_SECONDS=3,
                     DETECT_URL="http://probe.invalid")
    allowed, _reason, already_online = guard.before_login(
        "wired", "192.168.2.20", auto,
        probe_fn=lambda *_a, **_kw: (True, "204"))
    assert allowed is False and already_online is True
    assert guard.login_times == []


def test_load_settings_uses_safe_failover_defaults(mod, monkeypatch, tmp_path):
    (tmp_path / "config.ini").write_text("[adapter]\n", encoding="utf-8")
    monkeypatch.setattr(mod, "load_env", lambda: None)
    monkeypatch.setattr(mod, "get_script_dir", lambda: str(tmp_path))
    monkeypatch.setattr(mod, "get_default_user_dir", lambda: str(tmp_path))
    settings = mod.load_settings()
    assert settings["DISCONNECT_WLAN_WHEN_WIRED_HEALTHY"] is False
    assert settings["ENABLE_AP_OPTIMIZE"] is False
    assert settings["RELEASE_WLAN_SESSION_ON_WIRED_HEALTHY"] is True
    assert settings["MAX_LOGINS_PER_WINDOW"] == 3
    assert settings["LOGIN_JITTER_SECONDS"] == 3.0


@pytest.mark.parametrize("detail", [
    {"ssid": "i-NAU"},
    {"ssid": " i-NAU "},
    {"ssid": "i-NAU 2"},
    {"ssid": "i-NAU 3"},
    {"profile": "i-NAU 2"},
    {"ssid": None, "profile": "i-NAU 3"},
])
def test_is_campus_wlan_matches_target_and_numeric_suffix(mod, detail):
    assert mod.is_campus_wlan(detail, "i-NAU") is True


@pytest.mark.parametrize("detail", [
    {"ssid": "OnePlus 13"},
    {"profile": "MyHotspot"},
    {"ssid": "i-NAU-Guest", "profile": "i-NAU-Guest"},
    {"ssid": "i-NAU-Hotspot"},
    {"ssid": "i-NAU 2abc"},
    {"ssid": "i-NAU-2"},
])
def test_is_campus_wlan_rejects_similar_third_party_names(mod, detail):
    assert mod.is_campus_wlan(detail, "i-NAU", "10.200.1.5") is False


@pytest.mark.parametrize("detail,wlan_ip,expected", [
    ({"ssid": None, "profile": None}, "10.200.0.1", True),
    ({"ssid": "", "profile": " "}, "10.200.255.254", True),
    ({"ssid": None}, "192.168.1.5", False),
    ({"ssid": None}, "10.201.0.1", False),
    ({"ssid": None}, None, False),
])
def test_is_campus_wlan_uses_campus_ip_only_when_name_unknown(mod, detail, wlan_ip, expected):
    assert mod.is_campus_wlan(detail, "i-NAU", wlan_ip) is expected


@pytest.mark.parametrize("detail", [
    {"connected": True, "ssid": "i-NAU 3"},
    {"connected": True, "ssid": None, "profile": "i-NAU 2"},
])
def test_wired_stable_releases_and_disconnects_numeric_suffix_profile(mod, monkeypatch, detail):
    adapters = {
        "以太网 2": {"state": "connected", "ip": "10.0.0.2"},
        "WLAN": {"state": "connected", "ip": "10.200.1.5"},
    }
    state = {"disconnected": False}
    logout_calls = []
    disconnect_calls = []
    monkeypatch.setattr(
        mod.nau_core, "logout",
        lambda *args, **kwargs: logout_calls.append((args, kwargs)) or (True, "ok"))

    def wlan_detail():
        if state["disconnected"]:
            return {"connected": False, "ssid": None, "profile": None}
        return dict(detail)

    def disconnect():
        disconnect_calls.append(1)
        state["disconnected"] = True
        adapters["WLAN"] = {"state": "disconnected", "ip": None}
        return True

    controller = mod.WindowsFailoverController(
        adapter_fn=lambda: adapters,
        wlan_detail_fn=wlan_detail,
        evaluate_fn=lambda *_a, **_kw: (mod.LINK_HEALTHY, "ok"),
        portal_check_fn=lambda *_a, **_kw: (
            mod.SESSION_ACTIVE, {"online_mac": "aabbccddeeff"}, "online"),
        mac_fn=lambda _name: "aabbccddeeff",
        disconnect_fn=disconnect,
        probe_fn=lambda *_a, **_kw: (True, "204"),
        metric_fn=lambda *_a: None, cleanup_fn=lambda *_a: None,
        sleep_fn=lambda _d: None, logger=lambda *_a: None)
    settings = _settings(mod, WIRED_STABLE_CYCLES=1,
                         DISCONNECT_WLAN_WHEN_WIRED_HEALTHY=True)
    assert controller.step(settings) is True
    assert len(logout_calls) == 1
    assert logout_calls[0][0] == ("10.200.1.5", "aabbccddeeff")
    assert disconnect_calls == [1]


@pytest.mark.parametrize("ssid", [
    "i-NAU-Guest", "i-NAU-Hotspot", "i-NAU-2", "i-NAU 2abc",
])
def test_wired_healthy_skips_disconnect_for_similar_third_party_ssid(mod, ssid):
    adapters = {
        "以太网 2": {"state": "connected", "ip": "10.0.0.2"},
        "WLAN": {"state": "connected", "ip": "10.200.1.5"},
    }
    controller = mod.WindowsFailoverController(
        adapter_fn=lambda: adapters,
        wlan_detail_fn=lambda: {"connected": True, "ssid": ssid, "profile": ssid},
        evaluate_fn=lambda *_a, **_kw: (mod.LINK_HEALTHY, "ok"),
        portal_check_fn=lambda *_a, **_kw: pytest.fail("相似第三方 SSID 不得进入释放复核"),
        disconnect_fn=lambda: pytest.fail("相似第三方 SSID 不得被断开"),
        metric_fn=lambda *_a: None, cleanup_fn=lambda *_a: None,
        sleep_fn=lambda _d: None, logger=lambda *_a: None)
    settings = _settings(mod, WIRED_STABLE_CYCLES=1,
                         DISCONNECT_WLAN_WHEN_WIRED_HEALTHY=True)
    assert controller.step(settings) is True


@pytest.mark.parametrize("detail", [
    {"connected": True, "ssid": "i-NAU 3"},
    {"connected": True, "ssid": None, "profile": "i-NAU 2"},
])
def test_controller_wireless_fallback_treats_numeric_suffix_as_campus(mod, detail):
    adapters = {
        "以太网 2": {"state": "disconnected", "ip": None},
        "WLAN": {"state": "connected", "ip": "10.200.1.5"},
    }
    evaluate_ips = []
    login_calls = []
    controller = mod.WindowsFailoverController(
        adapter_fn=lambda: adapters,
        wlan_detail_fn=lambda: dict(detail),
        evaluate_fn=lambda _portal, ip, *_a, **_kw: (
            evaluate_ips.append(ip) or mod.LINK_NEED_LOGIN, "offline"),
        login_fn=lambda _portal, ip, *_a, **_kw: (
            login_calls.append(ip) or True, "ok"),
        probe_fn=lambda *_a, **_kw: pytest.fail("数字后缀校园网配置不得按第三方热点探测"),
        connect_fn=lambda _profile: pytest.fail("已连接校园网配置时不得重连"),
        metric_fn=lambda *_a: None, cleanup_fn=lambda *_a: None,
        sleep_fn=lambda _d: None, logger=lambda *_a: None)
    assert controller.step(_settings(mod)) is True
    assert evaluate_ips == ["10.200.1.5"]
    assert login_calls == ["10.200.1.5"]


def test_controller_unknown_ssid_with_campus_wlan_ip_uses_campus_auth(mod):
    adapters = {
        "以太网 2": {"state": "disconnected", "ip": None},
        "WLAN": {"state": "connected", "ip": "10.200.10.20"},
    }
    evaluate_ips = []
    login_calls = []
    controller = mod.WindowsFailoverController(
        adapter_fn=lambda: adapters,
        wlan_detail_fn=lambda: {"connected": True, "ssid": None, "profile": None},
        evaluate_fn=lambda _portal, ip, *_a, **_kw: (
            evaluate_ips.append(ip) or mod.LINK_NEED_LOGIN, "offline"),
        login_fn=lambda _portal, ip, *_a, **_kw: (
            login_calls.append(ip) or True, "ok"),
        probe_fn=lambda *_a, **_kw: pytest.fail("校园网无线网段不得按未知 SSID 仅探测"),
        connect_fn=lambda _profile: pytest.fail("已连接校园网无线网段时不得重连"),
        metric_fn=lambda *_a: None, cleanup_fn=lambda *_a: None,
        sleep_fn=lambda _d: None, logger=lambda *_a: None)
    assert controller.step(_settings(mod)) is True
    assert evaluate_ips == ["10.200.10.20"]
    assert login_calls == ["10.200.10.20"]


def test_controller_disconnect_failure_logs_warn_and_backs_off(mod):
    now = [100.0]
    adapters = {
        "以太网 2": {"state": "connected", "ip": "10.0.0.2"},
        "WLAN": {"state": "connected", "ip": "10.200.1.5"},
    }
    disconnect_calls = []
    logs = []
    probes = []
    controller = mod.WindowsFailoverController(
        adapter_fn=lambda: adapters,
        wlan_detail_fn=lambda: {"connected": True, "ssid": "i-NAU"},
        evaluate_fn=lambda *_a, **_kw: (mod.LINK_HEALTHY, "ok"),
        disconnect_fn=lambda: disconnect_calls.append(1) or False,
        probe_fn=lambda *args, **kwargs: probes.append((args, kwargs)) or (True, "204"),
        now_fn=lambda: now[0],
        metric_fn=lambda *_a: None, cleanup_fn=lambda *_a: None,
        sleep_fn=lambda _d: None, logger=lambda *args: logs.append(args))
    settings = _settings(
        mod, WIRED_STABLE_CYCLES=1,
        RELEASE_WLAN_SESSION_ON_WIRED_HEALTHY=False,
        DISCONNECT_WLAN_WHEN_WIRED_HEALTHY=True)
    assert controller.step(settings) is True
    assert disconnect_calls == [1]
    assert any(level == "WARN" and "断开" in msg and "失败" in msg
               for level, msg in logs)
    now[0] += 1
    assert controller.step(settings) is True
    assert disconnect_calls == [1]
    now[0] += 300
    assert controller.step(settings) is True
    assert disconnect_calls == [1, 1]
    assert probes == []


@pytest.mark.parametrize("adapter_after,detail_after", [
    ("connected", False),
    ("disconnected", True),
])
def test_controller_disconnect_success_but_still_connected_warns_and_backs_off(
        mod, adapter_after, detail_after):
    now = [50.0]
    adapters = {
        "以太网 2": {"state": "connected", "ip": "10.0.0.2"},
        "WLAN": {"state": "connected", "ip": "10.200.1.5"},
    }
    disconnect_calls = []
    logs = []
    sleeps = []
    probes = []

    def disconnect():
        disconnect_calls.append(1)
        adapters["WLAN"] = {
            "state": adapter_after,
            "ip": "10.200.1.5" if adapter_after == "connected" else None,
        }
        return True

    controller = mod.WindowsFailoverController(
        adapter_fn=lambda: adapters,
        wlan_detail_fn=lambda: {"connected": detail_after, "ssid": "i-NAU"},
        evaluate_fn=lambda *_a, **_kw: (mod.LINK_HEALTHY, "ok"),
        disconnect_fn=disconnect,
        probe_fn=lambda *args, **kwargs: probes.append((args, kwargs)) or (True, "204"),
        now_fn=lambda: now[0],
        metric_fn=lambda *_a: None, cleanup_fn=lambda *_a: None,
        sleep_fn=lambda delay: sleeps.append(delay),
        logger=lambda *args: logs.append(args))
    settings = _settings(
        mod, WIRED_STABLE_CYCLES=1,
        RELEASE_WLAN_SESSION_ON_WIRED_HEALTHY=False,
        DISCONNECT_WLAN_WHEN_WIRED_HEALTHY=True)

    assert controller.step(settings) is True
    assert disconnect_calls == [1]
    assert sleeps == [1]
    assert probes == []
    assert any(level == "WARN" and "断开" in msg and "仍保持连接" in msg
               for level, msg in logs)

    if adapter_after == "disconnected":
        # 仅 wlan_detail 仍报 connected 时也需按未断开进入退避；下轮恢复网卡连接验证退避跳过。
        adapters["WLAN"] = {"state": "connected", "ip": "10.200.1.5"}
    now[0] += 1
    assert controller.step(settings) is True
    assert disconnect_calls == [1]
    now[0] += 300
    assert controller.step(settings) is True
    assert disconnect_calls == [1, 1]


def test_controller_confirmed_disconnect_logs_info_and_probe_failure_rolls_back(mod):
    adapters = {
        "以太网 2": {"state": "connected", "ip": "10.0.0.2"},
        "WLAN": {"state": "connected", "ip": "10.200.1.5"},
    }
    state = {"disconnected": False}
    disconnect_calls = []
    connect_calls = []
    probes = []
    logs = []

    def wlan_detail():
        if state["disconnected"]:
            return {"connected": False, "ssid": None, "profile": None}
        return {"connected": True, "ssid": "i-NAU"}

    def disconnect():
        disconnect_calls.append(1)
        state["disconnected"] = True
        adapters["WLAN"] = {"state": "disconnected", "ip": None}
        return True

    controller = mod.WindowsFailoverController(
        adapter_fn=lambda: adapters,
        wlan_detail_fn=wlan_detail,
        evaluate_fn=lambda *_a, **_kw: (mod.LINK_HEALTHY, "ok"),
        disconnect_fn=disconnect,
        probe_fn=lambda *args, **kwargs: (
            probes.append((args, kwargs)) or (False, "probe down")),
        connect_fn=lambda profile: (connect_calls.append(profile) or True),
        metric_fn=lambda *_a: None, cleanup_fn=lambda *_a: None,
        sleep_fn=lambda _d: None, logger=lambda *args: logs.append(args))
    settings = _settings(
        mod, WIRED_STABLE_CYCLES=1,
        RELEASE_WLAN_SESSION_ON_WIRED_HEALTHY=False,
        DISCONNECT_WLAN_WHEN_WIRED_HEALTHY=True)

    assert controller.step(settings) is True
    assert disconnect_calls == [1]
    assert len(probes) == 1
    args, kwargs = probes[0]
    assert args == (settings["DETECT_URL"],)
    assert kwargs == {"source_ip": "10.0.0.2", "timeout": 5}
    assert connect_calls == ["i-NAU"]
    assert controller.wired_healthy_cycles == 0
    assert any(level == "INFO" and "断开" in msg and "确认" in msg
               for level, msg in logs)


def test_controller_disconnect_backoff_resets_after_wired_inactive(mod):
    now = [0.0]
    adapters = {
        "以太网 2": {"state": "connected", "ip": "10.0.0.2"},
        "WLAN": {"state": "connected", "ip": "10.200.1.5"},
    }
    disconnect_calls = []
    logs = []
    controller = mod.WindowsFailoverController(
        adapter_fn=lambda: adapters,
        wlan_detail_fn=lambda: {"connected": True, "ssid": "i-NAU"},
        evaluate_fn=lambda *_a, **_kw: (mod.LINK_HEALTHY, "ok"),
        disconnect_fn=lambda: disconnect_calls.append(1) or False,
        probe_fn=lambda *_a, **_kw: (True, "204"),
        now_fn=lambda: now[0],
        metric_fn=lambda *_a: None, cleanup_fn=lambda *_a: None,
        sleep_fn=lambda _d: None, logger=lambda *args: logs.append(args))
    settings = _settings(
        mod, WIRED_STABLE_CYCLES=1,
        RELEASE_WLAN_SESSION_ON_WIRED_HEALTHY=False,
        DISCONNECT_WLAN_WHEN_WIRED_HEALTHY=True)

    assert controller.step(settings) is True
    assert disconnect_calls == [1]
    assert any(level == "WARN" and "断开" in msg and "失败" in msg
               for level, msg in logs)

    adapters["以太网 2"] = {"state": "disconnected", "ip": None}
    assert controller.step(settings) is True
    adapters["以太网 2"] = {"state": "connected", "ip": "10.0.0.2"}
    assert controller.step(settings) is True
    assert disconnect_calls == [1, 1]


def test_controller_degraded_pending_preserves_wired_healthy_cycles(mod):
    adapters = {
        "以太网 2": {"state": "connected", "ip": "10.0.0.2"},
        "WLAN": {"state": "connected", "ip": "10.200.1.5"},
    }
    wired_states = iter([
        mod.LINK_HEALTHY, mod.LINK_DNS_DEGRADED, mod.LINK_HEALTHY,
    ])
    disconnect_calls = []

    def evaluate(_portal, ip, *_args, **_kwargs):
        if ip == "10.0.0.2":
            return next(wired_states), "fake"
        return mod.LINK_HEALTHY, "fake"

    controller = mod.WindowsFailoverController(
        adapter_fn=lambda: adapters,
        wlan_detail_fn=lambda: {"connected": True, "ssid": "i-NAU"},
        evaluate_fn=evaluate,
        disconnect_fn=lambda: disconnect_calls.append(1) or True,
        probe_fn=lambda *_a, **_kw: (True, "204"),
        metric_fn=lambda *_a: None, cleanup_fn=lambda *_a: None,
        sleep_fn=lambda _d: None, logger=lambda *_a: None)
    settings = _settings(
        mod, WIRED_STABLE_CYCLES=2,
        RELEASE_WLAN_SESSION_ON_WIRED_HEALTHY=False,
        DISCONNECT_WLAN_WHEN_WIRED_HEALTHY=True)

    assert controller.step(settings) is True
    assert controller.wired_healthy_cycles == 1
    assert controller.step(settings) is True
    assert controller._degraded_pending is True
    assert controller.wired_healthy_cycles == 1
    assert disconnect_calls == []
    assert controller.step(settings) is True
    assert controller.wired_healthy_cycles == 2
    assert disconnect_calls == [1]


def test_check_portal_online_passes_account_for_nat_target(mod, monkeypatch):
    import json

    def make_transport(user_account):
        row = {
            "online_ip": "10.100.104.133",
            "online_mac": "aabbccddeeff",
            "user_account": user_account,
        }
        body = "cb(" + json.dumps({"result": 1, "total": 1, "list": [row]}) + ")"
        return lambda *_a, **_kw: (200, body, "")

    orig_http_get = mod.nau_core.http_get
    try:
        monkeypatch.setattr(mod.nau_core, "http_get", make_transport("my-user"))
        state_own, row_own, _reason = mod.check_portal_online(
            "10.255.252.12", "192.168.220.10",
            bind_source=True, settings=_settings(mod, USERNAME="my-user"))
        assert state_own == mod.SESSION_ACTIVE
        assert row_own and row_own["online_ip"] == "10.100.104.133"

        monkeypatch.setattr(mod.nau_core, "http_get", make_transport("other-user"))
        state_other, row_other, _reason2 = mod.check_portal_online(
            "10.255.252.12", "192.168.220.10",
            bind_source=True, settings=_settings(mod, USERNAME="my-user"))
        assert state_other == mod.NO_SESSION
        assert row_other is None
    finally:
        monkeypatch.setattr(mod.nau_core, "http_get", orig_http_get)


# ---------------------------------------------------------------------------
# 多点独立外网真实探针 + 防死循环 CIRCUIT_OPEN 熔断与切换上限
# ---------------------------------------------------------------------------


def test_windows_multi_probe_second_endpoint_succeeds_and_all_fail(mod):
    seen = []

    def probe_second_ok(url, source_ip=None, timeout=8):
        seen.append((url, source_ip))
        if "first" in url:
            return False, "timeout"
        return True, "external probe 204 OK"

    ok, reason = mod.check_external_probes(
        ("http://first.invalid/204", "http://second.invalid/204"),
        source_ip="10.0.0.2", probe_fn=probe_second_ok,
    )
    assert ok is True
    assert "http://second.invalid/204" in reason
    assert "http://first.invalid/204" in reason
    assert seen == [
        ("http://first.invalid/204", "10.0.0.2"),
        ("http://second.invalid/204", "10.0.0.2"),
    ]

    ok_all, reason_all = mod.check_external_probes(
        ("http://first.invalid/204", "http://second.invalid/204"),
        source_ip="10.0.0.2", probe_fn=lambda url, **_kw: (False, "down"),
    )
    assert ok_all is False
    assert "http://first.invalid/204" in reason_all
    assert "http://second.invalid/204" in reason_all


def test_windows_load_settings_detect_urls_and_guard_keys(mod, monkeypatch, tmp_path):
    monkeypatch.setattr(mod, "load_env", lambda: None)
    monkeypatch.setattr(mod, "get_script_dir", lambda: str(tmp_path))
    monkeypatch.setattr(mod, "get_default_user_dir", lambda: str(tmp_path))
    monkeypatch.delenv("NAU_DETECT_URLS", raising=False)
    monkeypatch.delenv("NAU_DETECT_URL", raising=False)

    (tmp_path / "config.ini").write_text(
        "[failover]\nmax_switches_per_window = 2\ncircuit_open_seconds = 600\n",
        encoding="utf-8",
    )
    cfg = mod.load_settings()
    assert len(cfg["DETECT_URLS"]) >= 2
    assert cfg["DETECT_URL"] == cfg["DETECT_URLS"][0]
    assert cfg["MAX_SWITCHES_PER_WINDOW"] == 2
    assert cfg["CIRCUIT_OPEN_SECONDS"] == 600

    monkeypatch.setenv("NAU_DETECT_URL", "http://legacy.invalid/204")
    cfg_legacy = mod.load_settings()
    assert cfg_legacy["DETECT_URLS"] == ("http://legacy.invalid/204",)
    assert cfg_legacy["DETECT_URL"] == "http://legacy.invalid/204"


def test_windows_login_guard_switch_limit_and_circuit_open_recovery(mod):
    now = [0.0]
    logs = []
    guard = mod.WindowsLoginGuard(
        login_window_seconds=600, max_logins_per_window=3,
        max_switches_per_window=2, circuit_open_seconds=600,
        now_fn=lambda: now[0], sleep_fn=lambda _d: None,
        random_fn=lambda _a, _b: 0, logger=lambda *args: logs.append(args),
    )
    assert guard.can_switch("wlan")[0] is True
    guard.record_switch()
    assert guard.can_switch("wired")[0] is True
    guard.record_switch()
    allowed, reason = guard.can_switch("wlan")
    assert allowed is False
    assert "CIRCUIT_OPEN" in reason
    assert guard.circuit_open is True
    assert any("CIRCUIT_OPEN" in msg for _lvl, msg in logs)

    # 冷却期内禁止登录和切换
    now[0] += 100
    assert guard.can_login("wired")[0] is False
    assert guard.can_switch("wired")[0] is False

    # 物理链路/IP 恢复事件提前解除熔断
    assert guard.notify_link_reconnected("wired", "10.0.0.2", "10.0.0.99") is True
    assert guard.circuit_open is False
    assert guard.can_login("wired")[0] is True


def test_windows_controller_circuit_open_skips_and_recovers_on_ip_change(mod):
    now = [0.0]
    logs = []
    adapters = {
        "以太网 2": {"state": "connected", "ip": "10.0.0.2"},
        "WLAN": {"state": "disconnected", "ip": None},
    }
    eval_calls = []
    guard = mod.WindowsLoginGuard(
        login_window_seconds=600, max_logins_per_window=3,
        max_switches_per_window=2, circuit_open_seconds=600,
        now_fn=lambda: now[0], sleep_fn=lambda _d: None,
        random_fn=lambda _a, _b: 0, logger=lambda *args: logs.append(args),
    )
    controller = mod.WindowsFailoverController(
        guard=guard, now_fn=lambda: now[0],
        adapter_fn=lambda: adapters,
        wlan_detail_fn=lambda: {"connected": False, "ssid": None},
        evaluate_fn=lambda _p, ip, *_a, **_kw: (eval_calls.append(ip) or mod.LINK_HEALTHY, "ok"),
        metric_fn=lambda *_a: None, cleanup_fn=lambda *_a: None,
        sleep_fn=lambda _d: None, logger=lambda *args: logs.append(args),
    )
    settings = _settings(mod)

    # 先正常初始化一次记录 _last_eth_ip
    assert controller.step(settings) is True
    guard._open_circuit("test_forced_open")
    eval_calls.clear()

    # 冷却期内且 IP 未变 -> 静默跳过探测与认证
    now[0] += 30
    assert controller.step(settings) is False
    assert eval_calls == []
    assert any("CIRCUIT_OPEN" in msg for _lvl, msg in logs)

    # 物理网卡 IP 发生变化 -> 提前解除熔断并执行单次恢复探测
    now[0] += 10
    adapters["以太网 2"] = {"state": "connected", "ip": "10.0.0.55"}
    assert controller.step(settings) is True
    assert guard.circuit_open is False
    assert eval_calls == ["10.0.0.55"]


def test_windows_source_remains_python38_compatible():
    import ast
    source = (ROOT / "nau_autologin.pyw").read_text(encoding="utf-8")
    ast.parse(source, feature_version=(3, 8))
