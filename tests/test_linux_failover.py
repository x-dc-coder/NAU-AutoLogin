# -*- coding: utf-8 -*-
"""Issue #2: 纯内存双通道状态机与源 IP 隔离测试，不访问真实网络。"""
import ast
import importlib.util
import os
from pathlib import Path
from types import SimpleNamespace
import pytest

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def mod():
    spec = importlib.util.spec_from_file_location(
        "nau_keepalive_failover_test", ROOT / "linux" / "nau_keepalive.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def failover_policy(mod, **overrides):
    values = dict(
        enabled=True, primary_iface="eth0", backup_iface="wlan0",
        check_interval=5, fail_threshold=2, link_fail_threshold=2,
        auth_fail_threshold=2, wired_stable_cycles=2, auto_failback=True,
        cooldown_seconds=10, max_cooldown_seconds=40,
        ban_cooldown_seconds=20, max_ban_cooldown_seconds=80,
        manage_route_metric=False, login_jitter_seconds=0)
    values.update(overrides)
    return mod.FailoverSettings(**values)


def settings(mod, **overrides):
    values = dict(
        portal_ip="10.255.252.12", check_interval=5,
        detect_url="http://probe.invalid/generate_204", detect_url_v6="",
        username="test", password="test", iface="",
        failover=failover_policy(mod))
    values.update(overrides)
    return mod.Settings(**values)


class Clock:
    def __init__(self):
        self.value = 0.0

    def __call__(self):
        return self.value

    def advance(self, seconds):
        self.value += seconds


class FakeNetwork:
    """可编程网卡/探针/门户/认证环境，同时记录全部源 IP。"""

    def __init__(self, mod, monkeypatch):
        self.mod = mod
        self.ips = {"eth0": "10.0.0.2", "wlan0": "10.0.0.3"}
        self.probes = {}
        self.online = {}
        self.outcomes = {}
        self.calls = []
        self.routes = {}
        self.ipv6 = {}
        self.logout_calls = []
        monkeypatch.setattr(mod, "_iface_ipv4", lambda iface: self.ips.get(iface))
        monkeypatch.setattr(mod, "probe_internet", self.probe)
        monkeypatch.setattr(mod, "portal_login_ex", self.login)
        monkeypatch.setattr(mod.nau_core, "is_online", self.check_online)
        monkeypatch.setattr(mod.nau_core, "route_dev_for", self.route)
        monkeypatch.setattr(mod.nau_core, "local_ipv6_for", self.local_ipv6)
        monkeypatch.setattr(mod.nau_core, "local_ip_for",
                            lambda _ip: pytest.fail("双通道禁止使用默认路由 local_ip_for"))
        monkeypatch.setattr(mod.nau_core, "logout", self.logout)

    def logout(self, *args, **kwargs):
        self.logout_calls.append((args, kwargs))
        return True, "released"

    def probe(self, url, portal_ip, **kwargs):
        self.calls.append(("probe", kwargs.get("source_ip"), kwargs))
        value = self.probes.get(kwargs.get("source_ip"), (False, "probe failed"))
        return value(kwargs.get("source_ip")) if callable(value) else value

    def check_online(self, ip, **kwargs):
        self.calls.append(("online", ip, kwargs))
        return bool(self.online.get(ip)), None, "fake online_list"

    def login(self, cfg, ip):
        self.calls.append(("login", ip, {}))
        value = self.outcomes.get(ip, self.mod.LoginOutcome(
            ok=True, verified=True, message="fake verified"))
        if isinstance(value, Exception):
            raise value
        return value

    def route(self, target, source_ip=None):
        self.calls.append(("route", source_ip, {}))
        return self.routes.get(source_ip, "")

    def local_ipv6(self, ip):
        return self.ipv6.get(ip, "")

    def make_controller(self, clock, **overrides):
        return self.mod.FailoverController(settings(self.mod, **overrides), now_fn=clock)


def test_primary_healthy_does_not_login_backup(mod, monkeypatch, capsys):
    clock = Clock()
    net = FakeNetwork(mod, monkeypatch)
    net.probes["10.0.0.2"] = (True, "204")
    controller = net.make_controller(clock)
    assert controller.run_once() is True
    assert controller.active_role == "primary"
    assert controller.channels["backup"].state is mod.ChannelState.STANDBY
    assert not [call for call in net.calls if call[0] == "login"]
    assert "外网连通" in capsys.readouterr().out


def test_nat_primary_portal_recovery_triggers_login_failback(mod, monkeypatch):
    clock = Clock()
    net = FakeNetwork(mod, monkeypatch)
    net.ips["eth0"] = None
    controller = net.make_controller(clock, failover=failover_policy(
        mod, link_fail_threshold=1, wired_stable_cycles=2))
    assert controller.run_once() is True
    clock.advance(10)
    net.ips["eth0"] = "192.168.2.20"
    net.probes["10.0.0.3"] = (True, "204")

    assert controller.run_once() is True
    assert controller.active_role == "backup"
    assert controller.channels["primary"].stable_cycles == 1
    assert not [call for call in net.calls if call[0] == "login" and call[1] == "192.168.2.20"]
    assert controller.run_once() is True
    assert controller.active_role == "primary"
    assert len([call for call in net.calls
                if call[0] == "login" and call[1] == "192.168.2.20"]) == 1


def test_nat_primary_portal_transport_error_does_not_count_as_recovery(mod, monkeypatch):
    clock = Clock()
    net = FakeNetwork(mod, monkeypatch)
    net.ips["eth0"] = None
    controller = net.make_controller(clock, failover=failover_policy(
        mod, link_fail_threshold=1))
    controller.run_once()
    clock.advance(10)
    net.ips["eth0"] = "192.168.2.20"
    net.probes["10.0.0.3"] = (True, "204")
    monkeypatch.setattr(mod.nau_core, "is_online",
                        lambda *_a, **_kw: (_ for _ in ()).throw(
                            mod.nau_core.TransportError("portal down")))
    assert controller.run_once() is True
    assert controller.channels["primary"].stable_cycles == 0
    assert controller.active_role == "backup"


def test_route_metrics_follow_switch_and_failback(mod, monkeypatch):
    clock = Clock()
    net = FakeNetwork(mod, monkeypatch)
    net.ips["eth0"] = None
    net.probes["10.0.0.3"] = (True, "204")
    cfg = settings(mod, failover=failover_policy(
        mod, link_fail_threshold=1, wired_stable_cycles=2,
        manage_route_metric=True))
    route_calls = []
    controller = mod.FailoverController(
        cfg, now_fn=clock,
        route_fn=lambda *args, **kwargs: route_calls.append((args, kwargs)))

    assert controller.run_once() is True
    assert controller.active_role == "backup"
    assert route_calls == [(("wlan0", "eth0"), {
        "active_metric": 600, "standby_metric": 700})]

    clock.advance(10)
    net.ips["eth0"] = "10.0.0.2"
    net.probes["10.0.0.2"] = (True, "204")
    assert controller.run_once() is True
    assert controller.active_role == "backup"
    assert controller.run_once() is True
    assert controller.active_role == "primary"
    assert route_calls[-1] == (("eth0", "wlan0"), {
        "active_metric": 100, "standby_metric": 700})


def test_route_metrics_disabled_does_not_call_route_fn(mod, monkeypatch):
    clock = Clock()
    net = FakeNetwork(mod, monkeypatch)
    net.probes["10.0.0.2"] = (True, "204")
    controller = mod.FailoverController(
        settings(mod), now_fn=clock,
        route_fn=lambda *args, **kwargs: pytest.fail("路由管理关闭时不得调用"))
    assert controller.run_once() is True


def test_route_metrics_permission_denied_is_not_cached(mod, monkeypatch, capsys):
    clock = Clock()
    net = FakeNetwork(mod, monkeypatch)
    net.probes["10.0.0.2"] = (True, "204")
    calls = []

    def denied(*_args, **_kwargs):
        calls.append(1)
        raise RuntimeError("RTNETLINK answers: Operation not permitted")

    cfg = settings(mod, failover=failover_policy(mod, manage_route_metric=True))
    controller = mod.FailoverController(cfg, now_fn=clock, route_fn=denied)
    assert controller.run_once() is True
    controller._ensure_route_metrics(controller.channels["primary"])
    assert len(calls) == 2
    assert controller._applied_route_signature is None
    output = capsys.readouterr().out
    assert "CAP_NET_ADMIN" in output
    assert "整机默认出口未切换" in output


def test_apply_route_metrics_keeps_lowest_gateway_and_warns_competition(mod, monkeypatch, capsys):
    calls = []

    def run(cmd):
        calls.append(cmd)
        if cmd[1:3] == ["route", "show"]:
            return ("default via 192.168.2.1 dev eth0 metric 900\n"
                    "default via 192.168.2.2 dev eth0 metric 100\n"
                    "default via 10.0.0.1 dev tailscale0\n")
        return ""

    monkeypatch.setattr(mod, "_run_route_command", run)
    assert mod.apply_route_metrics(
        "wlan0", "eth0", active_metric=600, standby_metric=700) is True
    assert ["ip", "route", "replace", "default", "via", "192.168.2.2",
            "dev", "eth0", "metric", "700"] in calls
    assert ["ip", "route", "del", "default", "dev", "eth0", "metric", "100"] in calls
    assert ["ip", "route", "del", "default", "via", "192.168.2.1",
            "dev", "eth0", "metric", "900"] in calls
    output = capsys.readouterr().out
    assert "竞争" in output
    assert "tailscale0" in output and "10.0.0.1" in output and "metric=0" in output


def test_apply_route_metrics_permission_denied_logs_degradation(mod, monkeypatch, capsys):
    def run(cmd):
        if cmd[1:3] == ["route", "show"]:
            return "default via 10.0.0.1 dev eth0 metric 100\n"
        raise RuntimeError("RTNETLINK answers: EPERM")

    monkeypatch.setattr(mod, "_run_route_command", run)
    assert mod.apply_route_metrics(
        "eth0", "wlan0", active_metric=100, standby_metric=700) is False
    output = capsys.readouterr().out
    assert "CAP_NET_ADMIN" in output and "整机默认出口未切换" in output
    assert "路由 metric 已更新" not in output


def test_release_backup_session_only_marks_confirmed_success(mod, monkeypatch):
    clock = Clock()
    net = FakeNetwork(mod, monkeypatch)
    controller = net.make_controller(clock)
    backup = controller.channels["backup"]
    backup.ip = "10.0.0.3"
    results = iter([(False, "unconfirmed"), (True, "released")])
    calls = []

    def logout(*_a, **_kw):
        calls.append(1)
        return next(results)

    monkeypatch.setattr(mod.nau_core, "logout", logout)
    controller._release_backup_session_once(backup)
    assert controller._released_backup_ip is None
    controller._release_backup_session_once(backup)
    assert controller._released_backup_ip == "10.0.0.3"
    controller._release_backup_session_once(backup)
    assert len(calls) == 2


def test_release_backup_session_returns_false_without_mac_or_core(mod, monkeypatch):
    clock = Clock()
    net = FakeNetwork(mod, monkeypatch)
    controller = net.make_controller(clock)
    backup = controller.channels["backup"]
    backup.ip = "10.0.0.3"
    monkeypatch.setattr(mod.nau_core, "mac_for_ip", lambda _ip: "")
    assert controller._release_backup_session(backup) is False
    monkeypatch.setattr(mod, "nau_core", None)
    assert controller._release_backup_session(backup) is False


def test_physical_ipv4_prefers_wired_over_wireless(mod, monkeypatch, tmp_path):
    for name in ("wlan0", "eth0"):
        (tmp_path / name / "device").mkdir(parents=True)
    monkeypatch.setattr(mod, "Path", lambda _path: tmp_path)
    monkeypatch.setattr(mod, "_iface_ipv4", lambda name: {
        "wlan0": "10.0.0.3", "eth0": "192.168.2.2"}[name])
    assert mod._find_physical_ipv4() == "192.168.2.2"


def test_vendor_injection_detects_both_layouts_without_duplicates(mod, tmp_path):
    root = tmp_path / "repo"
    nested = root / "linux"
    vendor = root / "vendor"
    vendor.mkdir(parents=True)
    nested.mkdir()
    paths = [str(tmp_path / "explicit")]
    assert mod._inject_vendor_paths([root, nested], paths) == [str(vendor)]
    assert str(vendor) not in mod._inject_vendor_paths([root, nested], paths)


def test_check_auth_dependencies_reports_each_failure(mod):
    seen = []

    def importer(name):
        seen.append(name)
        if name in ("PIL.Image", "cv2"):
            raise ImportError("missing " + name)
        return object()

    status = mod.check_auth_dependencies(importer)
    assert seen == ["requests", "Crypto.Cipher.AES", "PIL.Image", "ddddocr", "onnxruntime", "cv2"]
    assert [item[0] for item in status if not item[1]] == ["PIL.Image", "cv2"]
    assert all("missing" in item[2] for item in status if not item[1])


def test_check_deps_cli_does_not_require_credentials(mod, monkeypatch):
    monkeypatch.setattr(mod, "check_auth_dependencies",
                        lambda _fn=None: [("requests", False, "missing")])
    assert mod.main(["--check-deps"]) == 1
    monkeypatch.setattr(mod, "check_auth_dependencies",
                        lambda _fn=None: [("requests", True, "")])
    assert mod.main(["--check-deps"]) == 0


def test_dynamic_user_config_dirs_are_used_without_home(mod, monkeypatch, tmp_path):
    explicit = tmp_path / "explicit"
    configured = tmp_path / "configured"
    explicit.mkdir()
    configured.mkdir()
    for directory in (explicit, configured):
        (directory / ".env").write_text("NAU_CONFIG_TEST=1\n", encoding="utf-8")
        (directory / "config.ini").write_text("[portal]\niface=eth0\n", encoding="utf-8")
    monkeypatch.setenv("NAU_CONFIG_DIR", str(explicit))
    monkeypatch.setenv("CONFIGURATION_DIRECTORY", str(configured))
    path_type = type(tmp_path)

    class NoHomePath(path_type):
        @classmethod
        def home(cls):
            raise RuntimeError("ProtectHome=yes")

    monkeypatch.setattr(mod, "Path", NoHomePath)
    monkeypatch.setenv("NAU_USERNAME", "u")
    monkeypatch.setenv("NAU_PASSWORD", "p")
    monkeypatch.delenv("NAU_CONFIG_TEST", raising=False)
    mod.load_env()
    assert os.environ["NAU_CONFIG_TEST"] == "1"
    assert mod.load_settings().iface == "eth0"


def test_apply_route_metrics_only_updates_specified_interfaces(mod, monkeypatch):
    calls = []

    def run(cmd):
        calls.append(cmd)
        if cmd[1:3] == ["route", "show"]:
            return ("default via 192.168.2.1 dev eth0 metric 100\n"
                    "default via 10.0.0.1 dev wlan0 metric 600\n"
                    "default via 10.0.0.2 dev tun0 metric 1\n")
        return ""

    monkeypatch.setattr(mod, "_run_route_command", run)
    assert mod.apply_route_metrics(
        "wlan0", "eth0", active_metric=600, standby_metric=700) is True
    assert calls[1:] == [
        ["ip", "route", "replace", "default", "via", "10.0.0.1",
         "dev", "wlan0", "metric", "600"],
        ["ip", "route", "replace", "default", "via", "192.168.2.1",
         "dev", "eth0", "metric", "700"],
        ["ip", "route", "del", "default", "dev", "eth0", "metric", "100"],
    ]
    assert all("tun0" not in cmd for cmd in calls)


def test_apply_route_metrics_warns_when_old_route_cleanup_fails(mod, monkeypatch, capsys):
    def run(cmd):
        if cmd[1:3] == ["route", "show"]:
            return "default via 10.200.0.1 dev wlan0 proto dhcp src 10.200.57.125 metric 600\n"
        if cmd[1:4] == ["route", "del", "default"]:
            raise RuntimeError("old route still managed by NetworkManager")
        return ""

    monkeypatch.setattr(mod, "_run_route_command", run)
    assert mod.apply_route_metrics(
        "wlan0", "eth0", active_metric=700, standby_metric=700) is False
    output = capsys.readouterr().out
    assert "WARN" in output
    assert "旧默认路由 metric 600" in output
    assert "NetworkManager" in output


def test_login_jitter_rechecks_probe_and_skips_login(mod, monkeypatch):
    clock = Clock()
    net = FakeNetwork(mod, monkeypatch)
    primary_checks = []

    def primary_probe(_ip):
        primary_checks.append(_ip)
        return (False, "before other host login") if len(primary_checks) == 1 else (True, "204")

    net.probes["10.0.0.2"] = primary_probe
    cfg = settings(mod, failover=failover_policy(mod, login_jitter_seconds=5))
    sleeps = []
    controller = mod.FailoverController(
        cfg, now_fn=clock, route_fn=None,
        sleep_fn=lambda delay: sleeps.append(delay), random_fn=lambda _a, _b: 5)

    assert controller.run_once() is True
    assert controller.active_role == "primary"
    assert sleeps == [5]
    assert len(primary_checks) == 2
    assert not [call for call in net.calls if call[0] == "login"]
    assert controller.login_times == []


def test_login_jitter_still_logs_in_when_recheck_fails(mod, monkeypatch):
    clock = Clock()
    net = FakeNetwork(mod, monkeypatch)
    cfg = settings(mod, failover=failover_policy(mod, login_jitter_seconds=2))
    controller = mod.FailoverController(
        cfg, now_fn=clock, route_fn=None,
        sleep_fn=lambda _delay: None, random_fn=lambda _a, _b: 1)
    assert controller.run_once() is True
    assert len([call for call in net.calls if call[0] == "login"]) == 1
    assert len(controller.login_times) == 1


def test_link_down_switches_and_logs_portal_success(mod, monkeypatch, capsys):
    clock = Clock()
    net = FakeNetwork(mod, monkeypatch)
    cfg = settings(mod, failover=failover_policy(mod, 
        enabled=True, primary_iface="eth0", backup_iface="wlan0",
        link_fail_threshold=1))
    net.ips["eth0"] = None
    controller = net.make_controller(clock, failover=cfg.failover)
    assert controller.run_once() is True
    assert controller.active_role == "backup"
    assert controller.channels["primary"].state is mod.ChannelState.COOLDOWN
    assert ("login", "10.0.0.3", {}) in net.calls
    assert "门户登录成功" in capsys.readouterr().out


def test_upstream_degraded_waits_threshold_without_login(mod, monkeypatch):
    clock = Clock()
    net = FakeNetwork(mod, monkeypatch)
    net.online["10.0.0.2"] = True
    cfg = settings(mod, failover=failover_policy(mod, 
        enabled=True, primary_iface="eth0", backup_iface="wlan0",
        fail_threshold=2))
    controller = net.make_controller(clock, failover=cfg.failover)
    assert controller.run_once() is False
    assert controller.active_role == "primary"
    assert controller.run_once() is True
    assert controller.active_role == "backup"
    assert not [call for call in net.calls if call[0] == "login" and call[1] == "10.0.0.2"]
    assert [call[1] for call in net.calls if call[0] == "probe"] == [
        "10.0.0.2", "10.0.0.2", "10.0.0.3"]


def test_cooldown_prevents_flapping_and_backoff_doubles(mod, monkeypatch):
    clock = Clock()
    net = FakeNetwork(mod, monkeypatch)
    net.online["10.0.0.2"] = True
    net.online["10.0.0.3"] = True
    net.probes["10.0.0.3"] = (True, "204")
    cfg = settings(mod, failover=failover_policy(mod, 
        enabled=True, primary_iface="eth0", backup_iface="wlan0",
        fail_threshold=1, link_fail_threshold=1,
        cooldown_seconds=100, max_cooldown_seconds=400))
    controller = net.make_controller(clock, failover=cfg.failover)
    assert controller.run_once() is True
    assert controller.active_role == "backup"
    assert controller.channels["primary"].state is mod.ChannelState.COOLDOWN
    assert controller.channels["primary"].cooldown_until - clock() == 100
    # 主通道仍在冷却期内，备通道失败不得提前探测或切回主通道。
    net.probes["10.0.0.3"] = (False, "down")
    net.calls.clear()
    assert controller.run_once() is False
    assert controller.active_role == "backup"
    assert controller.channels["backup"].cooldown_until - clock() == 100
    assert controller.channels["primary"].cooldown_until == 100
    assert not [call for call in net.calls if call[1] == "10.0.0.2"]
    # 仅推进 50s：双通道都未到期，绝不触发探测。
    clock.advance(50)
    net.calls.clear()
    assert controller.run_once() is False
    assert not net.calls
    # 推进至 t=100：备通道到期再探测仍失败，冷却指数翻倍为 200s；主通道到期且恢复健康则切回。
    clock.advance(50)
    net.probes["10.0.0.2"] = (True, "204")
    assert controller.run_once() is True
    assert controller.active_role == "primary"
    assert controller.channels["primary"].cooldown_streak == 0
    assert controller.channels["backup"].cooldown_until - clock() == 200


def test_auto_failback_debounces_and_rolls_back_failed_trial(mod, monkeypatch):
    clock = Clock()
    net = FakeNetwork(mod, monkeypatch)
    net.ips["eth0"] = None
    cfg = settings(mod, failover=failover_policy(mod, 
        enabled=True, primary_iface="eth0", backup_iface="wlan0",
        link_fail_threshold=1, auth_fail_threshold=1,
        wired_stable_cycles=2, auto_failback=True))
    controller = net.make_controller(clock, failover=cfg.failover)
    assert controller.run_once() is True
    clock.advance(10)
    net.ips["eth0"] = "10.0.0.2"
    net.probes["10.0.0.2"] = (True, "204")
    net.probes["10.0.0.3"] = (True, "204")
    assert controller.run_once() is True
    assert controller.active_role == "backup"
    assert controller.channels["primary"].state is mod.ChannelState.STANDBY
    # 主通道探测失败会清空防抖计数，恢复健康后重新累计。
    net.probes["10.0.0.2"] = (False, "down")
    assert controller.run_once() is True
    assert controller.channels["primary"].stable_cycles == 0
    net.probes["10.0.0.2"] = (True, "204")
    assert controller.run_once() is True
    assert controller.active_role == "backup"
    # 防抖复核健康后，同轮试切换探测失败 => 封禁并回滚。
    primary_probe_calls = []

    def trial_probe(_ip):
        primary_probe_calls.append(_ip)
        return (True, "204") if len(primary_probe_calls) == 1 else (False, "down")

    net.probes["10.0.0.2"] = trial_probe
    net.outcomes["10.0.0.2"] = mod.LoginOutcome(
        ok=True, verified=False, message="ticket", verify_reason="offline")
    assert controller.run_once() is True
    assert controller.active_role == "backup"
    assert controller.channels["primary"].state is mod.ChannelState.BANNED
    assert controller.channels["backup"].state is mod.ChannelState.ACTIVE
    assert controller.channels["primary"].ban_until - clock() == 20


def test_auto_failback_success_after_stable_cycles(mod, monkeypatch):
    clock = Clock()
    net = FakeNetwork(mod, monkeypatch)
    net.ips["eth0"] = None
    cfg = settings(mod, failover=failover_policy(mod, 
        enabled=True, primary_iface="eth0", backup_iface="wlan0",
        link_fail_threshold=1, wired_stable_cycles=2, auto_failback=True))
    controller = net.make_controller(clock, failover=cfg.failover)
    controller.run_once()
    clock.advance(10)
    net.ips["eth0"] = "10.0.0.2"
    net.probes["10.0.0.2"] = (True, "204")
    net.probes["10.0.0.3"] = (True, "204")
    assert controller.run_once() is True
    assert controller.active_role == "backup"
    assert controller.run_once() is True
    assert controller.active_role == "primary"
    assert controller.channels["backup"].state is mod.ChannelState.STANDBY


def test_auto_failback_disabled_keeps_healthy_backup(mod, monkeypatch):
    clock = Clock()
    net = FakeNetwork(mod, monkeypatch)
    net.ips["eth0"] = None
    cfg = settings(mod, failover=failover_policy(mod, 
        enabled=True, primary_iface="eth0", backup_iface="wlan0",
        link_fail_threshold=1, auto_failback=False))
    controller = net.make_controller(clock, failover=cfg.failover)
    controller.run_once()
    clock.advance(10)
    net.ips["eth0"] = "10.0.0.2"
    net.probes["10.0.0.2"] = (True, "204")
    net.probes["10.0.0.3"] = (True, "204")
    for _ in range(5):
        assert controller.run_once() is True
        assert controller.active_role == "backup"
        assert controller.channels["primary"].state is mod.ChannelState.STANDBY


def test_verified_false_ban_threshold_and_exponential_ban(mod, monkeypatch):
    clock = Clock()
    net = FakeNetwork(mod, monkeypatch)
    net.outcomes["10.0.0.2"] = mod.LoginOutcome(
        ok=True, verified=False, message="ticket", verify_reason="offline")
    net.probes["10.0.0.3"] = (True, "204")
    cfg = settings(mod, failover=failover_policy(mod, 
        enabled=True, primary_iface="eth0", backup_iface="wlan0",
        fail_threshold=1, auth_fail_threshold=2,
        ban_cooldown_seconds=20, max_ban_cooldown_seconds=80))
    controller = net.make_controller(clock, failover=cfg.failover)
    assert controller.run_once() is False
    assert controller.active_role == "primary"
    assert controller.run_once() is True
    assert controller.active_role == "backup"
    banned = controller.channels["primary"]
    assert banned.state is mod.ChannelState.BANNED
    assert banned.ban_until - clock() == 20
    # 主通道封禁未到期时，即使备通道达到故障阈值也不得探测或切回主通道。
    net.probes["10.0.0.3"] = (False, "down")
    net.online["10.0.0.3"] = True
    net.calls.clear()
    assert controller.run_once() is False
    assert controller.active_role == "backup"
    assert not [call for call in net.calls if call[1] == "10.0.0.2"]
    assert banned.ban_until - clock() == 20
    # 到期后主通道被探测并连续再次触发封禁，退避由 20s 指数增长为 40s、80s。
    clock.advance(20)
    assert controller.run_once() is False
    assert banned.state is mod.ChannelState.BANNED
    assert banned.ban_until - clock() == 40
    # 备通道此前已进入 100s 冷却；推进 40s 后仅主通道到期，自然再次封禁并翻倍为 80s。
    clock.advance(40)
    assert controller.run_once() is False
    assert banned.state is mod.ChannelState.BANNED
    assert banned.ban_until - clock() == 80


def test_expired_active_channel_can_login_to_recover(mod, monkeypatch):
    clock = Clock()
    net = FakeNetwork(mod, monkeypatch)
    net.outcomes["10.0.0.2"] = mod.LoginOutcome(
        ok=False, verified=False, message="temp error")
    net.outcomes["10.0.0.3"] = mod.LoginOutcome(
        ok=False, verified=False, message="temp error")
    cfg = settings(mod, failover=failover_policy(mod,
        enabled=True, primary_iface="eth0", backup_iface="wlan0",
        auth_fail_threshold=1, cooldown_seconds=100, max_cooldown_seconds=400))
    controller = net.make_controller(clock, failover=cfg.failover)
    assert controller.run_once() is False
    assert controller.channels["primary"].state is mod.ChannelState.COOLDOWN
    assert controller.channels["backup"].state is mod.ChannelState.COOLDOWN
    # 冷却到期后 active 通道恢复为 PROBING，应允许执行登录恢复而非直接再次冷却。
    clock.advance(100)
    net.outcomes["10.0.0.2"] = mod.LoginOutcome(
        ok=True, verified=True, message="ok")
    net.calls.clear()
    assert controller.run_once() is True
    assert controller.active_role == "primary"
    assert controller.channels["primary"].state is mod.ChannelState.ACTIVE
    assert controller.channels["primary"].cooldown_streak == 0
    assert [call for call in net.calls if call[0] == "login" and call[1] == "10.0.0.2"]


def test_auth_failure_cooldown_and_route_mismatch_warning(mod, monkeypatch, capsys):
    clock = Clock()
    net = FakeNetwork(mod, monkeypatch)
    net.outcomes["10.0.0.2"] = mod.LoginOutcome(
        ok=False, verified=False, message="captcha failed")
    net.routes["10.0.0.2"] = "tun0"
    net.probes["10.0.0.3"] = (True, "204")
    cfg = settings(mod, failover=failover_policy(mod, 
        enabled=True, primary_iface="eth0", backup_iface="wlan0",
        auth_fail_threshold=1))
    controller = net.make_controller(clock, failover=cfg.failover)
    assert controller.run_once() is True
    assert controller.channels["primary"].state is mod.ChannelState.COOLDOWN
    output = capsys.readouterr().out
    assert "可能串通道" in output
    assert "外网连通" in output
    assert all(call[2].get("source_ip") == call[1]
               for call in net.calls if call[0] in ("online", "probe"))


def test_global_login_window_breaker(mod, monkeypatch):
    clock = Clock()
    net = FakeNetwork(mod, monkeypatch)
    cfg = settings(mod, failover=failover_policy(mod, 
        enabled=True, primary_iface="eth0", backup_iface="wlan0",
        auth_fail_threshold=10))
    controller = net.make_controller(clock, failover=cfg.failover)
    net.outcomes["10.0.0.2"] = mod.LoginOutcome(ok=False, message="captcha")
    limit = mod.FailoverController.MAX_LOGINS_PER_WINDOW
    for _ in range(limit):
        controller.run_once()
    before = len([call for call in net.calls if call[0] == "login"])
    assert controller.run_once() is False
    after = len([call for call in net.calls if call[0] == "login"])
    assert before == after == limit
    clock.advance(mod.FailoverController.LOGIN_WINDOW_SECONDS + 1)
    controller.run_once()
    assert len([call for call in net.calls if call[0] == "login"]) == limit + 1


def _clear_failover_env(mod, monkeypatch):
    monkeypatch.setattr(mod, "load_env", lambda: None)
    for key in list(os.environ):
        if key.startswith("NAU_FAILOVER_") or key in ("NAU_IFACE", "NAU_USE_PROXY"):
            monkeypatch.delenv(key)
    monkeypatch.setenv("NAU_USERNAME", "test")
    monkeypatch.setenv("NAU_PASSWORD", "test")


def test_config_parsing_and_environment_override(mod, monkeypatch, tmp_path, capsys):
    _clear_failover_env(mod, monkeypatch)
    path = tmp_path / "config.ini"
    path.write_text("""[portal]
iface = eth0
check_interval = 7
[cas]
use_proxy = false
[failover]
enabled = true
backup_iface = wlan0
fail_threshold = 3
auto_failback = false
disconnect_wlan_when_wired_healthy = true
allow_override_other_ssid = true
""", encoding="utf-8")
    monkeypatch.setenv("NAU_FAILOVER_FAIL_THRESHOLD", "4")
    monkeypatch.setenv("NAU_FAILOVER_COOLDOWN_SECONDS", "45")
    loaded = mod.load_settings(path).failover
    assert loaded.enabled is True
    assert loaded.primary_iface == "eth0"
    assert loaded.backup_iface == "wlan0"
    assert loaded.check_interval == 7
    assert loaded.fail_threshold == 4
    assert loaded.cooldown_seconds == 45
    assert loaded.auto_failback is False
    assert capsys.readouterr().out.count("Windows 特有配置") == 2


def test_route_metric_and_jitter_config_defaults_and_overrides(mod, monkeypatch, tmp_path):
    _clear_failover_env(mod, monkeypatch)
    path = tmp_path / "config.ini"
    path.write_text("""[portal]
iface = eth0
[failover]
enabled = true
backup_iface = wlan0
primary_route_metric = 50
backup_route_metric = 500
degraded_route_metric = 800
login_jitter_seconds = 5
""", encoding="utf-8")
    loaded = mod.load_settings(path).failover
    assert loaded.manage_route_metric is True
    assert loaded.primary_route_metric == 50
    assert loaded.backup_route_metric == 500
    assert loaded.degraded_route_metric == 800
    assert loaded.login_jitter_seconds == 5

    monkeypatch.setenv("NAU_FAILOVER_MANAGE_ROUTE_METRIC", "false")
    monkeypatch.setenv("NAU_FAILOVER_LOGIN_JITTER_SECONDS", "2.5")
    loaded = mod.load_settings(path).failover
    assert loaded.manage_route_metric is False
    assert loaded.login_jitter_seconds == 2.5


def test_invalid_login_jitter_safely_disables_failover(mod, monkeypatch, tmp_path):
    _clear_failover_env(mod, monkeypatch)
    path = tmp_path / "config.ini"
    path.write_text("""[portal]
iface = eth0
[failover]
enabled = true
backup_iface = wlan0
login_jitter_seconds = nope
""", encoding="utf-8")
    assert mod.load_settings(path).failover.enabled is False


def test_disabled_failover_keeps_single_channel_login_jitter(mod, monkeypatch, tmp_path):
    _clear_failover_env(mod, monkeypatch)
    path = tmp_path / "config.ini"
    path.write_text("""[portal]
iface = wlan0
[failover]
enabled = false
login_jitter_seconds = 5
""", encoding="utf-8")
    assert mod.load_settings(path).failover.login_jitter_seconds == 5


def test_single_channel_jitter_skips_login_after_other_host_connects(mod, monkeypatch):
    _clear_failover_env(mod, monkeypatch)
    cfg = settings(mod, failover=failover_policy(
        mod, enabled=False, login_jitter_seconds=5))
    monkeypatch.setattr(mod, "detect_local_ip", lambda *_a, **_kw: "10.0.0.2")
    probes = []

    def probe(_settings, _ip):
        probes.append(_ip)
        return (False, "down") if len(probes) == 1 else (True, "204")

    sleeps = []
    monkeypatch.setattr(mod, "probe_internet_reason", probe)
    monkeypatch.setattr(mod.nau_core, "is_online", lambda *_a, **_kw: (False, None, "offline"))
    monkeypatch.setattr(mod, "portal_login_ex",
                        lambda *_a: pytest.fail("错峰复核已在线时不得登录"))
    monkeypatch.setattr(mod.time, "sleep", lambda delay: sleeps.append(delay))
    monkeypatch.setattr(mod.random, "uniform", lambda _a, _b: 5)
    assert mod.run_cycle(cfg) is mod.CycleResult.ONLINE
    assert probes == ["10.0.0.2", "10.0.0.2"]
    assert sleeps == [5]


@pytest.mark.parametrize("body", [
    "[portal]\niface = eth0\n",
    "[portal]\niface = eth0\n[failover]\nenabled = false\nbackup_iface = wlan0\n",
    "[portal]\n[failover]\nenabled = true\nbackup_iface = wlan0\n",
    "[portal]\niface = eth0\n[failover]\nenabled = true\nbackup_iface = eth0\n",
    "[portal]\niface = eth0\n[failover]\nenabled = true\nbackup_iface = wlan0\n[cas]\nuse_proxy = true\n",
    "[portal]\niface = eth0\ncheck_interval = 1\n[failover]\nenabled = true\nbackup_iface = wlan0\nfail_threshold = nope\n",
])
def test_invalid_or_missing_failover_safely_disables(mod, monkeypatch, tmp_path, body):
    _clear_failover_env(mod, monkeypatch)
    path = tmp_path / "config.ini"
    path.write_text(body, encoding="utf-8")
    loaded = mod.load_settings(path)
    assert loaded.failover.enabled is False
    assert loaded.failover.check_interval >= 5


def test_load_failover_clamps_max_below_base(mod, monkeypatch, tmp_path):
    _clear_failover_env(mod, monkeypatch)
    path = tmp_path / "config.ini"
    path.write_text("""[portal]
iface = eth0
[failover]
enabled = true
backup_iface = wlan0
cooldown_seconds = 180
max_cooldown_seconds = 60
ban_cooldown_seconds = 300
max_ban_cooldown_seconds = 120
""", encoding="utf-8")
    loaded = mod.load_settings(path).failover
    assert loaded.enabled is True
    assert loaded.max_cooldown_seconds == 180
    assert loaded.max_ban_cooldown_seconds == 300


def test_single_channel_settings_and_run_cycle_compatible(mod, monkeypatch):
    _clear_failover_env(mod, monkeypatch)
    login_calls = []

    class FakeAuthResult:
        ok = True
        detail = {"verified": True, "verify_reason": "online", "skipped": False}
        message = "ok"

    monkeypatch.setattr(mod, "detect_local_ip",
                        lambda portal_ip, iface="": "10.0.0.2" if iface == "wlan0" else None)
    monkeypatch.setattr(mod.nau_auth, "login",
                        lambda cfg, source_ip=None: login_calls.append((cfg.portal_ip, source_ip)) or FakeAuthResult())
    cfg = mod.Settings(portal_ip="10.0.0.1", check_interval=5,
                       detect_url="http://probe.invalid", detect_url_v6="",
                       username="test", password="test", iface="wlan0")
    monkeypatch.setattr(mod, "probe_internet_reason", lambda _s, ip: (True, "204"))
    assert mod.run_cycle(cfg) is mod.CycleResult.ONLINE
    outcome = mod.portal_login_ex(cfg, "10.0.0.2")
    assert outcome.ok is True
    assert outcome.verified is True
    assert mod.portal_login(cfg, "10.0.0.2") == (True, outcome.message, True)
    assert login_calls == [("10.0.0.1", "10.0.0.2"), ("10.0.0.1", "10.0.0.2")]


@pytest.mark.parametrize("healthy,expected", [(True, 0), (False, 1)])
def test_once_exit_codes(mod, monkeypatch, healthy, expected):
    cfg = settings(mod)
    monkeypatch.setattr(mod, "load_settings", lambda _path: cfg)
    monkeypatch.setattr(mod, "run_failover_once", lambda _cfg: healthy)
    assert mod.main(["--once"]) == expected
    cfg = settings(mod, failover=failover_policy(mod, enabled=False))
    monkeypatch.setattr(mod, "load_settings", lambda _path: cfg)
    monkeypatch.setattr(mod, "run_cycle", lambda _cfg: mod.CycleResult.ONLINE if healthy
                        else mod.CycleResult.LOGIN_FAIL)
    assert mod.main(["--once"]) == expected


@pytest.mark.no_nic_stub
def test_local_ipv6_for_dual_nic_uses_supplied_ipv4(monkeypatch):
    import nau_core
    monkeypatch.setattr(nau_core.sys, "platform", "linux")
    monkeypatch.setattr(nau_core, "_linux_read_if_inet6", lambda: [
        ("eth0", "2001:db8::2", 0), ("wlan0", "2001:db8::3", 0),
        ("eth0", "fe80::2", 0)])
    monkeypatch.setattr(nau_core, "_linux_ifname_for_ipv4",
                        lambda ip: {"10.0.0.2": "eth0", "10.0.0.3": "wlan0"}.get(ip, ""))
    def route_source(_ip):
        if _ip != "10.255.252.12":
            pytest.fail("本机 IPv4 不应读取默认路由")
        return "10.0.0.2"

    monkeypatch.setattr(nau_core, "local_ip_for", route_source)
    assert nau_core.local_ipv6_for("10.0.0.2") == "2001:db8::2"
    assert nau_core.local_ipv6_for("10.0.0.3") == "2001:db8::3"
    assert nau_core.local_ipv6_for("10.255.252.12") == "2001:db8::2"


def test_route_dev_for_read_only_linux(monkeypatch):
    import nau_core
    calls = []
    monkeypatch.setattr(nau_core.sys, "platform", "linux")
    monkeypatch.setattr(nau_core, "_run_command",
                        lambda cmd: calls.append(cmd) or "10.0.0.2 from 10.0.0.1 dev eth0")
    assert nau_core.route_dev_for("10.255.252.12", "10.0.0.1") == "eth0"
    assert calls == [["ip", "-4", "route", "get", "10.255.252.12", "from", "10.0.0.1"]]
    monkeypatch.setattr(nau_core.sys, "platform", "win32")
    assert nau_core.route_dev_for("10.255.252.12") == ""


def test_strict_source_skips_ipv6_without_same_iface_address(mod, monkeypatch):
    calls = []
    monkeypatch.setattr(mod.nau_core, "http_get",
                        lambda *a, **kw: (_ for _ in ()).throw(mod.nau_core.TransportError("down")))
    monkeypatch.setattr(mod.nau_core, "local_ipv6_for", lambda ip: "")
    monkeypatch.setattr(mod, "_ipv6_opener",
                        lambda source_ipv6="": calls.append(source_ipv6))
    ok, reason = mod.probe_internet("http://v4.invalid", "10.0.0.1",
                                    detect_url_v6="http://v6.invalid",
                                    source_ip="10.0.0.2", strict_source=True)
    assert ok is False
    assert "跳过 IPv6 补测" in reason
    assert calls == []


def test_strict_source_binds_same_iface_ipv6(mod, monkeypatch):
    seen = []

    class Response:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def getcode(self):
            return 204

        def read(self):
            return b""

        def geturl(self):
            return "http://v6.invalid/"

    class Opener:
        def open(self, req, timeout):
            return Response()

    monkeypatch.setattr(mod.nau_core, "http_get",
                        lambda *a, **kw: (_ for _ in ()).throw(mod.nau_core.TransportError("down")))
    monkeypatch.setattr(mod, "_ipv6_opener",
                        lambda source_ipv6="": seen.append(source_ipv6) or Opener())
    ok, _reason = mod.probe_internet(
        "http://v4.invalid", "10.0.0.1", detect_url_v6="http://v6.invalid",
        source_ip="10.0.0.2", source_ipv6="2001:db8::2", strict_source=True)
    assert ok is True
    assert seen == ["2001:db8::2"]


def test_portal_login_ex_delayed_probe_confirms_ticket(mod, monkeypatch):
    cfg = settings(mod)
    monkeypatch.setattr(mod.nau_auth, "login", lambda *_a, **_kw: SimpleNamespace(
        ok=True, msg="ticket", detail={"verified": False, "attempts": [{}]}))
    sleeps = []
    probes = []

    def probe(_settings, ip, *, strict_source=False):
        probes.append((ip, strict_source))
        return True, "204"

    monkeypatch.setattr(mod, "probe_internet_reason", probe)
    monkeypatch.setattr(mod.nau_core, "is_online",
                        lambda *_a, **_kw: pytest.fail("外网复核通过后无需再查门户"))
    outcome = mod.portal_login_ex(cfg, "192.168.2.20", sleep_fn=sleeps.append)
    assert outcome.ok is True and outcome.verified is True
    assert sleeps == [1.5]
    assert probes == [("192.168.2.20", True)]


def test_portal_login_ex_delayed_portal_check_confirms_ticket(mod, monkeypatch):
    cfg = settings(mod)
    monkeypatch.setattr(mod.nau_auth, "login", lambda *_a, **_kw: SimpleNamespace(
        ok=True, msg="ticket", detail={"verified": None, "attempts": [{}]}))
    monkeypatch.setattr(mod, "probe_internet_reason", lambda *_a, **_kw: (False, "down"))
    checks = []
    monkeypatch.setattr(mod.nau_core, "is_online",
                        lambda ip, **kw: checks.append((ip, kw)) or (True, None, "online"))
    outcome = mod.portal_login_ex(cfg, "10.0.0.2", sleep_fn=lambda _d: None)
    assert outcome.verified is True
    assert checks[0][0] == "10.0.0.2" and checks[0][1]["source_ip"] == "10.0.0.2"


def test_portal_login_ex_keeps_verified_false_after_failed_recheck(mod, monkeypatch):
    cfg = settings(mod)
    monkeypatch.setattr(mod.nau_auth, "login", lambda *_a, **_kw: SimpleNamespace(
        ok=True, msg="ticket", detail={"verified": False, "attempts": [{}]}))
    monkeypatch.setattr(mod, "probe_internet_reason", lambda *_a, **_kw: (False, "down"))
    monkeypatch.setattr(mod.nau_core, "is_online", lambda *_a, **_kw: (False, None, "offline"))
    outcome = mod.portal_login_ex(cfg, "10.0.0.2", sleep_fn=lambda _d: None)
    assert outcome.ok is True and outcome.verified is False


def test_portal_login_ex_verified_true_has_no_delay(mod, monkeypatch):
    cfg = settings(mod)
    monkeypatch.setattr(mod.nau_auth, "login", lambda *_a, **_kw: SimpleNamespace(
        ok=True, msg="ticket", detail={"verified": True, "attempts": []}))
    monkeypatch.setattr(mod, "probe_internet_reason",
                        lambda *_a, **_kw: pytest.fail("已确认在线不得重复复核"))
    outcome = mod.portal_login_ex(cfg, "10.0.0.2", sleep_fn=lambda _d: pytest.fail("不得等待"))
    assert outcome.verified is True and outcome.skipped is True


def test_single_channel_verified_false_is_login_failure(mod, monkeypatch, capsys):
    cfg = settings(mod, failover=failover_policy(mod, enabled=False))
    monkeypatch.setattr(mod, "detect_local_ip", lambda *_a, **_kw: "10.0.0.2")
    monkeypatch.setattr(mod, "probe_internet_reason", lambda *_a, **_kw: (False, "down"))
    monkeypatch.setattr(mod.nau_core, "is_online", lambda *_a, **_kw: (False, None, "offline"))
    monkeypatch.setattr(mod, "portal_login_ex", lambda *_a: mod.LoginOutcome(
        ok=True, verified=False, message="ticket not enabled"))
    assert mod.run_cycle(cfg) is mod.CycleResult.LOGIN_FAIL
    output = capsys.readouterr().out
    assert "门户登录失败" in output and "门户登录成功" not in output


def test_failover_quick_recheck_only_on_first_failure(mod, monkeypatch):
    clock = Clock()
    net = FakeNetwork(mod, monkeypatch)
    net.online["10.0.0.2"] = True
    controller = net.make_controller(clock)
    assert controller.run_once() is False
    assert controller.needs_quick_recheck is True
    net.probes["10.0.0.2"] = (True, "204")
    assert controller.run_once() is True
    assert controller.needs_quick_recheck is False


def test_failover_daemon_uses_quick_then_normal_interval(mod, monkeypatch):
    cfg = settings(mod, failover=failover_policy(mod, check_interval=30))
    calls = []

    class FakeController:
        def __init__(self, _settings):
            self.needs_quick_recheck = True

        def run_once(self):
            calls.append("run")
            self.needs_quick_recheck = len(calls) == 1
            return False

    sleeps = []

    def sleep(delay):
        sleeps.append(delay)
        if len(sleeps) == 2:
            raise RuntimeError("停止测试循环")

    monkeypatch.setattr(mod, "FailoverController", FakeController)
    monkeypatch.setattr(mod.time, "sleep", sleep)
    with pytest.raises(RuntimeError, match="停止测试循环"):
        mod.run_failover_daemon(cfg)
    assert sleeps == [mod.MIN_CHECK_INTERVAL, 30]


def test_primary_stable_releases_backup_session_once(mod, monkeypatch):
    clock = Clock()
    net = FakeNetwork(mod, monkeypatch)
    net.probes["10.0.0.2"] = (True, "204")
    controller = net.make_controller(clock)
    assert controller.run_once() is True
    assert controller.run_once() is True
    assert controller.run_once() is True
    assert len(net.logout_calls) == 1
    assert controller._released_backup_ip == "10.0.0.3"
    controller._activate(controller.channels["backup"])
    assert controller._released_backup_ip is None


def test_primary_stable_retries_backup_release_without_mac(mod, monkeypatch):
    clock = Clock()
    net = FakeNetwork(mod, monkeypatch)
    net.probes["10.0.0.2"] = (True, "204")
    controller = net.make_controller(clock)
    released = []
    monkeypatch.setattr(controller, "_release_backup_session",
                        lambda backup: released.append(backup.ip) or False)
    controller.run_once()
    controller.run_once()
    assert released == ["10.0.0.3", "10.0.0.3"]
    assert controller._released_backup_ip is None


@pytest.mark.parametrize("virtual_ip", ["198.18.0.1", "100.64.0.7", "127.0.0.1", "169.254.1.1"])
def test_refresh_ips_rejects_virtual_addresses(mod, monkeypatch, virtual_ip):
    clock = Clock()
    net = FakeNetwork(mod, monkeypatch)
    net.ips["eth0"] = virtual_ip
    net.probes["10.0.0.3"] = (True, "204")
    cfg = settings(mod, failover=failover_policy(mod,
        enabled=True, primary_iface="eth0", backup_iface="wlan0",
        link_fail_threshold=1))
    controller = net.make_controller(clock, failover=cfg.failover)
    assert controller.run_once() is True
    assert controller.active_role == "backup"
    assert not [call for call in net.calls if call[1] == virtual_ip]


def test_ipv6_opener_binds_source_and_closes_on_error(mod, monkeypatch):
    import socket as real_socket
    events = []

    class FakeSocket:
        def __init__(self, family, socktype, proto):
            events.append(("socket", family, socktype, proto))
            self.closed = False

        def settimeout(self, timeout):
            events.append(("timeout", timeout))

        def bind(self, addr):
            events.append(("bind", addr))

        def connect(self, sockaddr):
            events.append(("connect", sockaddr))
            raise OSError("refused")

        def close(self):
            self.closed = True
            events.append(("close",))

    monkeypatch.setattr(mod.socket, "getaddrinfo",
                        lambda host, port, family, socktype: (
                            events.append(("getaddrinfo", host, port, family, socktype))
                            or [(real_socket.AF_INET6, real_socket.SOCK_STREAM, 0, "", ("::1", 80, 0, 0))]
                        ))
    monkeypatch.setattr(mod.socket, "socket", FakeSocket)
    opener = mod._ipv6_opener(source_ipv6="2001:db8::2")
    with pytest.raises(OSError):
        opener.open("http://v6.invalid/", timeout=3)
    assert ("getaddrinfo", "v6.invalid", 80, real_socket.AF_INET6, real_socket.SOCK_STREAM) in events
    assert ("bind", ("2001:db8::2", 0)) in events
    assert ("close",) in events


@pytest.mark.no_nic_stub
def test_local_ipv6_for_skips_non_global_scope(monkeypatch):
    import nau_core
    monkeypatch.setattr(nau_core.sys, "platform", "linux")
    monkeypatch.setattr(nau_core, "_linux_read_if_inet6", lambda: [
        ("eth0", "fe80::2", 0),
        ("eth0", "2001:db8::bad", 0x20),
        ("eth0", "::1", 0x10),
    ])
    monkeypatch.setattr(nau_core, "_linux_ifname_for_ipv4",
                        lambda ip: "eth0" if ip == "10.0.0.2" else "")
    monkeypatch.setattr(nau_core, "local_ip_for",
                        lambda _ip: pytest.fail("已知本机 IPv4 不应回退默认路由"))
    assert nau_core.local_ipv6_for("10.0.0.2") == ""


def test_route_metric_is_applied_before_backup_probe(mod, monkeypatch):
    clock = Clock()
    net = FakeNetwork(mod, monkeypatch)
    net.ips["eth0"] = None
    net.probes["10.0.0.3"] = (True, "204")
    events = []
    controller = mod.FailoverController(
        settings(mod, failover=failover_policy(mod, link_fail_threshold=1,
                                               manage_route_metric=True)),
        now_fn=clock,
        route_fn=lambda *args, **kwargs: events.append(("route", args, kwargs)))
    original_attempt = controller._attempt

    def recorded_attempt(channel, allow_login):
        events.append(("attempt", channel.role))
        return original_attempt(channel, allow_login)

    monkeypatch.setattr(controller, "_attempt", recorded_attempt)
    assert controller.run_once() is True
    route_index = next(index for index, event in enumerate(events) if event[0] == "route")
    backup_attempt_index = next(
        index for index, event in enumerate(events)
        if event[0] == "attempt" and event[1] == "backup")
    assert route_index < backup_attempt_index
    assert len([event for event in events if event[0] == "route"]) == 1


def test_failed_trial_restores_previous_active_route(mod, monkeypatch):
    clock = Clock()
    net = FakeNetwork(mod, monkeypatch)
    net.online["10.0.0.2"] = True
    net.probes["10.0.0.3"] = (False, "down")
    net.outcomes["10.0.0.3"] = mod.LoginOutcome(
        ok=False, verified=False, message="auth failed")
    route_calls = []
    controller = mod.FailoverController(
        settings(mod, failover=failover_policy(
            mod, fail_threshold=1, auth_fail_threshold=1,
            manage_route_metric=True)),
        now_fn=clock,
        route_fn=lambda *args, **kwargs: route_calls.append((args, kwargs)))
    assert controller.run_once() is False
    assert route_calls == [
        (("wlan0", "eth0"), {"active_metric": 600, "standby_metric": 700}),
        (("eth0", "wlan0"), {"active_metric": 100, "standby_metric": 700}),
    ]


def test_auto_failback_releases_non_nat_backup_session(mod, monkeypatch):
    clock = Clock()
    net = FakeNetwork(mod, monkeypatch)
    net.ips["eth0"] = None
    net.probes["10.0.0.3"] = (True, "204")
    controller = net.make_controller(
        clock, failover=failover_policy(mod, link_fail_threshold=1,
                                        wired_stable_cycles=2, auto_failback=True))
    assert controller.run_once() is True
    clock.advance(10)
    net.ips["eth0"] = "10.0.0.2"
    net.probes["10.0.0.2"] = (True, "204")
    net.probes["10.0.0.3"] = (True, "204")
    logout_calls = []
    monkeypatch.setattr(mod.nau_core, "mac_for_ip", lambda ip: "aabbccddeeff")
    monkeypatch.setattr(mod.nau_core, "logout",
                        lambda *args, **kwargs: logout_calls.append((args, kwargs)) or (True, "ok"))
    assert controller.run_once() is True
    assert controller.active_role == "backup"
    assert controller.run_once() is True
    assert controller.active_role == "primary"
    assert logout_calls == [(("10.0.0.3", "aabbccddeeff"), {
        "api_base": controller.settings.portal_api,
        "account": "test", "verify": False,
    })]


def test_auto_failback_never_releases_nat_backup_session(mod, monkeypatch):
    clock = Clock()
    net = FakeNetwork(mod, monkeypatch)
    net.ips["eth0"] = None
    net.ips["wlan0"] = "192.168.2.3"
    net.probes["192.168.2.3"] = (True, "204")
    controller = net.make_controller(
        clock, failover=failover_policy(mod, link_fail_threshold=1,
                                        wired_stable_cycles=1, auto_failback=True))
    assert controller.run_once() is True
    clock.advance(10)
    net.ips["eth0"] = "10.0.0.2"
    net.probes["10.0.0.2"] = (True, "204")
    monkeypatch.setattr(mod.nau_core, "mac_for_ip",
                        lambda _ip: pytest.fail("NAT 备通道不得查询 MAC 或注销"))
    monkeypatch.setattr(mod.nau_core, "logout",
                        lambda *_a, **_kw: pytest.fail("NAT 备通道不得注销"))
    assert controller.run_once() is True
    assert controller.active_role == "primary"


def test_release_backup_session_config_default_and_override(mod, monkeypatch, tmp_path):
    _clear_failover_env(mod, monkeypatch)
    path = tmp_path / "config.ini"
    base = """[portal]
iface = eth0
[failover]
enabled = true
backup_iface = wlan0
"""
    path.write_text(base, encoding="utf-8")
    assert mod.load_settings(path).failover.release_backup_session_on_failback is True
    path.write_text(base + "release_backup_session_on_failback = false\n", encoding="utf-8")
    assert mod.load_settings(path).failover.release_backup_session_on_failback is False


def test_linux_source_remains_python38_compatible():
    source = (ROOT / "linux" / "nau_keepalive.py").read_text(encoding="utf-8")
    ast.parse(source, feature_version=(3, 8))
    assert "_DATACLASS_SLOTS" in source


def test_apply_route_metrics_warns_unmanaged_p2p_and_mid_metric_routes(mod, monkeypatch, capsys):
    def run(cmd):
        if cmd[1:3] == ["route", "show"]:
            return (
                "default via 10.100.0.1 dev eth0 metric 100\n"
                "default via 10.200.0.1 dev wlan0 metric 700\n"
                "default dev tailscale0 scope link\n"
                "default via 192.168.99.1 dev eth1 metric 300\n"
            )
        return ""

    monkeypatch.setattr(mod, "_run_route_command", run)
    assert mod.apply_route_metrics(
        "eth0", "wlan0", active_metric=100, standby_metric=700) is True
    output = capsys.readouterr().out
    assert "tailscale0" in output and "metric=0" in output
    assert "eth1" in output and "metric=300" in output and "备通道" in output


def test_apply_route_metrics_same_metric_duplicate_gateway_is_idempotent(mod, monkeypatch):
    calls = []

    def run(cmd):
        calls.append(cmd)
        if cmd[1:3] == ["route", "show"]:
            return (
                "default via 10.100.0.1 dev eth0 metric 100\n"
                "default via 10.100.0.2 dev eth0 metric 100\n"
                "default via 10.200.0.1 dev wlan0 metric 700\n"
            )
        if cmd[1:4] == ["route", "del", "default"]:
            raise RuntimeError("RTNETLINK answers: No such process")
        return ""

    monkeypatch.setattr(mod, "_run_route_command", run)
    assert mod.apply_route_metrics(
        "eth0", "wlan0", active_metric=100, standby_metric=700) is True
    assert not any(
        cmd[1:4] == ["route", "del", "default"] and "100" in cmd
        for cmd in calls
    )


# ---------------------------------------------------------------------------
# 多点独立外网真实探针 + 防死循环 CIRCUIT_OPEN 熔断与切换上限
# ---------------------------------------------------------------------------


def test_multi_probe_passes_when_second_endpoint_succeeds(mod, monkeypatch):
    seen = []

    def fake_get(url, source_ip=None, timeout=8):
        seen.append((url, source_ip))
        if "first" in url:
            raise mod.nau_core.TransportError("timeout")
        return 204, "", url

    monkeypatch.setattr(mod.nau_core, "http_get", fake_get)
    ok, reason = mod.probe_internet(
        "http://first.invalid/204", "10.255.252.12",
        detect_urls=("http://first.invalid/204", "http://second.invalid/204"),
        detect_url_v6="", source_ip="10.0.0.2", strict_source=True,
    )
    assert ok is True
    assert "http://second.invalid/204" in reason
    assert "http://first.invalid/204" in reason
    assert seen == [
        ("http://first.invalid/204", "10.0.0.2"),
        ("http://second.invalid/204", "10.0.0.2"),
    ]


def test_multi_probe_fails_only_when_all_endpoints_fail(mod, monkeypatch):
    seen = []

    def fake_get(url, source_ip=None, timeout=8):
        seen.append(url)
        if "first" in url:
            raise mod.nau_core.TransportError("timeout")
        return 302, "portal login", "http://10.255.252.12/login"

    monkeypatch.setattr(mod.nau_core, "http_get", fake_get)
    ok, reason = mod.probe_internet(
        "http://first.invalid/204", "10.255.252.12",
        detect_urls=("http://first.invalid/204", "http://second.invalid/204"),
        detect_url_v6="", source_ip="10.0.0.2", strict_source=True,
    )
    assert ok is False
    assert seen == ["http://first.invalid/204", "http://second.invalid/204"]
    assert "http://first.invalid/204" in reason
    assert "http://second.invalid/204" in reason


def test_load_settings_detect_urls_and_legacy_compatibility(mod, monkeypatch, tmp_path):
    _clear_failover_env(mod, monkeypatch)
    monkeypatch.delenv("NAU_DETECT_URLS", raising=False)
    monkeypatch.delenv("NAU_DETECT_URL", raising=False)

    # 无任何探针配置 -> 默认 >=2 独立外部端点
    p_default = tmp_path / "default.ini"
    p_default.write_text("[portal]\nportal_ip = 10.255.252.12\n", encoding="utf-8")
    s_default = mod.load_settings(p_default)
    assert len(s_default.detect_urls) >= 2
    assert s_default.detect_url == s_default.detect_urls[0]

    # 仅显式配置单值 detect_url -> 向后兼容只使用该 URL
    p_legacy = tmp_path / "legacy.ini"
    p_legacy.write_text(
        "[portal]\ndetect_url = http://legacy.invalid/generate_204\n", encoding="utf-8")
    s_legacy = mod.load_settings(p_legacy)
    assert s_legacy.detect_urls == ("http://legacy.invalid/generate_204",)
    assert s_legacy.detect_url == "http://legacy.invalid/generate_204"

    # 环境变量 NAU_DETECT_URLS 覆盖
    monkeypatch.setenv("NAU_DETECT_URLS", "http://e1.invalid/204, http://e2.invalid/204")
    s_env = mod.load_settings(p_legacy)
    assert s_env.detect_urls == ("http://e1.invalid/204", "http://e2.invalid/204")


def test_linux_config_loads_guard_thresholds(mod, monkeypatch, tmp_path):
    _clear_failover_env(mod, monkeypatch)
    cfg_path = tmp_path / "config.ini"
    cfg_path.write_text("""[portal]
iface = eth0
[failover]
enabled = true
backup_iface = wlan0
probe_fail_threshold = 3
login_window_seconds = 600
max_logins_per_window = 4
max_switches_per_window = 2
circuit_open_seconds = 600
""", encoding="utf-8")
    loaded = mod.load_settings(cfg_path)
    assert loaded.probe_fail_threshold == 3
    assert loaded.failover.login_window_seconds == 600
    assert loaded.failover.max_logins_per_window == 4
    assert loaded.failover.max_switches_per_window == 2
    assert loaded.failover.circuit_open_seconds == 600


def test_failover_switch_limit_opens_circuit_and_recovers_after_cooldown(mod, monkeypatch, capsys):
    clock = Clock()
    net = FakeNetwork(mod, monkeypatch)
    cfg = settings(mod, failover=failover_policy(
        mod, fail_threshold=1, link_fail_threshold=1,
        wired_stable_cycles=1, auto_failback=True,
        cooldown_seconds=10, max_cooldown_seconds=40,
        login_window_seconds=600, max_switches_per_window=2,
        circuit_open_seconds=600))
    controller = net.make_controller(clock, failover=cfg.failover)

    # 第 1 次切换: primary -> backup
    net.ips["eth0"] = None
    net.probes["10.0.0.3"] = (True, "204")
    assert controller.run_once() is True
    assert controller.active_role == "backup"
    assert len(controller.switch_times) == 1

    # 第 2 次切换: backup -> primary (自动回切)
    clock.advance(10)
    net.ips["eth0"] = "10.0.0.2"
    net.probes["10.0.0.2"] = (True, "204")
    assert controller.run_once() is True
    assert controller.active_role == "primary"
    assert len(controller.switch_times) == 2

    # 尝试第 3 次切换 -> 触发 CIRCUIT_OPEN 熔断冷却
    clock.advance(10)
    net.ips["eth0"] = None
    assert controller.run_once() is False
    assert controller.circuit_open is True
    assert controller.active_role == "primary"
    out = capsys.readouterr().out
    assert "CIRCUIT_OPEN" in out and "switch_limit_reached" in out

    # 冷却期内不发登录、不探测、不切网
    net.calls.clear()
    clock.advance(100)
    assert controller.run_once() is False
    assert net.calls == []
    assert "CIRCUIT_OPEN" in capsys.readouterr().out

    # 冷却到期后自动解除并恢复探测
    clock.advance(510)
    net.ips["eth0"] = "10.0.0.2"
    net.probes["10.0.0.2"] = (True, "204")
    assert controller.run_once() is True
    assert controller.circuit_open is False


def test_failover_circuit_open_recovers_early_on_link_reconnect(mod, monkeypatch, capsys):
    clock = Clock()
    net = FakeNetwork(mod, monkeypatch)
    cfg = settings(mod, failover=failover_policy(
        mod, auth_fail_threshold=10,
        login_window_seconds=600, max_logins_per_window=4,
        circuit_open_seconds=600))
    controller = net.make_controller(clock, failover=cfg.failover)
    net.outcomes["10.0.0.2"] = mod.LoginOutcome(ok=False, verified=False, message="fail")

    for _ in range(4):
        controller.run_once()
    assert controller.circuit_open is True
    assert "CIRCUIT_OPEN" in capsys.readouterr().out

    # 冷却期内 IP 未变 -> 静默跳过
    net.calls.clear()
    clock.advance(30)
    assert controller.run_once() is False
    assert net.calls == []

    # 模拟物理网卡重连并拿到新 IP -> 提前解除熔断并执行单次恢复探测
    clock.advance(10)
    net.ips["eth0"] = "10.0.0.88"
    net.probes["10.0.0.88"] = (True, "204")
    assert controller.run_once() is True
    assert controller.circuit_open is False
    assert "link_reconnect" in capsys.readouterr().out


def test_single_channel_guard_debounce_circuit_open_and_reconnect(mod, monkeypatch, capsys):
    now = [0.0]
    guard = mod.SingleChannelGuard(
        fail_threshold=3, login_window_seconds=600,
        max_logins_per_window=4, circuit_open_seconds=600,
        now_fn=lambda: now[0])
    cfg = settings(mod, failover=failover_policy(mod, enabled=False))
    ip_holder = ["10.0.0.2"]
    login_calls = []
    probe_ok = [False]

    monkeypatch.setattr(mod, "detect_local_ip", lambda *_a, **_kw: ip_holder[0])
    monkeypatch.setattr(mod, "probe_internet_reason",
                        lambda *_a, **_kw: (probe_ok[0], "ok" if probe_ok[0] else "down"))
    monkeypatch.setattr(mod.nau_core, "is_online",
                        lambda *_a, **_kw: (False, None, "offline"))
    monkeypatch.setattr(mod, "portal_login_ex",
                        lambda *_a: (login_calls.append(1) or mod.LoginOutcome(
                            ok=False, verified=False, message="fail")))

    # 连续失败防抖: 前 2 次不触发认证，第 3 次触发认证
    assert mod.run_cycle(cfg, guard=guard) is mod.CycleResult.DEGRADED
    assert mod.run_cycle(cfg, guard=guard) is mod.CycleResult.DEGRADED
    assert len(login_calls) == 0
    assert mod.run_cycle(cfg, guard=guard) is mod.CycleResult.LOGIN_FAIL
    assert len(login_calls) == 1

    # 接下来再失败 3 次达到 4 次上限 -> 进入 CIRCUIT_OPEN
    assert mod.run_cycle(cfg, guard=guard) is mod.CycleResult.LOGIN_FAIL
    assert mod.run_cycle(cfg, guard=guard) is mod.CycleResult.LOGIN_FAIL
    assert mod.run_cycle(cfg, guard=guard) is mod.CycleResult.CIRCUIT_OPEN
    assert guard.circuit_open is True
    assert len(login_calls) == 4
    assert "CIRCUIT_OPEN" in capsys.readouterr().out

    # 冷却期内跳过认证
    now[0] += 60
    assert mod.run_cycle(cfg, guard=guard) is mod.CycleResult.CIRCUIT_OPEN
    assert len(login_calls) == 4

    # 物理 IP 变化提前解除并执行单次恢复探测
    ip_holder[0] = "10.0.0.99"
    probe_ok[0] = True
    assert mod.run_cycle(cfg, guard=guard) is mod.CycleResult.ONLINE
    assert guard.circuit_open is False
    assert "link_reconnect" in capsys.readouterr().out
