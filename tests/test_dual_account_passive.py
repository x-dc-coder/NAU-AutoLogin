# -*- coding: utf-8 -*-
"""双账号独立 Wi-Fi 兜底与 wired_auth_mode=passive 全面单元测试。

覆盖:
  1. nau_core.mask_account / resolve_channel_credentials / 半配置防御
  2. nau_core.cleanup_stale 按 (adapter_key, account) 隔离与旧格式兼容迁移
  3. nau_core.is_online 直连目标账号差异透明提示
  4. Windows passive 模式: 绝不在有线口发起门户认证或调 online_list；
     有线全断自动拉起 Wi-Fi 并用无线账号 B 登录；有线恢复仅用无线账号 B
     定向注销并跳过有线口 cleanup_stale
  5. 切换/登录/释放日志含通道名、源 IP、脱敏账号且不含明文密码
  6. diagnose.py / sessions.py 双账号感知与 CLI 边界保护
  7. Python 3.8 AST 语法兼容性校验
"""
import ast
import importlib.machinery
import importlib.util
import json
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from conftest import jsonp, online_row


# ---------------------------------------------------------------------------
# 1. nau_core: 账号脱敏、分通道凭据解析与半配置防御
# ---------------------------------------------------------------------------


def test_mask_account_rules():
    import nau_core
    assert nau_core.mask_account("") == "<未配置>"
    assert nau_core.mask_account("ab") == "***"
    assert nau_core.mask_account("abcd") == "a***"
    assert nau_core.mask_account("ab1289") == "ab***89"
    assert nau_core.mask_account("202612345") == "20***45"


def test_resolve_channel_credentials_modes():
    import nau_core
    # 无独立无线凭据: 100% 向后兼容回退主账号
    u, p, ded, warn = nau_core.resolve_channel_credentials(
        "acctA", "passA", "", "", channel="wlan")
    assert (u, p, ded, warn) == ("acctA", "passA", False, "")

    # 成对配置独立无线凭据: 无线通道使用账号 B / 密码 B
    u, p, ded, warn = nau_core.resolve_channel_credentials(
        "acctA", "passA", "acctB", "passB", channel="wlan")
    assert (u, p, ded, warn) == ("acctB", "passB", True, "")

    # 有线通道始终返回主账号
    u, p, ded, warn = nau_core.resolve_channel_credentials(
        "acctA", "passA", "acctB", "passB", channel="wired")
    assert (u, p, ded, warn) == ("acctA", "passA", False, "")

    # 半配置防御: 只配用户名或只配密码均回退主账号并给出告警，绝不混用
    u1, p1, ded1, warn1 = nau_core.resolve_channel_credentials(
        "acctA", "passA", "acctB", "", channel="wlan")
    assert (u1, p1, ded1) == ("acctA", "passA", False)
    assert warn1 and "NAU_WLAN_USERNAME" in warn1

    u2, p2, ded2, warn2 = nau_core.resolve_channel_credentials(
        "acctA", "passA", "", "passB", channel="wlan")
    assert (u2, p2, ded2) == ("acctA", "passA", False)
    assert warn2 and "NAU_WLAN_PASSWORD" in warn2


# ---------------------------------------------------------------------------
# 2. nau_core: state.json 按 (adapter_key, account) 隔离与旧格式兼容
# ---------------------------------------------------------------------------


def test_cleanup_stale_isolates_accounts_on_same_adapter(tmp_path):
    import nau_core
    state_path = str(tmp_path / "state.json")
    account_rows = {
        "acctA": [
            online_row("10.200.1.10", "111111111111", sid=1),
            online_row("10.200.1.20", "222222222222", sid=2),
        ],
        "acctB": [
            online_row("10.200.2.10", "333333333333", sid=3),
        ],
    }
    logout_calls = []

    def transport(url, params=None, source_ip=None, timeout=8, **kw):
        params = params or {}
        if "/logout" in url:
            logout_calls.append(dict(params))
            ip = params.get("wlan_user_ip")
            for acct in account_rows:
                account_rows[acct] = [
                    r for r in account_rows[acct] if r["online_ip"] != ip
                ]
            return 200, jsonp({"result": 1, "msg": "ok"}), url
        acct = params.get("user_account", "")
        rows = account_rows.get(acct, [])
        return 200, jsonp({"result": 1, "total": len(rows), "list": rows}), url

    # acctA 先后使用 10.200.1.10 -> 10.200.1.20
    nau_core.cleanup_stale("WLAN", "10.200.1.10", state_path=state_path,
                           account="acctA", transport=transport,
                           verify_attempts=1, verify_delay=0)
    nau_core.cleanup_stale("WLAN", "10.200.1.20", state_path=state_path,
                           account="acctA", transport=transport,
                           verify_attempts=1, verify_delay=0)

    # acctB 在同一网卡 WLAN 上登录 10.200.2.10，绝不能去清理 acctA 的历史 IP
    nau_core.cleanup_stale("WLAN", "10.200.2.10", state_path=state_path,
                           account="acctB", transport=transport,
                           verify_attempts=1, verify_delay=0)
    assert logout_calls == []

    # state.json 同时保留两个独立键
    saved = json.loads(Path(state_path).read_text(encoding="utf-8"))
    assert "WLAN::accta" in saved and "WLAN::acctb" in saved
    assert saved["WLAN::accta"]["account"] == "acctA"
    assert saved["WLAN::acctb"]["account"] == "acctB"
    assert set(saved["WLAN::accta"]["recent_ips"]) == {"10.200.1.20", "10.200.1.10"}
    assert saved["WLAN::acctb"]["recent_ips"] == ["10.200.2.10"]


def test_cleanup_stale_legacy_list_and_dedicated_account_isolation(tmp_path):
    import nau_core
    state_path = str(tmp_path / "state.json")

    # 旧格式: adapter_key 对应纯字符串 IP 列表
    Path(state_path).write_text(
        json.dumps({"WLAN": ["10.200.9.1"]}), encoding="utf-8")

    logout_calls = []

    def transport(url, params=None, source_ip=None, timeout=8, **kw):
        params = params or {}
        if "/logout" in url:
            logout_calls.append(dict(params))
            return 200, jsonp({"result": 1, "msg": "ok"}), url
        return 200, jsonp({
            "result": 1, "total": 1,
            "list": [online_row("10.200.9.1", "aaaaaaaaaaaa", sid=9)],
        }), url

    # 独立无线账号 (migrate_legacy=False) 绝不认领旧无主条目
    nau_core.cleanup_stale("WLAN", "10.200.2.50", state_path=state_path,
                           account="acctB", transport=transport,
                           verify_attempts=1, verify_delay=0,
                           migrate_legacy=False)
    assert logout_calls == []
    saved = json.loads(Path(state_path).read_text(encoding="utf-8"))
    assert "WLAN" in saved  # 旧条目保留给主账号迁移
    assert "WLAN::acctb" in saved

    # 主账号 (migrate_legacy=True) 兼容读取旧 list 条目并完成迁移后移除旧键
    nau_core.cleanup_stale("WLAN", "10.200.1.50", state_path=state_path,
                           account="acctA", transport=transport,
                           verify_attempts=1, verify_delay=0,
                           migrate_legacy=True)
    assert len(logout_calls) == 1
    assert logout_calls[0]["wlan_user_ip"] == "10.200.9.1"
    saved2 = json.loads(Path(state_path).read_text(encoding="utf-8"))
    assert "WLAN" not in saved2
    assert "WLAN::accta" in saved2


def test_is_online_direct_reports_account_difference(fake_transport):
    import nau_core
    row = online_row("10.200.1.5", "aabbccddeeff", sid=10)
    row["user_account"] = "acctA2026"
    fake_transport.add("/online_list", body=jsonp({"result": 1, "total": 1, "list": [row]}))
    online, matched, reason = nau_core.is_online(
        "10.200.1.5", source_ip="10.200.1.5",
        account="acctB2026", transport=fake_transport)
    assert online is True
    assert matched is not None
    assert "ac***26" in reason
    assert "不同" in reason


# ---------------------------------------------------------------------------
# 3. Windows passive 模式与双账号故障转移 / 回切精准释放
# ---------------------------------------------------------------------------


@pytest.fixture
def win_mod():
    if sys.platform != "win32":
        pytest.skip("nau_autologin.pyw 依赖 Windows ctypes/iphlpapi")
    loader = importlib.machinery.SourceFileLoader(
        "nau_autologin_dual_passive_test", str(ROOT / "nau_autologin.pyw"))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    module._INTERFACE_METRIC_STATE.clear()
    return module


def _win_settings(mod, **overrides):
    values = {
        "ETH_NAME": "以太网 2", "WLAN_NAME": "WLAN", "WLAN_PROFILE": "i-NAU",
        "PORTAL_IP": "10.255.252.12", "PORTAL_API": mod.DEFAULT_PORTAL_API,
        "DETECT_URL": "http://probe1.invalid/204",
        "DETECT_URLS": ("http://probe1.invalid/204", "http://probe2.invalid/204"),
        "USERNAME": "acctA2026", "PASSWORD": "secret_password_A",
        "WLAN_USERNAME": "acctB2026", "WLAN_PASSWORD": "secret_password_B",
        "CAS_BASE": mod._CAS_DEFAULT_BASE,
        "OAUTH_CLIENT_ID": mod._CAS_DEFAULT_CLIENT_ID,
        "OAUTH_CALLBACK": mod._CAS_DEFAULT_OAUTH_CB,
        "WLAN_AC_IP": mod.DEFAULT_AC_IP, "WLAN_AC_NAME": mod.DEFAULT_AC_NAME,
        "CAS_USE_PROXY": False, "MAX_CAPTCHA_RETRY": 15, "COOKIE_FILE": "",
        "CHECK_INTERVAL": 30, "FAIL_THRESHOLD": 2, "WIRED_STABLE_CYCLES": 2,
        "NO_SESSION_RECHECK_SECONDS": 3, "WIRED_AUTH_MODE": "passive",
        "STANDBY_DEFER_CYCLES": 2, "LOGIN_JITTER_SECONDS": 0,
        "LOGIN_WINDOW_SECONDS": 600, "MAX_LOGINS_PER_WINDOW": 3,
        "MAX_SWITCHES_PER_WINDOW": 2, "CIRCUIT_OPEN_SECONDS": 600,
        "RELEASE_WLAN_SESSION_ON_WIRED_HEALTHY": True,
        "DISCONNECT_WLAN_WHEN_WIRED_HEALTHY": True,
        "ALLOW_OVERRIDE_OTHER_SSID": False, "MANAGE_ROUTE_METRIC": True,
        "ENABLE_SESSION_CLEANUP": True, "STATE_PATH": "",
        "ENABLE_AP_OPTIMIZE": False, "WEAK_SIGNAL_THRESHOLD": 45,
        "HIGH_RTT_THRESHOLD_MS": 150, "DEBOUNCE_CYCLES": 2,
        "HYSTERESIS_MARGIN": 15, "COOLDOWN_SECONDS": 300,
        "MAX_DAILY_REASSOCIATIONS": 15,
    }
    values.update(overrides)
    return values


def test_passive_mode_never_calls_portal_or_cleanup_on_wired(win_mod):
    adapters = {
        "以太网 2": {"state": "connected", "ip": "192.168.220.10"},
        "WLAN": {"state": "disconnected", "ip": None},
    }
    probes = []
    cleanups = []
    controller = win_mod.WindowsFailoverController(
        adapter_fn=lambda: adapters,
        wlan_detail_fn=lambda: {"connected": False, "ssid": None},
        probe_fn=lambda url, source_ip=None, timeout=8: (
            probes.append((url, source_ip)) or (True, "204 OK")),
        portal_check_fn=lambda *_a, **_kw: pytest.fail("passive 模式绝不得在有线口调 online_list"),
        evaluate_fn=lambda *_a, **_kw: pytest.fail("passive 模式有线健康判断不得走 evaluate_fn"),
        login_fn=lambda *_a, **_kw: pytest.fail("passive 模式绝不得在有线口发起门户登录"),
        cleanup_fn=lambda key, ip, _s: cleanups.append((key, ip)),
        metric_fn=lambda *_a: None,
        sleep_fn=lambda _d: None,
        logger=lambda *_a: None,
    )
    settings = _win_settings(win_mod)
    assert controller.step(settings) is True
    assert controller.step(settings) is True
    assert all(src == "192.168.220.10" for _u, src in probes)
    assert cleanups == []  # 绝不对有线口执行基于账号的 cleanup_stale


def test_passive_mode_full_failover_and_recovery_with_wlan_account(win_mod, monkeypatch):
    adapters = {
        "以太网 2": {"state": "connected", "ip": "192.168.220.10"},
        "WLAN": {"state": "disconnected", "ip": None},
    }
    state = {"wired_up": True, "wlan_connected": False}
    metrics = []
    connects = []
    disconnects = []
    portal_checks = []
    logins = []
    cleanups = []
    logouts = []
    logs = []

    monkeypatch.setattr(
        win_mod.nau_core, "logout",
        lambda ip, mac, **kw: logouts.append((ip, mac, kw)) or (True, "ok"))

    def probe(url, source_ip=None, timeout=8):
        if source_ip == "192.168.220.10":
            return (True, "204 OK") if state["wired_up"] else (False, "wired down")
        return False, "wlan need login"

    def portal_check(portal_ip, local_ip, bind_source=True, settings=None):
        assert local_ip != "192.168.220.10", "passive 模式绝不得对有线口调用 online_list"
        acct = (settings or {}).get("USERNAME")
        portal_checks.append((local_ip, acct))
        if state["wired_up"]:
            return win_mod.SESSION_ACTIVE, {"online_mac": "aabbccddeeff"}, "online"
        return win_mod.NO_SESSION, None, "empty"

    def connect(profile):
        connects.append(profile)
        state["wlan_connected"] = True
        adapters["WLAN"] = {"state": "connected", "ip": "10.200.8.8"}
        return True

    def disconnect():
        disconnects.append(1)
        state["wlan_connected"] = False
        adapters["WLAN"] = {"state": "disconnected", "ip": None}
        return True

    def login(_portal_ip, local_ip, settings, bind_source=True):
        assert local_ip == "10.200.8.8", "绝不得在有线口登录"
        logins.append((local_ip, settings["USERNAME"], settings["PASSWORD"]))
        return True, "CAS OK"

    def cleanup(adapter_key, current_ip, settings):
        cleanups.append((adapter_key, current_ip, settings["USERNAME"],
                         settings.get("_CHANNEL_DEDICATED_ACCOUNT")))

    controller = win_mod.WindowsFailoverController(
        adapter_fn=lambda: adapters,
        wlan_detail_fn=lambda: (
            {"connected": True, "ssid": "i-NAU"}
            if state["wlan_connected"]
            else {"connected": False, "ssid": None}),
        probe_fn=probe,
        portal_check_fn=portal_check,
        login_fn=login,
        connect_fn=connect,
        disconnect_fn=disconnect,
        mac_fn=lambda _name: "aabbccddeeff",
        metric_fn=lambda iface, _info, metric: metrics.append((iface, metric)),
        cleanup_fn=cleanup,
        sleep_fn=lambda _d: None,
        logger=lambda level, msg: logs.append((level, msg)),
    )
    settings = _win_settings(win_mod, FAIL_THRESHOLD=2, WIRED_STABLE_CYCLES=2)

    # 1) 有线初始健康
    assert controller.step(settings) is True
    assert cleanups == []

    # 2) 有线探针第 1 轮失败 -> 防抖挂起，不切 Wi-Fi 不登录
    state["wired_up"] = False
    assert controller.step(settings) is True
    assert controller._degraded_pending is True
    assert connects == [] and logins == []

    # 3) 有线探针第 2 轮失败 -> 达阈值切 Wi-Fi、降 metric、用无线账号 B 登录与清理
    assert controller.step(settings) is True
    assert connects == ["i-NAU"]
    assert ("以太网 2", 80) in metrics and ("WLAN", 25) in metrics
    assert logins == [("10.200.8.8", "acctB2026", "secret_password_B")]
    assert cleanups == [("WLAN", "10.200.8.8", "acctB2026", True)]
    assert all(acct == "acctB2026" for _ip, acct in portal_checks)

    # 4) 有线恢复 1 轮 -> 尚未稳定，不释放无线会话
    state["wired_up"] = True
    assert controller.step(settings) is True
    assert logouts == []

    # 5) 有线恢复稳定第 2 轮 -> 跳过有线 cleanup，仅用账号 B 注销无线会话并断开 Wi-Fi
    assert controller.step(settings) is True
    assert len(logouts) == 1
    ip, mac, kw = logouts[0]
    assert (ip, mac) == ("10.200.8.8", "aabbccddeeff")
    assert kw["account"] == "acctB2026"
    assert disconnects == [1]
    assert cleanups == [("WLAN", "10.200.8.8", "acctB2026", True)]  # 仍无有线 cleanup

    # 6) 可观测性断言: 通道/IP/脱敏账号 + 保留"门户登录成功"字面量 + 零密码泄露
    joined = "\n".join(msg for _lvl, msg in logs)
    assert "channel=wlan" in joined
    assert "门户登录成功" in joined
    assert "10.200.8.8" in joined
    assert "ac***26" in joined
    assert "secret_password_A" not in joined
    assert "secret_password_B" not in joined
    assert "acctB2026" not in joined


def test_login_guard_blocks_passive_wired_login(win_mod):
    guard = win_mod.WindowsLoginGuard(logger=lambda *_a: None)
    allowed, reason, already_online = guard.before_login(
        "wired", "192.168.220.10", _win_settings(win_mod, WIRED_AUTH_MODE="passive"))
    assert allowed is False and already_online is False
    assert "passive" in reason


def test_windows_load_settings_passive_and_partial_wlan_creds(win_mod, monkeypatch, tmp_path):
    monkeypatch.setattr(win_mod, "load_env", lambda: None)
    monkeypatch.setattr(win_mod, "get_script_dir", lambda: str(tmp_path))
    monkeypatch.setattr(win_mod, "get_default_user_dir", lambda: str(tmp_path))
    (tmp_path / "config.ini").write_text(
        "[failover]\nwired_auth_mode = passive\n", encoding="utf-8")
    monkeypatch.setenv("NAU_USERNAME", "acctA2026")
    monkeypatch.setenv("NAU_PASSWORD", "passA")
    monkeypatch.setenv("NAU_WLAN_USERNAME", "acctB2026")
    monkeypatch.delenv("NAU_WLAN_PASSWORD", raising=False)

    cfg = win_mod.load_settings()
    assert cfg["WIRED_AUTH_MODE"] == "passive"
    assert cfg["WLAN_USES_DEDICATED_ACCOUNT"] is False
    assert cfg["WLAN_EFFECTIVE_USERNAME"] == "acctA2026"
    assert cfg["WLAN_CRED_WARNING"]

    # 同时配置成对无线凭据后生效
    monkeypatch.setenv("NAU_WLAN_PASSWORD", "passB")
    cfg2 = win_mod.load_settings()
    assert cfg2["WLAN_USES_DEDICATED_ACCOUNT"] is True
    assert cfg2["WLAN_EFFECTIVE_USERNAME"] == "acctB2026"
    assert cfg2["WLAN_EFFECTIVE_PASSWORD"] == "passB"
    assert cfg2["WLAN_CRED_WARNING"] == ""

    # 非法 wired_auth_mode 回落 auto 并给出 warning
    (tmp_path / "config.ini").write_text(
        "[failover]\nwired_auth_mode = unknown_mode\n", encoding="utf-8")
    cfg3 = win_mod.load_settings()
    assert cfg3["WIRED_AUTH_MODE"] == "auto"
    assert cfg3.get("WIRED_AUTH_MODE_WARNING")


def test_controller_logs_warn_on_partial_wlan_creds(win_mod):
    logs = []
    adapters = {
        "以太网 2": {"state": "connected", "ip": "192.168.220.10"},
        "WLAN": {"state": "disconnected", "ip": None},
    }
    controller = win_mod.WindowsFailoverController(
        adapter_fn=lambda: adapters,
        wlan_detail_fn=lambda: {"connected": False, "ssid": None},
        probe_fn=lambda *_a, **_kw: (True, "204 OK"),
        metric_fn=lambda *_a: None,
        logger=lambda level, msg: logs.append((level, msg)),
    )
    settings = _win_settings(
        win_mod, WLAN_USERNAME="acctB2026", WLAN_PASSWORD="")
    controller.step(settings)
    controller.step(settings)
    warns = [m for lvl, m in logs if lvl == "WARN" and "配置不完整" in m]
    assert len(warns) == 1  # 去抖只告警一次


# ---------------------------------------------------------------------------
# 4. diagnose.py & sessions.py 双账号上线感知
# ---------------------------------------------------------------------------


def test_diagnose_dual_account_and_passive_mode(monkeypatch, capsys):
    import diagnose
    queried_accounts = []
    checked_links = []

    monkeypatch.setattr(
        diagnose, "fetch_account_sessions",
        lambda _api, acct: (queried_accounts.append(acct) or [online_row("10.200.1.1", "aabbccddeeff")], ""))
    monkeypatch.setattr(
        diagnose, "check_link_online",
        lambda _api, ip, account=None: (checked_links.append((ip, account)) or ("在线", "ok")))
    monkeypatch.setattr(
        diagnose, "probe_external",
        lambda _url, source_ip=None: (True, "204 OK"))

    ctx = {
        "settings": {
            "USERNAME": "acctA2026", "PASSWORD": "passA",
            "WLAN_USERNAME": "acctB2026", "WLAN_PASSWORD": "passB",
            "PORTAL_IP": "10.255.252.12",
            "PORTAL_API": diagnose.DEFAULT_PORTAL_API,
            "DETECT_URL": diagnose.DEFAULT_DETECT_URL,
            "WIRED_AUTH_MODE": "passive",
        },
        "eth": {"state": "connected", "ip": "192.168.220.10"},
        "wlan": {"state": "connected", "ip": "10.200.8.8"},
    }
    diagnose.section_sessions_and_probe(ctx)
    out = capsys.readouterr().out
    assert queried_accounts == ["acctA2026", "acctB2026"]
    assert checked_links == [("10.200.8.8", "acctB2026")]  # passive 跳过有线账号校验
    assert "分组 1: 主账号" in out and "分组 2: 无线专用账号" in out
    assert "passive 模式不校验有线出口账号" in out
    assert "passA" not in out and "passB" not in out


def test_diagnose_partial_wlan_creds_warns(monkeypatch, capsys):
    import diagnose
    queried = []
    monkeypatch.setattr(
        diagnose, "fetch_account_sessions",
        lambda _api, acct: (queried.append(acct) or [], ""))
    ctx = {
        "settings": {
            "USERNAME": "acctA2026", "PASSWORD": "passA",
            "WLAN_USERNAME": "acctB2026", "WLAN_PASSWORD": "",
            "PORTAL_IP": "10.255.252.12",
            "PORTAL_API": diagnose.DEFAULT_PORTAL_API,
            "DETECT_URL": diagnose.DEFAULT_DETECT_URL,
            "WIRED_AUTH_MODE": "auto",
        },
        "eth": {}, "wlan": {},
    }
    diagnose.section_sessions_and_probe(ctx)
    out = capsys.readouterr().out
    assert queried == ["acctA2026"]
    assert "[WARN]" in out and "配置不完整" in out


def test_sessions_cli_dual_account_and_flags(monkeypatch, capsys):
    import sessions
    from session_manager import SessionInfo

    created_accounts = []

    class FakeMgr:
        def __init__(self, acct):
            self.acct = acct

        def list_sessions(self):
            return [SessionInfo(online_row(
                "10.200.1.1" if self.acct == "acctA2026" else "10.200.2.2",
                "aabbccddeeff", sid=100 if self.acct == "acctA2026" else 200))]

        def traffic_snapshot(self):
            return {}

    monkeypatch.setattr(sessions, "load_settings", lambda: {
        "PORTAL_IP": "10.255.252.12",
        "PORTAL_API": "http://10.255.252.12:803/eportal/portal/",
        "USERNAME": "acctA2026", "PASSWORD": "passA",
        "WLAN_USERNAME": "acctB2026", "WLAN_PASSWORD": "passB",
    })
    monkeypatch.setattr(
        sessions, "create_manager",
        lambda _s, account=None: (created_accounts.append(account) or FakeMgr(account)))

    # 1) 默认双账号 -l 列出两个分组
    assert sessions.main(["-l"]) == 0
    out = capsys.readouterr().out
    assert "主账号" in out and "无线专用账号" in out
    assert "10.200.1.1" in out and "10.200.2.2" in out

    # 2) 默认双账号 -l --json 输出合并结构
    assert sessions.main(["-l", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["primary"]["sessions"][0]["ip"] == "10.200.1.1"
    assert payload["wlan"]["sessions"][0]["ip"] == "10.200.2.2"

    # 3) 默认双账号 -w --json 输出合法单 JSON
    assert sessions.main(["-w", "--interval", "0", "--json"]) == 0
    watch_out = capsys.readouterr()
    watch_json = json.loads(watch_out.out)
    assert "primary" in watch_json and "wlan" in watch_json

    # 4) --wlan 只查无线账号
    created_accounts.clear()
    assert sessions.main(["--wlan", "-l", "--json"]) == 0
    single_wlan = json.loads(capsys.readouterr().out)
    assert created_accounts == ["acctB2026"]
    assert single_wlan[0]["ip"] == "10.200.2.2"

    # 5) --account 显式覆盖
    created_accounts.clear()
    assert sessions.main(["--account", "custom99", "-l"]) == 0
    assert created_accounts == ["custom99"]
    capsys.readouterr()

    # 6) --account 与 --wlan 互斥
    assert sessions.main(["--account", "x", "--wlan", "-l"]) == 3
    capsys.readouterr()


def test_sessions_cli_wlan_partial_creds_rejected(monkeypatch, capsys):
    import sessions
    monkeypatch.setattr(sessions, "load_settings", lambda: {
        "PORTAL_IP": "10.255.252.12",
        "PORTAL_API": "http://10.255.252.12:803/eportal/portal/",
        "USERNAME": "acctA2026", "PASSWORD": "passA",
        "WLAN_USERNAME": "acctB2026", "WLAN_PASSWORD": "",
    })
    assert sessions.main(["--wlan", "-l"]) == 3
    err = capsys.readouterr().err
    assert "[WARN]" in err and "配置不完整" in err


# ---------------------------------------------------------------------------
# 5. Python 3.8 AST 兼容性校验
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("rel_path", [
    "nau_core.py",
    "nau_autologin.pyw",
    "diagnose.py",
    "sessions.py",
])
def test_modified_files_python38_ast_compatible(rel_path):
    source = (ROOT / rel_path).read_text(encoding="utf-8")
    ast.parse(source, filename=rel_path, feature_version=(3, 8))
