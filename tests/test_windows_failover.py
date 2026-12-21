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
    assert "-AddressFamily IPv4 -Metric 25" in calls[0][-1]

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
