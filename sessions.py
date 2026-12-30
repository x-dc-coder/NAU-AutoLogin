#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
南京审计大学校园网会话管理命令行工具 (纯标准库, 跨平台)
Project: NAU-AutoLogin
Location: sessions.py

用法:
  python sessions.py -l                     列出账号全部在线会话
  python sessions.py -k 10.200.34.163       按 IP 强制下线指定会话
  python sessions.py -k 393587733           按会话 id 强制下线
  python sessions.py -k-all                 下线全部会话 (需确认, --yes 跳过确认)
  python sessions.py -k-all --exclude 10.100.109.52   下线全部但保留指定 IP
  python sessions.py -w                     流量巡检: 两次采样, 找出零流量幽灵会话
  python sessions.py -w --interval 300 --min-age 1800
  python sessions.py -d [YYYYMM]            历史会话详单 (接口已随旧门户下线, 仅作提示)
  python sessions.py -l --json              JSON 输出 (便于脚本集成)

退出码: 0=成功 1=网络/请求失败 2=门户业务错误 3=参数错误

2026-12-01 适配说明 (契约 docs/FIX_SPEC_2026-12.md):
  1. 认证服务器由旧自服务门户 10.255.254.23 迁移到深澜 eportal 10.255.252.12，
     默认 PORTAL_IP 同步改为 10.255.252.12 (旧地址已彻底下线, F11)。
  2. 门户下线语义变了：按 F3，logout 不带 wlan_user_ip + wlan_user_mac 会注销
     账号下**全部**会话；按 F4，两者同时带齐才只注销该**单条**会话。
     因此本工具一律把 SessionInfo 对象交给 PortalSessionManager.kick()，
     由它在 nau_core.logout 里强制带齐 ip 与 mac —— 注销是**按单条会话定向**的，
     不会影响同账号的其他设备 (手机/平板/树莓派等保持在线)。
  3. 旧自服务接口 /api/selfservice/v1/acctdetail 随旧门户一并下线，-d 只做提示。
"""

import os
import sys
import json
import time
import argparse
import configparser
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import nau_core
from session_manager import (
    PortalSessionManager,
    PortalAPIError,
    human_bytes,
    human_duration,
)


# ==================== 最小配置加载 (与守护进程同语义, 自包含) ====================

def get_script_dir():
    return os.path.dirname(os.path.abspath(__file__))


def get_default_user_dir():
    user_home = os.environ.get("USERPROFILE") or os.path.expanduser("~")
    user_dir = os.path.join(user_home, ".nau-autologin")
    try:
        os.makedirs(user_dir, exist_ok=True)
    except Exception:
        pass
    return user_dir


def load_env():
    """加载 .env: 1. 脚本同目录; 2. %USERPROFILE%/.nau-autologin/"""
    env_paths = [
        os.path.join(get_script_dir(), ".env"),
        os.path.join(get_default_user_dir(), ".env"),
    ]
    for p in env_paths:
        if not os.path.exists(p):
            continue
        try:
            with open(p, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#") or "=" not in line:
                        continue
                    k, v = line.split("=", 1)
                    k, v = k.strip(), v.strip()
                    if (v.startswith('"') and v.endswith('"')) or (v.startswith("'") and v.endswith("'")):
                        v = v[1:-1]
                    else:
                        v = v.split("#", 1)[0].strip()
                    if k and k not in os.environ:
                        os.environ[k] = v
        except Exception:
            pass
        break


def load_settings():
    """读取配置。PORTAL_IP 默认值已随门户迁移改为 10.255.252.12。"""
    load_env()
    cfg = configparser.ConfigParser()
    for p in (os.path.join(get_script_dir(), "config.ini"),
              os.path.join(get_default_user_dir(), "config.ini")):
        if os.path.exists(p):
            try:
                cfg.read(p, encoding="utf-8")
            except Exception:
                pass
            break
    return {
        # 旧自服务门户 10.255.254.23 已下线 (F11)，默认随之迁到深澜 eportal
        "PORTAL_IP": os.environ.get("NAU_PORTAL_IP", "10.255.252.12").strip(),
        # eportal API 基址 (注意端口 803；OAuth 回调用的是 801)
        "PORTAL_API": os.environ.get("NAU_PORTAL_API", "http://10.255.252.12:803/eportal/portal/").strip(),
        # 账号级会话查询依赖 user_account 参数，缺它拿不到账号下全部在线会话
        "USERNAME": os.environ.get("NAU_USERNAME", "").strip(),
        "PASSWORD": os.environ.get("NAU_PASSWORD", "").strip(),
        # 可选的无线通道专用账号
        "WLAN_USERNAME": os.environ.get("NAU_WLAN_USERNAME", "").strip(),
        "WLAN_PASSWORD": os.environ.get("NAU_WLAN_PASSWORD", "").strip(),
        "ENABLE_SESSION_CLEANUP": cfg.getboolean("session_mgmt", "enable_session_cleanup", fallback=True),
        "RECENT_IPS_MAX": cfg.getint("session_mgmt", "recent_ips_max", fallback=5),
    }


def _mask_account(account):
    if hasattr(nau_core, "mask_account"):
        return nau_core.mask_account(account)
    text = str(account or "").strip()
    if not text:
        return "<未配置>"
    if len(text) <= 2:
        return "***"
    if len(text) <= 4:
        return text[0] + "***"
    return text[:2] + "***" + text[-2:]


def resolve_wlan_account(settings):
    """返回 (wlan_account, is_dedicated, is_partial, warning)。"""
    p_user = str((settings or {}).get("USERNAME") or "").strip()
    p_pass = str((settings or {}).get("PASSWORD") or "").strip()
    w_user = str((settings or {}).get("WLAN_USERNAME") or "").strip()
    w_pass = str((settings or {}).get("WLAN_PASSWORD") or "").strip()
    is_partial = bool(w_user) != bool(w_pass)
    eff_user, _eff_pass, is_dedicated, warn = nau_core.resolve_channel_credentials(
        p_user, p_pass, w_user, w_pass, channel="wlan")
    return eff_user, is_dedicated, is_partial, warn


def create_manager(settings, account=None):
    """
    构造 PortalSessionManager。

    新版会话管理是委托 nau_core 的薄壳，构造签名可能带 api_base / account / mac 等
    扩展形参；旧版只接受 portal_ip。这里按"先富后简"尝试，兼容并行改写期的两种实现，
    任一形态都不会抛 TypeError 打断命令行工具。
    """
    portal_ip = settings.get("PORTAL_IP")
    target_account = settings.get("USERNAME") if account is None else account
    rich_kwargs = {
        "api_base": settings.get("PORTAL_API"),
        "account": target_account or None,
    }
    try:
        return PortalSessionManager(portal_ip, **rich_kwargs)
    except TypeError:
        return PortalSessionManager(portal_ip)


# ==================== 输出格式化 ====================

def print_session_table(sessions):
    if not sessions:
        print("当前账号无在线会话。")
        return
    print("在线会话数: %d" % len(sessions))
    print("%-4s %-16s %-19s %-12s %-18s %-12s %-16s %s"
          % ("序号", "IP", "MAC", "区域", "上线时间", "时长", "下行/上行", "会话id"))
    print("-" * 118)
    for i, s in enumerate(sessions, 1):
        lt = s.login_time.strftime("%m-%d %H:%M:%S") if s.login_time else "N/A"
        area = (s.area or "")[:10]
        traffic = human_bytes(s.rx_bytes) + "/" + human_bytes(s.tx_bytes)
        print("%-4d %-16s %-19s %-12s %-18s %-12s %-16s %s"
              % (i, s.ip, s.mac, area, lt, human_duration(s.duration), traffic, s.sid))


def find_session_by_id(mgr, sid_text):
    """
    按会话 id 精确定位 SessionInfo。

    新版 sid 取自 eportal 的 online_session，可能是字符串也可能是整数，
    这里统一按字符串比对，避免类型不一致导致的"找不到"。
    """
    target = str(sid_text).strip()
    for s in mgr.list_sessions():
        if str(s.sid).strip() == target:
            return s
    return None


# ==================== 子命令实现 ====================

def cmd_list(mgr, as_json, extra_wlan_mgr=None, primary_label="", wlan_label=""):
    sessions = mgr.list_sessions()
    if extra_wlan_mgr is None:
        if as_json:
            print(json.dumps([s.to_dict() for s in sessions], ensure_ascii=False, indent=2))
        else:
            print_session_table(sessions)
        return 0

    wlan_sessions = extra_wlan_mgr.list_sessions()
    if as_json:
        print(json.dumps({
            "primary": {
                "account": primary_label,
                "sessions": [s.to_dict() for s in sessions],
            },
            "wlan": {
                "account": wlan_label,
                "sessions": [s.to_dict() for s in wlan_sessions],
            },
        }, ensure_ascii=False, indent=2))
    else:
        print("===== [ 主账号: %s ] =====" % primary_label)
        print_session_table(sessions)
        print("\n===== [ 无线专用账号: %s ] =====" % wlan_label)
        print_session_table(wlan_sessions)
    return 0


def cmd_kick(mgr, target):
    """
    target 为 IP (含点) 或纯数字会话 id。

    定向注销 (需求 3/F4)：始终把 SessionInfo 对象交给 mgr.kick()，由 session_manager
    转调 nau_core.logout(ip, mac)，确保请求同时带 wlan_user_ip 与 wlan_user_mac。
    绝不裸传 id 或发匿名 logout —— 那样会按 F3 注销账号下全部会话，误伤其他设备。
    """
    target = target.strip()
    if target.replace(".", "").isdigit() and "." in target:
        s = mgr.find_by_ip(target)
        if s is None:
            print("[跳过] %s 当前无在线会话 (可能已超时自动清除)" % target)
            return 0
        print("命中会话: IP=%s MAC=%s 区域=%s 会话id=%s" % (s.ip, s.mac, s.area, s.sid))
        ok, msg = mgr.kick(s)
    elif target.isdigit():
        # 纯数字 id：先定位到会话对象，拿到 ip+mac 才能定向注销
        s = find_session_by_id(mgr, target)
        if s is None:
            print("[跳过] 会话 id %s 当前无在线会话 (可能已超时自动清除)" % target)
            return 0
        print("按会话 id 下线: %s -> IP=%s MAC=%s 区域=%s" % (target, s.ip, s.mac, s.area))
        ok, msg = mgr.kick(s)
    else:
        print("参数错误: '%s' 既不是 IP 也不是数字 id" % target, file=sys.stderr)
        return 3
    if ok:
        print("下线成功: %s" % target)
        return 0
    print("下线失败: %s" % msg, file=sys.stderr)
    return 1


def cmd_kick_all(mgr, exclude, assume_yes):
    sessions = mgr.list_sessions()
    if not sessions:
        print("当前账号无在线会话。")
        return 0
    targets = [s for s in sessions if s.ip not in set(exclude or [])]
    skipped = [s for s in sessions if s.ip in set(exclude or [])]
    if not targets:
        print("没有可下线的会话 (全部被 --exclude 排除)。")
        return 0
    print("将下线以下会话:")
    for s in targets:
        lt = s.login_time.strftime("%m-%d %H:%M:%S") if s.login_time else "N/A"
        print("  %-16s %-19s %-12s 上线=%s id=%s" % (s.ip, s.mac, s.area, lt, s.sid))
    for s in skipped:
        print("  [保留] %s" % s.ip)
    if not assume_yes:
        try:
            answer = input("确认下线以上 %d 个会话? [y/N] " % len(targets)).strip().lower()
        except EOFError:
            answer = ""
        if answer not in ("y", "yes"):
            print("已取消。")
            return 0
    failed = 0
    for s in targets:
        # 逐条定向注销：每条都带自己的 ip+mac，只清这一条会话
        ok, msg = mgr.kick(s)
        status = "成功" if ok else "失败(%s)" % msg
        print("  %-16s -> %s" % (s.ip, status))
        if not ok:
            failed += 1
    print("完成: 成功 %d 个, 失败 %d 个" % (len(targets) - failed, failed))
    return 0 if failed == 0 else 1


def _collect_watch_result(mgr, interval, min_age, progress_stream=None):
    """采样两次并返回巡检结果字典；失败时抛出异常。"""
    out = progress_stream if progress_stream is not None else sys.stdout
    print("[巡检] 第 1 次采样 ...", file=out)
    snap1 = mgr.traffic_snapshot()
    print("[巡检] 第 1 次采样完成 (%d 个会话), 等待 %d 秒后第 2 次采样 ..." % (len(snap1), interval),
          file=out)
    if interval > 0:
        time.sleep(interval)
    snap2 = mgr.traffic_snapshot()

    ghosts, active, gone, new = [], [], [], []
    for ip, (rx2, tx2, dur2, lt2) in snap2.items():
        if ip not in snap1:
            new.append(ip)
            continue
        rx1, tx1, dur1, _ = snap1[ip]
        delta = (rx2 + tx2) - (rx1 + tx1)
        if delta <= 0 and dur2 >= min_age:
            ghosts.append({"ip": ip, "delta_bytes": delta, "duration": dur2,
                           "rx": rx2, "tx": tx2, "login_time": lt2})
        else:
            active.append({"ip": ip, "delta_bytes": delta, "duration": dur2})
    for ip in snap1:
        if ip not in snap2:
            gone.append(ip)
    return {"ghosts": ghosts, "active": active,
            "offline_during_watch": gone, "new_sessions": new}


def _print_watch_result(result, interval, min_age):
    ghosts = result["ghosts"]
    active = result["active"]
    gone = result["offline_during_watch"]
    new = result["new_sessions"]
    print("\n[巡检结果] 采样间隔 %ds, 幽灵判定阈值: 上线 >= %s 且流量增量为 0"
          % (interval, human_duration(min_age)))
    print("  活跃会话: %d 个" % len(active))
    for a in active:
        print("    %-16s 增量 %-10s 已在线 %s"
              % (a["ip"], human_bytes(max(a["delta_bytes"], 0)), human_duration(a["duration"])))
    if gone:
        print("  巡检期间自行掉线: %d 个 -> %s" % (len(gone), ", ".join(gone)))
    if new:
        print("  巡检期间新上线: %d 个 -> %s" % (len(new), ", ".join(new)))
    if ghosts:
        print("  !! 疑似幽灵会话: %d 个 (零流量且上线较久, 设备可能已离开)" % len(ghosts))
        for g in ghosts:
            lt = g["login_time"].strftime("%m-%d %H:%M:%S") if g["login_time"] else "N/A"
            print("    %-16s 上线=%s 已在线 %s 总流量 %s"
                  % (g["ip"], lt, human_duration(g["duration"]),
                     human_bytes(g["rx"] + g["tx"])))
        print("  清理命令: python sessions.py -k <IP>")
    else:
        print("  未发现幽灵会话。")


def cmd_watch(mgr, interval, min_age, as_json, extra_wlan_mgr=None,
              primary_label="", wlan_label=""):
    """流量巡检: 两次采样算增量, 零增量且上线较久的会话判定为幽灵会话"""
    progress_stream = sys.stderr if as_json else sys.stdout
    if extra_wlan_mgr is None:
        try:
            result = _collect_watch_result(
                mgr, interval, min_age, progress_stream=progress_stream)
        except Exception as e:
            print("请求失败: %s" % e, file=sys.stderr)
            return 1
        if as_json:
            print(json.dumps(result, ensure_ascii=False, indent=2, default=str))
            return 0
        _print_watch_result(result, interval, min_age)
        return 0

    try:
        if not as_json:
            print("===== [ 流量巡检 - 主账号: %s ] =====" % primary_label)
        p_result = _collect_watch_result(
            mgr, interval, min_age, progress_stream=progress_stream)
        if not as_json:
            _print_watch_result(p_result, interval, min_age)
            print("\n===== [ 流量巡检 - 无线专用账号: %s ] =====" % wlan_label)
        w_result = _collect_watch_result(
            extra_wlan_mgr, interval, min_age, progress_stream=progress_stream)
        if not as_json:
            _print_watch_result(w_result, interval, min_age)
    except Exception as e:
        print("请求失败: %s" % e, file=sys.stderr)
        return 1

    if as_json:
        print(json.dumps({
            "primary": {"account": primary_label, "watch": p_result},
            "wlan": {"account": wlan_label, "watch": w_result},
        }, ensure_ascii=False, indent=2, default=str))
    return 0


def cmd_detail(mgr, month):
    """
    历史会话详单。

    旧自服务接口 /api/selfservice/v1/acctdetail 随认证服务器迁移一并下线 (F11)，
    深澜 eportal 未暴露等价接口。这里明确提示并返回 0，不再调用 mgr.acct_detail()，
    以免下游薄壳实现变化时抛异常或被误读成"确实没有历史记录"。
    """
    requested = month or "当月"
    print("该接口已随旧门户下线: /api/selfservice/v1/acctdetail (请求月份: %s)" % requested)
    print("旧自服务门户 10.255.254.23 已完全不可达, 深澜 eportal 未提供历史详单接口。")
    print("如需历史会话记录, 请在校园网自助服务网页端查看。")
    return 0


# ==================== 入口 ====================

def main(argv=None):
    parser = argparse.ArgumentParser(
        description="NAU 校园网会话管理工具 (列表/强制下线/流量巡检/历史详单)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="示例:\n"
               "  python sessions.py -l\n"
               "  python sessions.py -k 10.200.34.163\n"
               "  python sessions.py -k-all --exclude 10.100.109.52\n"
               "  python sessions.py -w --interval 600 --min-age 1800\n")
    parser.add_argument("-l", "--list", action="store_true", help="列出全部在线会话")
    parser.add_argument("-k", "--kick", metavar="IP_OR_ID", help="强制下线指定会话 (按 IP 或会话 id)")
    parser.add_argument("-k-all", "--kick-all", action="store_true", help="强制下线全部会话 (需确认)")
    parser.add_argument("--exclude", nargs="*", default=[], metavar="IP",
                        help="配合 -k-all 使用, 保留指定 IP 不下线")
    parser.add_argument("--yes", action="store_true", help="-k-all 跳过交互确认")
    parser.add_argument("-w", "--watch", action="store_true",
                        help="流量巡检: 两次采样找出零流量幽灵会话")
    parser.add_argument("--interval", type=int, default=600,
                        help="巡检两次采样间隔秒数 (默认 600)")
    parser.add_argument("--min-age", type=int, default=1800,
                        help="巡检幽灵判定: 最短上线时长秒 (默认 1800)")
    parser.add_argument("-d", "--detail", nargs="?", const="", default=None, metavar="YYYYMM",
                        help="查看历史会话详单 (该接口已随旧门户下线)")
    parser.add_argument("--account", metavar="ID", default=None,
                        help="显式指定要查询/管理的校园网账号 (默认为主账号 NAU_USERNAME)")
    parser.add_argument("--wlan", action="store_true",
                        help="使用无线专用账号 (NAU_WLAN_USERNAME) 查询或管理会话")
    parser.add_argument("--json", action="store_true", help="以 JSON 输出")
    args = parser.parse_args(argv)

    if args.account and args.wlan:
        print("参数错误: --account 与 --wlan 不能同时指定", file=sys.stderr)
        return 3

    settings = load_settings()
    primary_account = settings.get("USERNAME", "")
    wlan_account, wlan_dedicated, wlan_partial, wlan_warn = resolve_wlan_account(settings)
    if wlan_warn:
        print("[WARN] %s" % wlan_warn, file=sys.stderr)

    has_distinct_wlan = bool(
        wlan_dedicated and wlan_account
        and wlan_account.casefold() != primary_account.casefold()
    )

    if args.wlan:
        if wlan_partial:
            print("参数错误: 无线专用凭据配置不完整，拒绝操作（请同时配置 NAU_WLAN_USERNAME 与 NAU_WLAN_PASSWORD）",
                  file=sys.stderr)
            return 3
        if not wlan_dedicated:
            print("[提示] 未配置独立无线账号 NAU_WLAN_USERNAME/NAU_WLAN_PASSWORD，回退使用主账号 %s"
                  % _mask_account(primary_account), file=sys.stderr)
        active_account = wlan_account
    elif args.account:
        active_account = str(args.account).strip()
    else:
        active_account = primary_account

    mgr = create_manager(settings, account=active_account)
    dual_view = bool(not args.account and not args.wlan and has_distinct_wlan)
    extra_wlan_mgr = create_manager(settings, account=wlan_account) if dual_view else None

    actions = [args.list, bool(args.kick), args.kick_all, args.watch, args.detail is not None]
    if not any(actions):
        args.list = True  # 无参数默认列表

    if dual_view and (args.kick or args.kick_all):
        print("[提示] 检测到独立无线账号 %s；当前踢人操作仅作用于主账号 %s，"
              "如需管理无线账号会话请加 --wlan 或 --account <id>"
              % (_mask_account(wlan_account), _mask_account(primary_account)),
              file=sys.stderr)

    rc = 0
    try:
        if args.list:
            rc = cmd_list(
                mgr, args.json,
                extra_wlan_mgr=extra_wlan_mgr,
                primary_label=_mask_account(primary_account),
                wlan_label=_mask_account(wlan_account),
            ) or rc
        if args.kick:
            rc = cmd_kick(mgr, args.kick) or rc
        if args.kick_all:
            rc = cmd_kick_all(mgr, args.exclude, args.yes) or rc
        if args.watch:
            rc = cmd_watch(
                mgr, args.interval, args.min_age, args.json,
                extra_wlan_mgr=extra_wlan_mgr,
                primary_label=_mask_account(primary_account),
                wlan_label=_mask_account(wlan_account),
            ) or rc
        if args.detail is not None:
            rc = cmd_detail(mgr, args.detail or None) or rc
    except PortalAPIError as e:
        print("门户接口业务错误: %s" % e, file=sys.stderr)
        return 2
    except Exception as e:
        print("请求失败 (请确认已在校园网环境): %s" % e, file=sys.stderr)
        return 1
    return rc


if __name__ == "__main__":
    sys.exit(main())
