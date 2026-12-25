# -*- coding: utf-8 -*-
"""南审校园网 eportal 自动登录 —— 命令行薄壳。

本文件**不含任何认证实现**：
  * 配置来自 nau_auth.load_config()
  * 在线判定来自 nau_core.is_online()
  * 登录来自 nau_auth.login() / nau_auth.ensure_online()
（见 docs/FIX_SPEC_2026-12.md 第五节：CLI 只做参数解析、调用与输出。）

用法：
  python nau_portal_login.py                 # 检查在线，离线则自动登录
  python nau_portal_login.py --force         # 忽略在线状态，强制重新登录
  python nau_portal_login.py --status        # 只查在线状态（0 在线 / 1 离线）
  python nau_portal_login.py --source-ip IP  # 绑定指定源 IP 判活与登录
  python nau_portal_login.py --use-proxy     # 本次启用系统/环境代理
  python nau_portal_login.py --quiet         # 减少输出

退出码：0 在线或登录成功，1 失败，2 缺凭据。
"""

import argparse
import sys

import nau_auth


def _parse_args(argv=None):
    parser = argparse.ArgumentParser(
        description="南审 eportal 自动登录（CAS OAuth，委托 nau_auth / nau_core）")
    parser.add_argument("--force", action="store_true",
                        help="忽略在线状态，强制重新登录")
    parser.add_argument("--status", action="store_true",
                        help="只检查在线状态")
    parser.add_argument("--exact", action="store_true",
                        help="保留参数：现在统一走 online_list，等同默认行为")
    parser.add_argument("--quiet", action="store_true",
                        help="减少输出")
    parser.add_argument("--source-ip", default="", metavar="IP",
                        help="指定源 IP，判活与登录都绑定该地址")
    parser.add_argument("--use-proxy", action="store_true",
                        help="本次启用系统/环境代理（默认关闭）")
    return parser.parse_args(argv)


def _probe_ip(cfg, source_ip):
    """确定判活用的源 IP：显式给的最优先，否则让 nau_core 按路由选。"""
    if source_ip:
        return source_ip
    try:
        from nau_core import local_ip_for
        return local_ip_for(cfg.portal_ip)
    except Exception:
        return None


def _check_status(cfg, source_ip, quiet):
    """只查在线状态。返回退出码（0 在线 / 1 离线或查询失败）。"""
    try:
        from nau_core import is_online
    except Exception as exc:
        if not quiet:
            print("[FAIL] nau_core 不可用: %s" % exc)
        return 1

    probe_ip = _probe_ip(cfg, source_ip)
    if not probe_ip:
        if not quiet:
            print("[FAIL] 无法确定本机出口 IP（portal_ip=%s）" % cfg.portal_ip)
        return 1

    try:
        online, row, reason = is_online(probe_ip, source_ip=probe_ip, account=cfg.username)
    except Exception as exc:
        # 查询失败与"未在线"必须区分开：这里统一按失败处理并说明
        if not quiet:
            print("[FAIL] 在线查询失败: %s" % exc)
        return 1

    if quiet:
        print("在线" if online else "离线")
    else:
        print("%s | IP=%s | %s" % ("在线" if online else "离线", probe_ip,
                                   reason or "无附加信息"))
        if online and isinstance(row, dict):
            print("  会话: ip=%s mac=%s session=%s" % (
                row.get("online_ip", "?"), row.get("online_mac", "?"),
                row.get("online_session", "?")))
    return 0 if online else 1


def _has_credentials(cfg):
    """凭据缺失时给出明确指引。"""
    if cfg.username and cfg.password:
        return True, "ok"
    return False, ("缺少凭据：请在 .env 或环境变量中设置 "
                   "NAU_USERNAME / NAU_PASSWORD，参考 .env.example。")


def _report(result, quiet):
    """输出 AuthResult，返回退出码。"""
    prefix = "[OK] " if result.ok else "[FAIL] "
    print(prefix + result.msg)
    if quiet:
        return 0 if result.ok else 1

    detail = result.detail or {}
    if detail.get("local_ip"):
        print("  源 IP: %s%s" % (detail["local_ip"],
                                 "（已绑定）" if detail.get("bind_source_ip") else "（未绑定）"))
    if "use_proxy" in detail:
        print("  代理: %s" % ("启用" if detail["use_proxy"] else "关闭"))

    verified = detail.get("verified")
    if verified is not None or detail.get("verify_reason"):
        label = {True: "在线", False: "离线", None: "未判定"}.get(verified, "未判定")
        print("  门户判活: %s | %s" % (label, detail.get("verify_reason", "")))

    attempts = detail.get("attempts") or []
    if attempts:
        print("  尝试记录 %d 条:" % len(attempts))
        for item in attempts:
            print("    #%s exec=%s ocr=%s -> %s" % (
                item.get("attempt", "?"),
                (item.get("execution") or "-")[:12],
                item.get("ocr") or "-",
                item.get("reason") or "-"))

    if detail.get("final_url"):
        print("  最终落地: %s" % str(detail["final_url"])[:160])
    if detail.get("cookie"):
        print("  cookie: %s" % detail["cookie"])
    return 0 if result.ok else 1


def main(argv=None):
    args = _parse_args(argv)

    # 配置：环境变量 / .env 全部由 nau_auth 统一负责
    cfg = nau_auth.load_config()
    if args.use_proxy:
        # 命令行显式要求时覆盖配置里的代理开关
        cfg.use_proxy = True

    source_ip = (args.source_ip or "").strip() or None

    # --exact 现在等价于默认行为（判活统一走 online_list），保留参数兼容旧调用
    if args.status:
        return _check_status(cfg, source_ip, args.quiet)

    ok_cred, cred_msg = _has_credentials(cfg)
    if not ok_cred:
        print("[FAIL] " + cred_msg)
        return 2

    try:
        result = nau_auth.ensure_online(cfg, source_ip=source_ip,
                                        force=args.force, verbose=not args.quiet)
    except Exception as exc:
        # 兜底：nau_auth 内部已捕获绝大多数异常，这里仍保证有明确退出码
        print("[FAIL] 登录流程异常: %s" % exc)
        return 1

    return _report(result, args.quiet)


if __name__ == "__main__":
    sys.exit(main())
