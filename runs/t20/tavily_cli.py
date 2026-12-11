#!/usr/bin/env python3
"""Tavily 账号自动化 CLI（登录 / 注册 / 密钥管理 / 额度查询）。

绕过点：
  * auth.tavily.com 的 Cloudflare WAF 硬拦 → 换用 Auth0 租户域名 tavily.us.auth0.com；
  * Auth0 登录页的 Turnstile → 干净 Chrome（手动启动 + CDP 接管）+ 坐标点击/打码/人工兜底。

用法示例：
  python3 tavily_cli.py doctor
  python3 tavily_cli.py login --email you@example.com
  python3 tavily_cli.py keys list
  python3 tavily_cli.py quota --api-key tvly-xxxx
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

# 允许从任意目录运行
sys.path.insert(0, str(Path(__file__).resolve().parent))

from tavily_cf import config, session  # noqa: E402
from tavily_cf.util import jdump, log, mask, set_verbose  # noqa: E402

EXIT_OK = 0
EXIT_USAGE = 2
EXIT_AUTH = 3
EXIT_FAIL = 4


def _print(obj, as_json: bool) -> None:
    if as_json:
        print(json.dumps(obj, ensure_ascii=False, indent=2))
    elif isinstance(obj, (dict, list)):
        print(jdump(obj))
    else:
        print(obj)


def _state_path(args) -> Path:
    return Path(args.state).expanduser()


def _load_state(args):
    try:
        st = session.load_state(_state_path(args))
    except FileNotFoundError as e:
        raise session.SessionExpired(str(e)) from e
    session.require_app_session(st)
    return st


def _dashboard(args):
    from tavily_cf.api import DashboardClient

    st = _load_state(args)
    http = session.dashboard_from_state(st)
    return DashboardClient(http, oid=getattr(args, "oid", None))


# --------------------------------------------------------------------------
def cmd_doctor(args) -> int:
    from tavily_cf import flow
    from tavily_cf.util import raw_set_cookie

    report = {"checks": [], "ok": True}

    def add(name, ok, detail):
        report["checks"].append({"name": name, "ok": ok, "detail": detail})
        report["ok"] = report["ok"] and ok

    # 依赖
    try:
        import playwright  # noqa: F401

        add("playwright", True, getattr(playwright, "__version__", "installed"))
    except Exception as e:  # noqa: BLE001
        add("playwright", False, str(e))
    try:
        import curl_cffi

        add("curl_cffi", True, curl_cffi.__version__)
    except Exception as e:  # noqa: BLE001
        add("curl_cffi", False, str(e) + "（可用 requests 退化，但建议安装）")
    try:
        from tavily_cf.browser import find_chrome

        add("chrome", True, find_chrome())
    except Exception as e:  # noqa: BLE001
        add("chrome", False, str(e))
    add("DISPLAY", bool(os.environ.get("DISPLAY") or Path("/tmp/.X11-unix/X2").exists()),
        os.environ.get("DISPLAY", "(unset)"))

    # 网络与 WAF 对比
    try:
        http = session.make_session()
        r_custom = http.get(f"https://{config.CUSTOM_AUTH_HOST}/", allow_redirects=False, timeout=20)
        add("custom_auth_host", True,
            f"https://{config.CUSTOM_AUTH_HOST}/ -> HTTP {r_custom.status_code}"
            + ("（WAF 硬拦，符合预期，走 tenant 域名）" if r_custom.status_code == 403 else ""))
    except Exception as e:  # noqa: BLE001
        add("custom_auth_host", True, f"请求失败（不影响绕过路径）：{e}")

    try:
        http = session.make_session()
        fl = flow.start_flow(http)
        r_tenant = http.get(fl.tenant_url, allow_redirects=True, timeout=30)
        ok = r_tenant.status_code == 200 and "cloudflare" not in r_tenant.text[:500].lower()
        add("tenant_host", ok, f"登录页 HTTP {r_tenant.status_code}，长度 {len(r_tenant.text)}")
    except Exception as e:  # noqa: BLE001
        add("tenant_host", False, f"{e}")

    try:
        http = session.make_session()
        r_app = http.get(config.APP_BASE + "/home", timeout=20)
        add("app_host", r_app.status_code == 200, f"/home -> HTTP {r_app.status_code}")
    except Exception as e:  # noqa: BLE001
        add("app_host", False, str(e))

    try:
        import curl_cffi.requests as cr

        r_api = cr.get(config.API_BASE + "/usage", headers={"Authorization": "Bearer tvly-invalid"},
                       impersonate="chrome", timeout=20)
        add("api_usage_endpoint", r_api.status_code == 401,
            f"/usage(bad key) -> HTTP {r_api.status_code}（401 表示端点存在且无需浏览器）")
    except Exception as e:  # noqa: BLE001
        add("api_usage_endpoint", False, str(e))

    # 会话状态（仅信息项，不影响 doctor 结论）
    try:
        st = session.load_state(_state_path(args))
        add("session_file", True,
            f"{_state_path(args)}（{len(st.get('cookies', []))} cookies，"
            f"appSession={'yes' if session.has_app_session(st) else 'no'}，"
            f"{session.state_age_hours(st):.1f}h 前）")
    except Exception:  # noqa: BLE001
        add("session_file", True, "尚未登录（运行 login 建立会话；可选）")

    _print(report, args.json)
    return EXIT_OK if report["ok"] else EXIT_FAIL


def cmd_login(args) -> int:
    from tavily_cf import login as login_mod
    from tavily_cf.solver import make_solver

    try:
        solver = make_solver(args.solver, args.solver_key)
    except Exception as e:  # noqa: BLE001
        log(f"打码平台初始化失败：{e}")
        return EXIT_USAGE

    try:
        res = login_mod.login(
            email=args.email,
            password=args.password,
            manual=args.manual,
            state_path=_state_path(args),
            profile=Path(args.profile).expanduser(),
            proxy=args.proxy,
            headless=args.headless,
            timeout=args.timeout,
            solver=solver,
            otp=args.otp,
            otp_command=args.otp_command,
            keep_open=args.keep_open,
            verify=not args.no_verify,
        )
    except KeyboardInterrupt:
        log("已取消")
        return 130
    except Exception as e:  # noqa: BLE001
        log(f"登录失败：{e}")
        return EXIT_AUTH

    out = {
        "email": res.email,
        "state": str(res.state_path),
        "cookies": res.cookies,
        "account": res.account,
    }
    _print(out, args.json)
    return EXIT_OK


def cmd_register(args) -> int:
    from tavily_cf import login as login_mod
    from tavily_cf.solver import make_solver

    try:
        solver = make_solver(args.solver, args.solver_key)
        login_mod.register(
            email=args.email,
            password=args.password,
            state_path=_state_path(args),
            profile=Path(args.profile).expanduser(),
            proxy=args.proxy,
            headless=args.headless,
            timeout=args.timeout,
            solver=solver,
            keep_open=args.keep_open,
        )
    except KeyboardInterrupt:
        return 130
    except Exception as e:  # noqa: BLE001
        log(f"注册失败：{e}")
        return EXIT_FAIL
    return EXIT_OK


def cmd_whoami(args) -> int:
    try:
        dash = _dashboard(args)
        acct = dash.account()
        try:
            orgs = dash.organizations()
        except Exception:  # noqa: BLE001
            orgs = None
        _print({"account": acct, "organizations": orgs}, args.json)
        return EXIT_OK
    except session.SessionExpired as e:
        log(str(e))
        return EXIT_AUTH
    except Exception as e:  # noqa: BLE001
        log(f"查询失败：{e}")
        return EXIT_FAIL


def cmd_keys(args) -> int:
    from tavily_cf.api import find_key

    try:
        dash = _dashboard(args)
        if args.keys_cmd == "list":
            keys = dash.keys(args.oid)
            out = []
            items = keys.get("keys", keys) if isinstance(keys, dict) else keys
            if isinstance(items, list):
                for k in items:
                    if isinstance(k, dict):
                        out.append({
                            "name": k.get("name"),
                            "last4": k.get("key_last4") or (k.get("key") or "")[-4:],
                            "limit": k.get("limit"),
                            "usage": k.get("usage") or k.get("credits_used"),
                            "id": k.get("key_hash") or k.get("id"),
                            "type": k.get("key_type"),
                        })
            _print(out, args.json)
            return EXIT_OK

        if args.keys_cmd == "create":
            res = dash.create_key(args.name, limit=args.limit, oid=args.oid)
            key = (res or {}).get("key") if isinstance(res, dict) else None
            if key:
                log(f"已创建 key：{mask(key, 8)}")
            _print(res, args.json)
            return EXIT_OK

        if args.keys_cmd == "delete":
            keys = dash.keys(args.oid)
            key = find_key(keys, args.ref)
            if not key:
                log(f"找不到 key：{args.ref}。先运行 `keys list` 查看。")
                return EXIT_USAGE
            dash.delete_key(key)
            log(f"已删除 key：{key.get('name') or args.ref}")
            _print({"deleted": True, "name": key.get("name"), "ref": args.ref}, args.json)
            return EXIT_OK

        return EXIT_USAGE
    except session.SessionExpired as e:
        log(str(e))
        return EXIT_AUTH
    except Exception as e:  # noqa: BLE001
        log(f"密钥操作失败：{e}")
        return EXIT_FAIL


def cmd_quota(args) -> int:
    api_key = args.api_key or os.environ.get("TAVILY_API_KEY")
    if api_key:
        from tavily_cf.api import TavilyAPI

        try:
            data = TavilyAPI(api_key).usage()
            _print(data, args.json)
            return EXIT_OK
        except Exception as e:  # noqa: BLE001
            log(f"额度查询失败（API key 通道）：{e}")
            return EXIT_FAIL

    # 没有 API key：用 dashboard 会话查
    try:
        dash = _dashboard(args)
        oid = dash.resolve_oid() if not args.oid else args.oid
        result = {"oid": oid}
        for name, fn in (
            ("account", dash.account),
            ("billing", lambda: dash.billing_status(oid)),
            ("usage", lambda: dash.member_usage(oid, page=0, page_size=args.page_size)),
        ):
            try:
                result[name] = fn()
            except Exception as e:  # noqa: BLE001
                result[name] = {"error": str(e)}
        _print(result, args.json)
        return EXIT_OK
    except session.SessionExpired as e:
        log(str(e))
        return EXIT_AUTH
    except Exception as e:  # noqa: BLE001
        log(f"额度查询失败：{e}")
        return EXIT_FAIL


def cmd_search(args) -> int:
    api_key = args.api_key or os.environ.get("TAVILY_API_KEY")
    if not api_key:
        log("需要 --api-key 或 TAVILY_API_KEY")
        return EXIT_USAGE
    from tavily_cf.api import TavilyAPI

    try:
        data = TavilyAPI(api_key).search(
            args.query,
            search_depth=args.depth,
            max_results=args.max_results,
            include_answer=args.include_answer,
        )
        _print(data, args.json)
        return EXIT_OK
    except Exception as e:  # noqa: BLE001
        log(f"搜索失败：{e}")
        return EXIT_FAIL


def cmd_logout(args) -> int:
    p = _state_path(args)
    if p.exists():
        p.unlink()
        log(f"已删除会话：{p}")
    else:
        log("没有可删除的会话。")
    _print({"logged_out": True}, args.json)
    return EXIT_OK


# --------------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    # 让 --state/--json 等既能放在子命令前也能放在后面。
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--state", default=argparse.SUPPRESS, help="会话文件路径")
    common.add_argument("--profile", default=argparse.SUPPRESS, help="Chrome profile 目录")
    common.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="输出 JSON")
    common.add_argument("-v", "--verbose", action="store_true", default=argparse.SUPPRESS)

    p = argparse.ArgumentParser(
        prog="tavily_cli",
        description="Tavily 账号自动化 CLI（Turnstile 绕过版）",
        parents=[common],
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    # 注意：不能用 p.set_defaults() 设置这些值 —— argparse 会把默认值写回
    # 共享的 action 对象，导致子命令解析时把命令行上已有的值覆盖掉。
    # 默认值在 main() 里兜底。
    sub = p.add_subparsers(dest="cmd", required=True)

    d = sub.add_parser("doctor", help="环境/网络/WAF 自检", parents=[common])
    d.set_defaults(func=cmd_doctor)

    lg = sub.add_parser("login", help="登录并保存会话", parents=[common])
    lg.add_argument("--email")
    lg.add_argument("--password", help="不传则交互输入（或配合 --manual）")
    lg.add_argument("--manual", action="store_true", help="Turnstile/2FA 人工兜底，脚本只负责后续")
    lg.add_argument("--proxy", help="例如 http://127.0.0.1:7890 或 socks5://…")
    lg.add_argument("--headless", action="store_true", help="不推荐：Turnstile 可能不过")
    lg.add_argument("--timeout", type=float, default=90)
    lg.add_argument("--solver", default="none", help="打码平台：capsolver")
    lg.add_argument("--solver-key", default=None)
    lg.add_argument("--otp", default=None, help="邮箱验证码（必要时）")
    lg.add_argument("--otp-command", default=None, help="取验证码的命令，输出一行")
    lg.add_argument("--keep-open", action="store_true", help="登录后保留浏览器")
    lg.add_argument("--no-verify", action="store_true", help="跳过 /api/account 验证")
    lg.set_defaults(func=cmd_login)

    rg = sub.add_parser("register", help="注册（走到表单提交；邮箱验证需人工点链接）", parents=[common])
    rg.add_argument("--email", required=True)
    rg.add_argument("--password", required=True)
    rg.add_argument("--proxy")
    rg.add_argument("--headless", action="store_true")
    rg.add_argument("--timeout", type=float, default=90)
    rg.add_argument("--solver", default="none")
    rg.add_argument("--solver-key", default=None)
    rg.add_argument("--keep-open", action="store_true")
    rg.set_defaults(func=cmd_register)

    w = sub.add_parser("whoami", help="当前账号与组织", parents=[common])
    w.add_argument("--oid")
    w.set_defaults(func=cmd_whoami)

    k = sub.add_parser("keys", help="API key 管理", parents=[common])
    k.add_argument("--oid")
    ksub = k.add_subparsers(dest="keys_cmd", required=True)
    kl = ksub.add_parser("list", parents=[common])
    kl.set_defaults(func=cmd_keys)
    kc = ksub.add_parser("create", parents=[common])
    kc.add_argument("name")
    kc.add_argument("--limit", type=int, default=1000)
    kc.set_defaults(func=cmd_keys)
    kd = ksub.add_parser("delete", parents=[common])
    kd.add_argument("ref", help="key_hash / 完整 key / 末四位 / 名称")
    kd.set_defaults(func=cmd_keys)

    q = sub.add_parser("quota", help="额度查询（API key 或 dashboard 会话）", parents=[common])
    q.add_argument("--api-key")
    q.add_argument("--oid")
    q.add_argument("--page-size", type=int, default=50)
    q.set_defaults(func=cmd_quota)

    s = sub.add_parser("search", help="调用 Tavily Search", parents=[common])
    s.add_argument("query")
    s.add_argument("--api-key")
    s.add_argument("--depth", default="basic", choices=["basic", "advanced"])
    s.add_argument("--max-results", type=int, default=5)
    s.add_argument("--include-answer", action="store_true")
    s.set_defaults(func=cmd_search)

    lo = sub.add_parser("logout", help="删除本地会话", parents=[common])
    lo.set_defaults(func=cmd_logout)

    return p


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    # 全局选项用 SUPPRESS 定义，未提供时在这里补默认值
    if not hasattr(args, "state"):
        args.state = str(config.DEFAULT_STATE)
    if not hasattr(args, "profile"):
        args.profile = str(config.DEFAULT_PROFILE)
    if not hasattr(args, "json"):
        args.json = False
    if not hasattr(args, "verbose"):
        args.verbose = False
    set_verbose(args.verbose)
    try:
        return int(args.func(args))
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
