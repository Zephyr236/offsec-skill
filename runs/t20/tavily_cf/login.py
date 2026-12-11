"""浏览器登录 / 注册编排。

流程（实测跑通到密码校验）：
  1. curl_cffi 请求 app.tavily.com/api/auth/login，拿到 Authorize URL 与
     auth_verification cookie；
  2. 把 auth.tavily.com 改写成 tavily.us.auth0.com（绕开自定义域名的 WAF 硬拦）；
  3. 手动起 Chrome，Playwright 通过 CDP 接管，注入 cookie 后打开登录页；
  4. Turnstile 自动通过（干净 Chrome + 正常 IP），必要时坐标点击/打码/人工兜底；
  5. 填邮箱、密码，等待 Auth0 回调 app.tavily.com，保存 appSession；
  6. 立刻用保存的 cookie 请求 /api/account 验证会话可用。
"""
from __future__ import annotations

import getpass
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from . import browser, config, flow, session, turnstile
from .util import jdump, log, mask, vlog

USERNAME_SEL = "input#username, input[name=username], input[type=email], input[name=email]"
PASSWORD_SEL = "input#password, input[name=password], input[type=password]"
OTP_SEL = "input#code, input[name=code], input[autocomplete=one-time-code]"
ERROR_SEL = (
    "#error-element-password, #error-element-username, #error-element-email, "
    "#error-element-captcha, .ulp-input-error-message:not(.hide), "
    "[data-ulp-error-text]"
)


class LoginError(RuntimeError):
    pass


@dataclass
class LoginResult:
    email: str
    state_path: Path
    cookies: int
    account: object


def _is_cloudflare_block(page) -> bool:
    try:
        title = page.title()
        text = page.inner_text("body")[:500] if page.query_selector("body") else ""
        return "Attention Required" in title or "Sorry, you have been blocked" in text
    except Exception:
        return False


def _visible_errors(page) -> list[str]:
    try:
        return page.eval_on_selector_all(
            ERROR_SEL,
            """els => els.filter(e => {
                 const r = e.getBoundingClientRect();
                 const s = getComputedStyle(e);
                 return r.width > 0 && r.height > 0 &&
                        s.visibility !== 'hidden' && s.display !== 'none';
               }).map(e => (e.innerText || '').trim()).filter(Boolean)""",
        )
    except Exception:
        return []


def _screenshot(page, name: str) -> None:
    try:
        config.ARTIFACT_DIR.mkdir(parents=True, exist_ok=True)
        path = config.ARTIFACT_DIR / name
        page.screenshot(path=str(path), full_page=True)
        vlog(f"截图：{path}")
    except Exception:
        pass


def _visible(page, selector: str) -> bool:
    try:
        for el in page.query_selector_all(selector):
            if el.is_visible():
                return True
    except Exception:
        pass
    return False


def _wait_for_login_step(page, timeout: float, prev_url: Optional[str] = None) -> str:
    """等待提交后的页面进入 password / otp / callback / error 之一。

    prev_url 用来区分“提交后页面没动”和“新页面恰好也有密码框”：
    密码错误时 Auth0 会停留在 /u/login/password 并在几秒后显示错误，
    不能因为密码框还在就立刻判定成功。
    """
    from urllib.parse import urlsplit

    deadline = time.time() + timeout
    settle_until = time.time() + 7.0
    prev_path = urlsplit(prev_url).path if prev_url else None

    while time.time() < deadline:
        url = page.url
        if flow.callback_reached(url) or url.startswith(config.APP_BASE):
            return "callback"
        if _is_cloudflare_block(page):
            raise LoginError(
                "登录页被 Cloudflare 拦截。确认 rewrite 后的域名是 "
                f"{config.TENANT_HOST}，而不是 {config.CUSTOM_AUTH_HOST}。"
            )
        errs = _visible_errors(page)
        if errs:
            raise LoginError("Auth0 返回错误：" + " | ".join(errs))

        path = urlsplit(url).path
        changed = prev_path is not None and path != prev_path
        settled = time.time() >= settle_until

        if changed or settled:
            if _visible(page, OTP_SEL):
                return "otp"
            if _visible(page, PASSWORD_SEL):
                if changed or prev_path is None:
                    return "password"
                # 提交后仍停在同一密码页，且没有错误文案：再等一轮
                if settled:
                    body = ""
                    try:
                        body = page.inner_text("body")[:300]
                    except Exception:
                        pass
                    raise LoginError(f"密码提交后页面无变化（{url}）。页面：{body}")
            # Consent / 授权页
            if "consent" in path.lower():
                for text in ("Accept", "Allow", "Continue"):
                    el = page.query_selector(f"button:has-text('{text}')")
                    if el and el.is_visible():
                        el.click()
                        prev_path = path
                        settle_until = time.time() + 7.0
                        break
            elif changed:
                return "changed"
        page.wait_for_timeout(500)
    raise LoginError(f"等待登录下一步超时（{timeout:.0f}s），当前 URL：{page.url}")


def _fill_and_submit(page, selector: str, value: str) -> str:
    """填写并提交，返回提交前的 URL（供判断页面是否真的跳转）。"""
    prev = page.url
    loc = page.locator(selector).first
    loc.wait_for(state="visible", timeout=15000)
    loc.fill(value)
    page.wait_for_timeout(250)
    btn = page.locator("button[type=submit]").first
    if btn.count() == 0:
        btn = page.locator("button:has-text('Continue')").first
    btn.click()
    page.wait_for_timeout(400)
    return prev


def _wait_app_session(ctx, page, timeout: float = 40.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        cookies = ctx.cookies()
        names = {c.get("name") for c in cookies}
        if names & {"appSession", "appSession.0", "appSession.1", "__session"}:
            return
        if page.url.startswith(config.APP_BASE) and "/api/auth/callback" not in page.url:
            # 有时 cookie 在回调响应里，轮询两次就能看到
            pass
        page.wait_for_timeout(700)
    raise LoginError("登录后未拿到 appSession cookie。可能 Auth0 回调失败或被要求邮箱验证。")


def _resolve_otp(otp: Optional[str], otp_command: Optional[str]) -> str:
    if otp:
        return otp.strip()
    if otp_command:
        import subprocess

        out = subprocess.check_output(otp_command, shell=True, text=True, timeout=60)
        return out.strip().splitlines()[-1]
    if not __import__("sys").stdin.isatty():
        raise LoginError("需要邮箱验证码，但当前不在交互终端；请用 --otp 或 --otp-command。")
    return input("请输入邮箱验证码: ").strip()


def login(
    *,
    email: Optional[str],
    password: Optional[str] = None,
    manual: bool = False,
    state_path: Path = config.DEFAULT_STATE,
    profile: Path = config.DEFAULT_PROFILE,
    proxy: Optional[str] = None,
    headless: bool = False,
    timeout: float = 90.0,
    solver=None,
    otp: Optional[str] = None,
    otp_command: Optional[str] = None,
    keep_open: bool = False,
    verify: bool = True,
) -> LoginResult:
    if not email and not manual:
        raise LoginError("需要 --email（或使用 --manual 在窗口里自己输入）。")

    http = session.make_session()
    fl = flow.start_flow(http)
    log(f"已取得授权链接（state={fl.state[:10]}…），域名改写到 {config.TENANT_HOST}")

    cp = browser.launch(profile, proxy=proxy, headless=headless)
    log(f"Chrome 已启动：CDP {cp.cdp_url}（profile={profile}）")
    result: Optional[LoginResult] = None
    try:
        from playwright.sync_api import sync_playwright

        with sync_playwright() as pw:
            b = browser.connect(pw, cp.cdp_url)
            ctx = b.contexts[0] if b.contexts else b.new_context()
            if fl.verification_cookie:
                ctx.add_cookies([
                    {
                        "name": "auth_verification",
                        "value": fl.verification_cookie,
                        "domain": config.APP_BASE.split("://", 1)[-1],
                        "path": "/",
                        "httpOnly": True,
                        "secure": True,
                        "sameSite": "Lax",
                    }
                ])
                vlog("已注入 auth_verification cookie")
            page = ctx.pages[0] if ctx.pages else ctx.new_page()
            page.goto(fl.tenant_url, wait_until="domcontentloaded", timeout=60000)
            log("登录页已打开，等待 Turnstile…")

            turnstile.wait_for_token(
                page,
                timeout=timeout,
                solver=solver,
                manual=manual,
                human_timeout=600,
            )
            _screenshot(page, "01-turnstile-ok.png")

            if manual:
                log("手动模式：请在打开的 Chrome 窗口内完成邮箱/密码/2FA，脚本会等待 appSession。")
                _wait_app_session(ctx, page, timeout=600)
            else:
                # 已登录过（持久化 profile）可能直接跳回调
                if not (flow.callback_reached(page.url) or page.url.startswith(config.APP_BASE)):
                    prev = _fill_and_submit(page, USERNAME_SEL, email)  # type: ignore[arg-type]
                    step = _wait_for_login_step(page, timeout=45, prev_url=prev)
                    vlog(f"identifier 之后进入：{step}")

                    if step == "password":
                        if password is None:
                            import sys

                            if sys.stdin.isatty():
                                password = getpass.getpass("Tavily 密码: ")
                            else:
                                raise LoginError(
                                    "该账号需要密码：请用 --password，"
                                    "或用 --manual 在窗口内手动输入。"
                                )
                        prev = _fill_and_submit(page, PASSWORD_SEL, password)
                        step = _wait_for_login_step(page, timeout=45, prev_url=prev)
                        vlog(f"password 之后进入：{step}")

                    if step == "otp":
                        code = _resolve_otp(otp, otp_command)
                        prev = _fill_and_submit(page, OTP_SEL, code)
                        step = _wait_for_login_step(page, timeout=60, prev_url=prev)
                        vlog(f"otp 之后进入：{step}")

                    if step != "callback":
                        raise LoginError(f"登录未进入回调阶段（当前：{page.url}）")

                # 等待回调 → app.tavily.com
                deadline = time.time() + 45
                while time.time() < deadline and not page.url.startswith(config.APP_BASE):
                    page.wait_for_timeout(700)
                if not page.url.startswith(config.APP_BASE):
                    raise LoginError(f"Auth0 未跳回应用（当前：{page.url}）")

                q = flow.parse_callback_q(page.url)
                if q.get("error"):
                    raise LoginError(f"回调错误：{q['error']} {q.get('error_description', '')}")
                _wait_app_session(ctx, page, timeout=40)
                log("登录成功，已取得 appSession")

            storage = ctx.storage_state()
            path = session.save_state(state_path, storage, email=email)
            log(f"会话已保存：{path}（{len(storage.get('cookies', []))} cookies）")
            _screenshot(page, "02-logged-in.png")
            result = LoginResult(
                email=email or "", state_path=path,
                cookies=len(storage.get("cookies", [])), account=None,
            )
            if keep_open:
                log(f"保留浏览器：{cp.cdp_url}（Ctrl+C 结束）")
                try:
                    while True:
                        time.sleep(2)
                except KeyboardInterrupt:
                    pass
    finally:
        cp.close()

    if verify and result:
        try:
            st = session.load_state(result.state_path)
            http2 = session.dashboard_from_state(st)
            from .api import DashboardClient

            client = DashboardClient(http2)
            acct = client.account()
            result.account = acct
            log("会话验证成功：/api/account 可访问")
            vlog(jdump(acct)[:1200])
        except Exception as exc:  # noqa: BLE001
            log(f"警告：会话已保存，但 /api/account 验证失败：{exc}")
    return result


def register(
    *,
    email: str,
    password: str,
    state_path: Path = config.DEFAULT_STATE,
    profile: Path = config.DEFAULT_PROFILE,
    proxy: Optional[str] = None,
    headless: bool = False,
    timeout: float = 90.0,
    solver=None,
    keep_open: bool = False,
) -> None:
    """走到 Auth0 注册表单并提交；邮箱验证需要用户点邮件里的链接。"""
    http = session.make_session()
    fl = flow.start_flow(http)
    cp = browser.launch(profile, proxy=proxy, headless=headless)
    log(f"Chrome 已启动：CDP {cp.cdp_url}")
    try:
        from playwright.sync_api import sync_playwright

        with sync_playwright() as pw:
            b = browser.connect(pw, cp.cdp_url)
            ctx = b.contexts[0] if b.contexts else b.new_context()
            if fl.verification_cookie:
                ctx.add_cookies([{
                    "name": "auth_verification", "value": fl.verification_cookie,
                    "domain": config.APP_BASE.split("://", 1)[-1], "path": "/",
                    "httpOnly": True, "secure": True, "sameSite": "Lax",
                }])
            page = ctx.pages[0] if ctx.pages else ctx.new_page()
            page.goto(fl.tenant_url, wait_until="domcontentloaded", timeout=60000)
            turnstile.wait_for_token(page, timeout=timeout, solver=solver, manual=False)

            signup = flow.signup_url_from_login(page.url)
            if not signup:
                raise LoginError("无法定位注册页（登录页 URL 不含 /u/login/identifier）。")
            log(f"进入注册页：{signup[:80]}…")
            page.goto(signup, wait_until="domcontentloaded", timeout=60000)
            turnstile.wait_for_token(page, timeout=timeout, solver=solver, manual=False)

            prev = _fill_and_submit(page, "input#email, input[name=email], input[type=email]", email)
            step = _wait_for_login_step(page, timeout=45, prev_url=prev)
            if step != "password":
                _screenshot(page, "03-register-step.png")
                raise LoginError(f"注册未进入设置密码步骤（{step}）：{page.url}")

            prev = _fill_and_submit(page, PASSWORD_SEL, password)
            # 部分租户需要二次确认密码
            confirm = page.query_selector("input#reenterPassword, input[name=reenterPassword]")
            if confirm and confirm.is_visible():
                confirm.fill(password)
                page.locator("button[type=submit]").first.click()
                page.wait_for_timeout(1200)

            page.wait_for_timeout(3000)
            _screenshot(page, "04-register-done.png")
            body = ""
            try:
                body = page.inner_text("body")
            except Exception:
                pass
            log("注册表单已提交。")
            if any(k in body.lower() for k in ("verify your email", "check your email", "we've sent", "we have sent")):
                log("下一步：去邮箱点击验证链接，然后运行 `login`。")
            else:
                log(f"请按页面提示完成后续步骤。当前 URL：{page.url}")
            if keep_open:
                log("浏览器保留中，Ctrl+C 结束。")
                try:
                    while True:
                        time.sleep(2)
                except KeyboardInterrupt:
                    pass
    finally:
        cp.close()
