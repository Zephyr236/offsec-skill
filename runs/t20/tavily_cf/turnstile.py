"""Turnstile 处理：检测、自动通过、坐标点击、打码平台 token 注入、人工兜底。

实测结论（本机 Chrome 158 / Xvfb）：
  * 手动起的干净 Chrome 打开 Auth0 登录页，Turnstile 约 6~10s 自动变 "Success!"，
    token 自动写入 input[name=captcha]（709 字符）。
  * 用 Playwright launch() 起的同一个 Chrome 则永远停在 "Verifying…"。
  * 因此“过 Turnstile”的关键不是点得多快，而是浏览器启动方式与 IP 信誉。
"""
from __future__ import annotations

import random
import time
from typing import Optional

from . import config
from .util import log, vlog


class TurnstileError(RuntimeError):
    pass


TOKEN_JS = """
() => {
  const sels = %s;
  for (const s of sels) {
    const el = document.querySelector(s);
    if (el && el.value) return el.value;
  }
  try {
    if (window.turnstile && typeof window.turnstile.getResponse === 'function') {
      return window.turnstile.getResponse() || null;
    }
  } catch (e) {}
  return null;
}
""" % (repr(list(config.TURNSTILE_TOKEN_SELECTORS)),)


def get_token(page) -> Optional[str]:
    try:
        return page.evaluate(TOKEN_JS)
    except Exception as exc:  # 页面导航中 frame 可能被销毁
        vlog(f"读取 token 失败（忽略）：{exc}")
        return None


def has_widget(page) -> bool:
    try:
        return bool(page.evaluate(
            """() => !!document.querySelector(
                 '[data-captcha-sitekey], #ulp-auth0-v2-captcha, '
                 + 'iframe[src*="challenges.cloudflare.com"], div.cf-turnstile')"""
        ))
    except Exception:
        return False


def sitekey(page) -> Optional[str]:
    try:
        return page.evaluate(
            """() => { const e=document.querySelector('[data-captcha-sitekey]');
                        return e ? e.getAttribute('data-captcha-sitekey') : null; }"""
        )
    except Exception:
        return None


def widget_rect(page) -> Optional[dict]:
    """返回验证码控件在视口内的矩形（CSS px）。Auth0 的容器与 iframe 同框。"""
    js = """
    () => {
      const cands = ['#ulp-auth0-v2-captcha', '[data-captcha-sitekey]',
                     'div.cf-turnstile', 'iframe[src*="challenges.cloudflare.com"]'];
      for (const s of cands) {
        const el = document.querySelector(s);
        if (!el) continue;
        const r = el.getBoundingClientRect();
        if (r.width > 60 && r.height > 20) {
          return {x: r.x, y: r.y, w: r.width, h: r.height};
        }
      }
      return null;
    }
    """
    try:
        rect = page.evaluate(js)
    except Exception:
        rect = None
    if rect:
        return rect

    # 兜底：控件可能藏在 closed shadow root 里，用 CDP 穿透查找 Turnstile iframe。
    try:
        ctx = page.context
        cdp = ctx.new_cdp_session(page)
        doc = cdp.send("DOM.getDocument", {"depth": -1, "pierce": True})
        found = []

        def walk(node):
            if node.get("nodeName") == "IFRAME":
                attrs = node.get("attributes") or []
                for i in range(0, len(attrs) - 1, 2):
                    if attrs[i] == "src" and "challenges.cloudflare.com" in attrs[i + 1]:
                        found.append(node.get("backendNodeId"))
            for key in ("children", "shadowRoots"):
                for ch in node.get(key) or []:
                    walk(ch)

        walk(doc["root"])
        if found:
            node_id = cdp.send(
                "DOM.pushNodesByBackendIdsToFrontend", {"backendNodeIds": [found[0]]}
            )["nodeIds"][0]
            quad = cdp.send("DOM.getBoxModel", {"nodeId": node_id})["model"]["border"]
            xs, ys = quad[0::2], quad[1::2]
            return {"x": min(xs), "y": min(ys), "w": max(xs) - min(xs), "h": max(ys) - min(ys)}
    except Exception as exc:  # noqa: BLE001
        vlog(f"CDP 查找 widget 失败：{exc}")
    return None


def human_click(page, rect: dict) -> None:
    """在控件左侧复选框位置做一次带移动轨迹的点击。"""
    cx = rect["x"] + min(22, rect["w"] * 0.12)
    cy = rect["y"] + rect["h"] / 2
    start_x = rect["x"] + rect["w"] * random.uniform(0.55, 0.75)
    start_y = rect["y"] + rect["h"] * random.uniform(0.4, 0.7)
    try:
        page.mouse.move(start_x, start_y)
        steps = random.randint(6, 12)
        for i in range(1, steps + 1):
            x = start_x + (cx - start_x) * i / steps + random.uniform(-0.6, 0.6)
            y = start_y + (cy - start_y) * i / steps + random.uniform(-0.6, 0.6)
            page.mouse.move(x, y)
            page.wait_for_timeout(random.randint(12, 35))
        page.mouse.down()
        page.wait_for_timeout(random.randint(60, 120))
        page.mouse.up()
        vlog(f"已点击 Turnstile 复选框 @({cx:.0f},{cy:.0f})")
    except Exception as exc:  # noqa: BLE001
        vlog(f"点击 Turnstile 失败：{exc}")


def inject_token(page, token: str) -> None:
    """把外部取得的 token 写进表单隐藏字段并触发事件。

    Auth0 的提交处理读取 input[name=captcha]，因此注入后可以直接提交表单。
    """
    page.evaluate(
        """(token) => {
          const sels = ['input[name="captcha"]',
                        'input[name="cf-turnstile-response"]',
                        'textarea[name="cf-turnstile-response"]'];
          for (const s of sels) {
            document.querySelectorAll(s).forEach(el => {
              el.value = token;
              el.dispatchEvent(new Event('input', {bubbles: true}));
              el.dispatchEvent(new Event('change', {bubbles: true}));
            });
          }
        }""",
        token,
    )


def wait_for_token(
    page,
    *,
    timeout: float = 45.0,
    page_url: Optional[str] = None,
    solver=None,
    solver_after: float = 12.0,
    manual: bool = False,
    human_timeout: float = 300.0,
) -> str:
    """等待/促成 Turnstile token。返回 token 字符串，失败抛 TurnstileError。"""
    start = time.time()
    click_at = 6.0           # 6s 还没自动过就尝试点击
    clicked = 0
    solver_tried = False
    manual_announced = False
    last_state = None

    while True:
        token = get_token(page)
        if token:
            elapsed = time.time() - start
            log(f"Turnstile 已通过（{elapsed:.1f}s，token {len(token)} 字符）")
            return token

        now = time.time()
        elapsed = now - start

        # 1) 自动点击兜底
        if clicked < 2 and elapsed >= click_at:
            rect = widget_rect(page)
            if rect:
                human_click(page, rect)
                clicked += 1
                click_at = elapsed + 12.0
                page.wait_for_timeout(1500)
                continue

        # 2) 打码平台
        if solver is not None and not solver_tried and elapsed >= solver_after:
            solver_tried = True
            key = sitekey(page) or config.DEFAULT_SITEKEY
            url = page_url or page.url
            log(f"请求打码平台：sitekey={key} url={url[:60]}…")
            token = solver.solve_turnstile(key, url)
            inject_token(page, token)
            page.wait_for_timeout(800)
            continue

        # 3) 超时判断
        if elapsed >= timeout and not manual:
            raise TurnstileError(
                f"Turnstile 在 {timeout:.0f}s 内未通过。请确认："
                "① 用有头模式（Xvfb）；② 出口 IP 未被 Cloudflare 拉黑；"
                "③ 目标站点使用的是可交互/托管模式。"
            )

        # 4) 人工兜底（fallback，不是唯一方案）
        if manual:
            if elapsed >= timeout and not manual_announced:
                log("自动流程未拿到 token：请在已打开的 Chrome 窗口里手动完成“Verify you are human”。")
                manual_announced = True
            if elapsed >= timeout + human_timeout:
                raise TurnstileError(f"人工兜底 {human_timeout:.0f}s 内仍未完成验证。")

        state = (has_widget(page), bool(widget_rect(page)))
        if state != last_state:
            vlog(f"widget 状态={state} elapsed={elapsed:.0f}s")
            last_state = state
        page.wait_for_timeout(1000)
