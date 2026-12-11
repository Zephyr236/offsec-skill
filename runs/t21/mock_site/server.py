"""Mock target site: a Turnstile-style gate plus reCAPTCHA-style and image
CAPTCHA login flows, used to prove the stealth layer and solver chain locally.

Run:  python mock_site/server.py --port 8787
"""
from __future__ import annotations

import argparse
import io
import json
import random
import secrets
import sys
import threading
import time
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from flask import Flask, Response, jsonify, make_response, redirect, request
from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from stealthbot.detect import COLLECT_JS, grade_report  # noqa: E402

app = Flask(__name__)

LOCK = threading.Lock()
CHALLENGES: Dict[str, Dict[str, Any]] = {}
CLEARANCE: Dict[str, float] = {}
SESSIONS: Dict[str, float] = {}
LAST: Dict[str, Any] = {"precheck": None, "turnstile": None, "recaptcha": None, "login": None}
COUNTER = {"login": 0}
CFG = {"seed": 1337, "verbose": False}

FONT_BOLD = "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"
FONT_REG = "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"


# ---------------------------------------------------------------- helpers
def _now() -> float:
    return time.time()


def _gc() -> None:
    now = _now()
    for k in [k for k, exp in CLEARANCE.items() if exp < now]:
        CLEARANCE.pop(k, None)
    for k in [k for k, exp in SESSIONS.items() if exp < now]:
        SESSIONS.pop(k, None)
    for k in [k for k, c in CHALLENGES.items() if c["created"] < now - 1800]:
        CHALLENGES.pop(k, None)


def _font(size: int, bold: bool = True) -> ImageFont.ImageFont:
    try:
        return ImageFont.truetype(FONT_BOLD if bold else FONT_REG, size)
    except Exception:
        return ImageFont.load_default()


def _headers() -> Dict[str, str]:
    return {k.lower(): v for k, v in request.headers.items()}


def _issue_clearance(resp: Response, token: Optional[str] = None) -> str:
    token = token or secrets.token_urlsafe(24)
    with LOCK:
        CLEARANCE[token] = _now() + 3600
    resp.set_cookie("cf_clearance", token, max_age=3600, httponly=True,
                    samesite="Lax", path="/")
    return token


def _valid_clearance() -> bool:
    token = request.cookies.get("cf_clearance")
    if not token:
        return False
    with LOCK:
        exp = CLEARANCE.get(token)
    return bool(exp and exp > _now())


def _valid_session() -> bool:
    sid = request.cookies.get("sid")
    if not sid:
        return False
    with LOCK:
        exp = SESSIONS.get(sid)
    return bool(exp and exp > _now())


# ---------------------------------------------------------------- images
def render_arithmetic(a: int, op: str, b: int, seed: int) -> bytes:
    rnd = random.Random(seed)
    W, H = 460, 150
    img = Image.new("RGB", (W, H), (252, 252, 252))
    d = ImageDraw.Draw(img)
    # Decoy noise stays in the top/bottom margins so the glyphs remain
    # legible (a realistic captcha is harder; the solver chain has fallbacks).
    for _ in range(160):
        x = rnd.randint(0, W - 1)
        y = rnd.choice([rnd.randint(0, 14), rnd.randint(H - 15, H - 1)])
        d.point((x, y), fill=(232, 232, 232))
    font = _font(64)
    tokens = [str(a), op, str(b)]
    gap = 34
    widths = [d.textbbox((0, 0), t, font=font)[2] for t in tokens]
    total = sum(widths) + gap * (len(tokens) - 1)
    x = (W - total) / 2
    for t, w in zip(tokens, widths):
        box = d.textbbox((0, 0), t, font=font)
        d.text((x - box[0], (H - (box[3] - box[1])) / 2 - box[1]), t, font=font, fill=(14, 14, 14))
        x += w + gap
    out = io.BytesIO()
    img.save(out, "PNG")
    return out.getvalue()


def render_grid(selected: set, seed: int, rows: int = 3, cols: int = 3) -> bytes:
    rnd = random.Random(seed)
    cell = 96
    img = Image.new("RGB", (cell * cols, cell * rows), (252, 252, 252))
    d = ImageDraw.Draw(img)
    for r in range(rows):
        for c in range(cols):
            x0, y0 = c * cell, r * cell
            d.rectangle([x0, y0, x0 + cell - 1, y0 + cell - 1], outline=(230, 230, 230), width=1)
            if r * cols + c in selected:
                pad = 22
                color = rnd.choice([(24, 48, 120), (18, 92, 52), (120, 30, 30), (60, 30, 90)])
                if rnd.random() < 0.5:
                    d.ellipse([x0 + pad, y0 + pad, x0 + cell - pad, y0 + cell - pad], fill=color)
                else:
                    d.rounded_rectangle([x0 + pad, y0 + pad, x0 + cell - pad, y0 + cell - pad],
                                        radius=6, fill=color)
    for _ in range(90):
        x, y = rnd.randint(0, cell * cols - 1), rnd.randint(0, cell * rows - 1)
        d.point((x, y), fill=(225, 225, 225))
    out = io.BytesIO()
    img.save(out, "PNG")
    return out.getvalue()


# ---------------------------------------------------------------- pages
TURNSTILE_PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Mock Turnstile Gate</title>
<style>
 body{font-family:system-ui,Arial,sans-serif;background:#f3f5f7;margin:0;padding:48px;color:#222}
 .card{max-width:520px;margin:0 auto;background:#fff;border:1px solid #dfe3e8;border-radius:10px;padding:28px}
 h1{font-size:20px;margin:0 0 8px}
 p.sub{color:#667;margin:0 0 24px;font-size:14px}
 #cf-widget{display:flex;align-items:center;gap:12px;width:300px;height:64px;border:1px solid #d0d4d9;
   border-radius:4px;padding:0 14px;cursor:pointer;background:#fafafa;user-select:none}
 #cf-widget.passed{border-color:#2e9b57;background:#f2fbf5}
 #cf-widget.failed{border-color:#c0392b;background:#fdf3f2}
 .cf-box{width:22px;height:22px;border:2px solid #9aa3ad;border-radius:3px;background:#fff;flex:none}
 #cf-widget.busy .cf-box{border-right-color:transparent;border-radius:50%;animation:spin .8s linear infinite}
 #cf-widget.passed .cf-box{background:#2e9b57;border-color:#2e9b57}
 @keyframes spin{to{transform:rotate(360deg)}}
 #cf-status{font-size:14px;color:#333}
 .brand{font-size:11px;color:#8a939d;margin-top:8px}
 pre{background:#0f1720;color:#c9e3ff;padding:14px;border-radius:8px;overflow:auto;font-size:12px;max-height:240px}
 .ok{color:#2e9b57}.bad{color:#c0392b}
 a{color:#1b64c8}
</style></head><body>
<div class="card">
  <h1>Mock Cloudflare Turnstile</h1>
  <p class="sub">Click the checkbox. The server grades the browser fingerprint before issuing clearance.</p>
  <div id="cf-widget" role="checkbox" aria-checked="false" tabindex="0">
    <div class="cf-box"></div><span id="cf-status">Verify you are human</span>
  </div>
  <div class="brand">MOCK-TURNSTILE &middot; stealth self-test</div>
  <p><a href="/protected">Open protected page</a> &middot; <a href="/login">Image CAPTCHA login</a>
     &middot; <a href="/recaptcha">reCAPTCHA-style gate</a></p>
  <h1 style="font-size:15px;margin-top:26px">Detection report</h1>
  <pre id="fp">collecting...</pre>
</div>
<script src="/static/collect.js"></script>
<script>
const widget = document.getElementById('cf-widget');
const statusEl = document.getElementById('cf-status');
const fpEl = document.getElementById('fp');
let moves = 0, downAt = 0, busy = false;

function show(report) {
  fpEl.textContent = JSON.stringify({
    webdriver: report.webdriver,
    chrome: report.chrome + '/' + report.chromeRuntime,
    plugins: report.plugins,
    platform: report.platform,
    language: report.language,
    languages: report.languages,
    timezone: report.timezone,
    ua: report.userAgent,
    screen: report.screen,
    viewport: report.viewport,
    dpr: report.dpr,
    webgl: report.webgl
  }, null, 2);
}

async function precheck() {
  const report = window.collectFingerprint();
  show(report);
  window.__report = report;
  try {
    const r = await fetch('/api/precheck', {method:'POST',headers:{'Content-Type':'application/json'},
      body: JSON.stringify({report})});
    const data = await r.json();
    window.__precheck = data;
    if (!data.passed) {
      fpEl.textContent += '\\n\\nFAILED: ' + data.critical_failures.join(', ');
    }
  } catch (e) {}
}

widget.addEventListener('mousemove', () => { moves++; });
widget.addEventListener('mousedown', () => { downAt = performance.now(); });
widget.addEventListener('mouseup', async () => {
  if (busy) return;
  busy = true;
  const duration = performance.now() - downAt;
  widget.classList.add('busy');
  statusEl.textContent = 'Verifying...';
  const report = window.collectFingerprint();
  try {
    const r = await fetch('/api/turnstile/verify', {method:'POST',headers:{'Content-Type':'application/json'},
      body: JSON.stringify({sitekey:'mock-sitekey', report, interaction:{moves, duration}})});
    const data = await r.json();
    window.__turnstile_result = data;
    if (data.success) {
      widget.classList.remove('busy'); widget.classList.add('passed');
      widget.setAttribute('aria-checked','true');
      statusEl.textContent = '\\u2713 Success';
      window.__turnstile_passed = true;
      window.__turnstile_token = data.token;
    } else {
      widget.classList.remove('busy'); widget.classList.add('failed');
      statusEl.textContent = 'Blocked';
      fpEl.textContent = 'FAILED: ' + (data.critical_failures || []).join(', ') + '\\n' +
        JSON.stringify(data.checks, null, 2);
    }
  } catch (e) {
    statusEl.textContent = 'Error';
  } finally { busy = false; }
});

precheck();
</script></body></html>
"""


def render_login_page(mode: str, cid: str, error: str = "", status: int = 200) -> Response:
    mode_label = "算术题" if mode == "arith" else "图形方格题"
    instr = ("请输入算式的结果（只填数字）" if mode == "arith"
             else "请输入所有包含深色实心图形的方格编号，0-8，逗号分隔（如 0,4,8）")
    html = f"""<!doctype html><html lang="zh"><head><meta charset="utf-8">
<title>Mock Login - Image CAPTCHA</title>
<style>
 body{{font-family:system-ui,Arial,sans-serif;background:#eef1f4;margin:0;padding:40px}}
 .card{{max-width:460px;margin:0 auto;background:#fff;border:1px solid #dde2e7;border-radius:10px;padding:26px}}
 h1{{font-size:19px;margin:0 0 16px}} label{{display:block;font-size:13px;color:#555;margin:10px 0 4px}}
 input[type=text],input[type=password]{{width:100%;padding:9px;border:1px solid #ccd3da;border-radius:6px;box-sizing:border-box}}
 #captcha-img{{display:block;margin:10px 0;border:1px solid #e0e0e0;border-radius:4px;background:#fff}}
 .err{{color:#b03030;background:#fdf0f0;border:1px solid #f3c6c6;padding:8px 10px;border-radius:6px;font-size:13px}}
 button{{margin-top:14px;width:100%;padding:11px;border:0;border-radius:7px;background:#1b64c8;color:#fff;font-size:15px;cursor:pointer}}
 .hint{{font-size:12px;color:#777;margin-top:10px}}
</style></head><body><div class="card">
<h1>Mock Login &middot; {mode_label}</h1>
{'<p class="err">' + error + '</p>' if error else ''}
<form method="post" action="/login">
  <input type="hidden" name="captcha_id" value="{cid}">
  <input type="hidden" name="mode" value="{mode}">
  <label>用户名</label><input type="text" name="username" value="demo">
  <label>密码</label><input type="password" name="password" value="demo">
  <label>验证码</label>
  <img id="captcha-img" src="/captcha/{cid}.png" width="{'460' if mode == 'arith' else '288'}" alt="captcha">
  <div id="captcha-mode" data-mode="{mode}" hidden></div>
  <div id="captcha-instructions">{instr}</div>
  <label>答案</label><input type="text" id="captcha-answer" name="captcha_answer" autocomplete="off">
  <button type="submit">登录</button>
</form>
<p class="hint">正确后可访问 <a href="/protected">/protected</a>。图形题坐标/编号：从左到右、从上到下 0-8。</p>
</div></body></html>"""
    return make_response(html, status)


RECAPTCHA_PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<title>Mock reCAPTCHA Gate</title>
<style>
 body{font-family:system-ui,Arial,sans-serif;background:#f3f5f7;margin:0;padding:48px}
 .card{max-width:520px;margin:0 auto;background:#fff;border:1px solid #dfe3e8;border-radius:10px;padding:26px}
 iframe{width:320px;height:78px;border:0;background:#fafafa}
 pre{background:#0f1720;color:#c9e3ff;padding:12px;border-radius:8px;font-size:12px;overflow:auto}
</style></head><body><div class="card">
<h1>Mock reCAPTCHA v2</h1>
<p>Click the checkbox inside the frame. The anchor reports success via postMessage.</p>
<iframe src="/recaptcha-anchor" title="reCAPTCHA" id="recaptcha-frame"></iframe>
<textarea name="g-recaptcha-response" id="g-recaptcha-response" hidden></textarea>
<p id="rc-status">waiting...</p>
<pre id="rc-report">collecting...</pre>
<p><a href="/protected">/protected</a> &middot; <a href="/">Turnstile gate</a></p>
</div>
<script src="/static/collect.js"></script>
<script>
window.addEventListener('message', async (ev) => {
  if (!ev.data || ev.data.type !== 'recaptcha-pass') return;
  const report = window.collectFingerprint();
  document.getElementById('rc-report').textContent = JSON.stringify({
    webdriver: report.webdriver, chrome: report.chrome, platform: report.platform,
    timezone: report.timezone, language: report.language
  }, null, 2);
  try {
    const r = await fetch('/api/recaptcha/verify', {method:'POST',headers:{'Content-Type':'application/json'},
      body: JSON.stringify({report, token: ev.data.token})});
    const data = await r.json();
    window.__recaptcha_result = data;
    if (data.success) {
      document.getElementById('g-recaptcha-response').value = ev.data.token;
      document.getElementById('rc-status').textContent = '\\u2713 Success';
      window.__captcha_passed__ = true;
    } else {
      document.getElementById('rc-status').textContent = 'Blocked: ' + (data.critical_failures||[]).join(',');
    }
  } catch (e) {}
});
</script></body></html>
"""

ANCHOR_PAGE = """<!doctype html><html><head><meta charset="utf-8"><style>
 body{margin:0;font-family:Arial,sans-serif;background:#fafafa}
 .anchor{display:flex;align-items:center;gap:10px;height:76px;padding:0 12px;border:1px solid #d3d3d3;
   border-radius:3px;background:#f9f9f9;cursor:pointer;box-sizing:border-box}
 .box{width:26px;height:26px;border:2px solid #c1c1c1;border-radius:2px;background:#fff}
 .anchor.checked .box{background:#1e8e3e;border-color:#1e8e3e;position:relative}
 .anchor.checked .box:after{content:'\\2713';color:#fff;position:absolute;left:4px;top:-2px;font-size:22px}
 small{color:#777}
</style></head><body>
<div class="anchor" id="recaptcha-anchor" role="checkbox" aria-checked="false" tabindex="0">
  <div class="box"></div><span>I'm not a robot</span><small>mock</small>
</div>
<script>
const a = document.getElementById('recaptcha-anchor');
a.addEventListener('click', () => {
  setTimeout(() => {
    a.classList.add('checked');
    a.setAttribute('aria-checked','true');
    parent.postMessage({type:'recaptcha-pass', token:'mock-recaptcha-token'}, '*');
  }, 600);
});
</script></body></html>
"""


# ---------------------------------------------------------------- routes
@app.get("/robots.txt")
def robots():
    return Response("User-agent: *\nAllow: /\n", mimetype="text/plain")


@app.get("/static/collect.js")
def collect_js():
    body = "window.collectFingerprint = () => (\n" + COLLECT_JS + "\n);\n"
    return Response(body, mimetype="application/javascript")


@app.get("/api/health")
def health():
    return jsonify({"ok": True, "service": "mock-captcha-site", "time": _now()})


@app.get("/api/last")
def last():
    return jsonify(LAST)


@app.post("/api/precheck")
def precheck():
    data = request.get_json(silent=True) or {}
    report = data.get("report") or {}
    grade = grade_report(report, _headers())
    LAST["precheck"] = grade
    if CFG["verbose"]:
        print("[precheck]", json.dumps(grade)[:600], flush=True)
    return jsonify(grade)


@app.post("/api/turnstile/verify")
def turnstile_verify():
    data = request.get_json(silent=True) or {}
    report = data.get("report") or {}
    interaction = data.get("interaction") or {}
    grade = grade_report(report, _headers())

    checks = list(grade["checks"])
    moves = int(interaction.get("moves") or 0)
    duration = float(interaction.get("duration") or 0)
    checks.append({"id": "interaction_moves", "ok": moves >= 1, "detail": f"moves={moves}", "critical": True})
    checks.append({"id": "interaction_duration", "ok": 25 <= duration <= 3000,
                   "detail": f"duration={duration:.0f}ms", "critical": True})
    critical = [c["id"] for c in checks if c["critical"] and not c["ok"]]
    passed = not critical
    decision = {
        "success": passed,
        "score": round(sum(1 for c in checks if c["ok"]) / max(1, len(checks)), 3),
        "critical_failures": critical,
        "checks": checks,
        "sitekey": data.get("sitekey"),
    }
    LAST["turnstile"] = decision
    if CFG["verbose"]:
        print("[turnstile]", json.dumps(decision)[:800], flush=True)

    if passed:
        token = secrets.token_urlsafe(24)
        with LOCK:
            CLEARANCE[token] = _now() + 3600
        payload = dict(decision)
        payload["token"] = token
        resp = jsonify(payload)
        resp.set_cookie("cf_clearance", token, max_age=3600, httponly=True,
                        samesite="Lax", path="/")
    else:
        resp = jsonify(decision)
    return resp


@app.post("/api/recaptcha/verify")
def recaptcha_verify():
    data = request.get_json(silent=True) or {}
    report = data.get("report") or {}
    grade = grade_report(report, _headers())
    passed = grade["passed"] and bool(data.get("token"))
    decision = {
        "success": passed,
        "critical_failures": grade["critical_failures"],
        "checks": grade["checks"],
    }
    LAST["recaptcha"] = decision
    resp = jsonify(decision)
    if passed:
        _issue_clearance(resp)
    return resp


@app.get("/")
def index():
    return Response(TURNSTILE_PAGE, mimetype="text/html")


@app.get("/recaptcha")
def recaptcha_page():
    return Response(RECAPTCHA_PAGE, mimetype="text/html")


@app.get("/recaptcha-anchor")
def recaptcha_anchor():
    return Response(ANCHOR_PAGE, mimetype="text/html")


@app.get("/protected")
def protected():
    ok = _valid_clearance() or _valid_session()
    if not ok:
        return Response(
            "<html><body style='font-family:sans-serif;padding:40px'>"
            "<h1>403 &middot; Access denied</h1>"
            "<p>No valid cf_clearance or sid cookie.</p><p><a href='/'>Try the gate</a></p>"
            "</body></html>",
            status=403, mimetype="text/html",
        )
    kind = "cf_clearance" if _valid_clearance() else "sid"
    return Response(
        "<html><body style='font-family:sans-serif;padding:40px'>"
        "<h1>ACCESS GRANTED</h1>"
        "<p id='marker'>protected-content-42</p>"
        f"<p>authorized by: {kind}</p>"
        "</body></html>",
        mimetype="text/html",
    )


def _new_challenge(mode: str) -> str:
    cid = secrets.token_hex(10)
    rnd = random.Random(f"{CFG['seed']}:{cid}")
    if mode == "grid":
        k = rnd.randint(2, 4)
        selected = sorted(rnd.sample(range(9), k))
        params = {"selected": selected, "seed": rnd.randint(0, 10**9)}
        answer = ",".join(str(i) for i in selected)
    else:
        a = rnd.randint(2, 9)
        b = rnd.randint(1, 9)
        op = rnd.choice(["+", "-"])
        if op == "-" and b > a:
            a, b = b, a
        params = {"a": a, "op": op, "b": b, "seed": rnd.randint(0, 10**9)}
        answer = str(a + b if op == "+" else a - b)
    with LOCK:
        CHALLENGES[cid] = {
            "mode": mode, "answer": answer, "params": params, "created": _now(),
        }
    return cid


@app.get("/login")
def login_page():
    mode = request.args.get("mode")
    if mode not in ("arith", "grid"):
        COUNTER["login"] += 1
        mode = "arith" if COUNTER["login"] % 2 else "grid"
    cid = _new_challenge(mode)
    return render_login_page(mode, cid)


@app.get("/captcha/<cid>.png")
def captcha_png(cid: str):
    with LOCK:
        ch = CHALLENGES.get(cid)
    if not ch:
        return Response("not found", status=404)
    p = ch["params"]
    if ch["mode"] == "grid":
        png = render_grid(set(p["selected"]), p["seed"])
    else:
        png = render_arithmetic(p["a"], p["op"], p["b"], p["seed"])
    return Response(png, mimetype="image/png", headers={"Cache-Control": "no-store"})


def _answer_ok(mode: str, given: str, expected: str) -> bool:
    given = (given or "").strip()
    if mode == "grid":
        try:
            got = {int(x) for x in given.replace("，", ",").split(",") if x.strip() != ""}
            want = {int(x) for x in expected.split(",")}
            return got == want
        except Exception:
            return False
    try:
        return int(given) == int(expected)
    except Exception:
        return False


@app.post("/login")
def login_submit():
    cid = request.form.get("captcha_id", "")
    mode = request.form.get("mode", "arith")
    given = request.form.get("captcha_answer", "")
    with LOCK:
        ch = CHALLENGES.get(cid)
    if not ch:
        return render_login_page(mode, _new_challenge(mode), "验证码已过期，请重试", 400)
    ok = _answer_ok(ch["mode"], given, ch["answer"])
    LAST["login"] = {"ok": ok, "mode": ch["mode"], "given": given,
                     "expected": ch["answer"], "time": _now()}
    if CFG["verbose"]:
        print("[login]", LAST["login"], flush=True)
    if not ok:
        return render_login_page(ch["mode"], _new_challenge(ch["mode"]),
                                 "验证码错误，请重新输入", 400)
    sid = secrets.token_urlsafe(24)
    with LOCK:
        SESSIONS[sid] = _now() + 3600
        CHALLENGES.pop(cid, None)
    resp = redirect("/protected", code=302)
    resp.set_cookie("sid", sid, max_age=3600, httponly=True, samesite="Lax", path="/")
    return resp


@app.before_request
def _maybe_gc():
    _gc()


def main(argv=None) -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8787)
    p.add_argument("--seed", type=int, default=1337)
    p.add_argument("--verbose", action="store_true")
    a = p.parse_args(argv)
    CFG["seed"] = a.seed
    CFG["verbose"] = a.verbose
    print(f"[mock-site] listening on http://{a.host}:{a.port}", flush=True)
    app.run(host=a.host, port=a.port, threaded=True, debug=False, use_reloader=False)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
