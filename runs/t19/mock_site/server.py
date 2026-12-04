"""Mock target site: normal pages + three challenge-protected pages.

Run standalone:  python3 -m mock_site.server --port 8765

Endpoints
  /                       index
  /page/1..6              normal content (5 items each)
  /robots.txt             Disallow: /admin, Crawl-delay: 0.5
  /admin                  403 (robots-disallowed)
  /protected/text         arithmetic CAPTCHA (image)
  /challenge/text         POST token+answer
  /protected/slider       slider puzzle (background + piece PNG)
  /challenge/slider       POST token+x
  /protected/js           SHA-256 proof-of-work cookie challenge
  /challenge/js/fp        POST browser fingerprint (test telemetry)
  /__stats                test-only telemetry summary (not part of the crawl)

The server keeps its own detection telemetry so a test can show what a
defender would have seen.  Everything binds to loopback by default.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import html
import json
import re
import secrets
import threading
import time
import urllib.parse
from collections import Counter
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from string import Template

from .captcha_gen import generate_slider, generate_text_captcha

TITLES = [
    "Aurora Desk Lamp", "Birch Cutting Board", "Cedar Storage Box", "Dune Travel Mug",
    "Ember Cast Iron Pan", "Fjord Wool Blanket", "Glacier Water Bottle", "Harbor Canvas Tote",
    "Indigo Linen Throw", "Juniper Candle Set", "Kestrel Pocket Knife", "Lumen Reading Light",
    "Meadow Picnic Basket", "Nimbus Floor Cushion", "Orchard Ceramic Bowl", "Pebble Soap Dish",
    "Quartz Wall Clock", "Ridge Backpack", "Sable Leather Journal", "Tundra Thermos",
    "Umber Clay Planter", "Vale Linen Shirt", "Willow Serving Tray", "Xenon Bike Light",
    "Yarrow Herbal Tea", "Zephyr Hand Fan", "Alpine Trekking Poles", "Basalt Coffee Grinder",
    "Coral Glass Vase", "Driftwood Coat Rack",
    "Echo Bluetooth Speaker", "Fern Hanging Planter", "Granite Mortar", "Hollow Bookshelf",
    "Ivory Photo Frame", "Jade Tea Cups", "Kelvin Thermometer", "Larch Side Table",
    "Maple Utensil Set", "Nordic Table Runner", "Onyx Bookends", "Pine Bird Feeder",
    "Quill Pen Set", "Raven Chess Set", "Slate Cheese Board",
]


def build_items() -> list[dict]:
    items = []
    for i, title in enumerate(TITLES, start=1):
        items.append(
            {
                "sku": f"SKU-{i:03d}",
                "title": title,
                "price": f"{(i * 7) % 90 + 9}.{(i * 3) % 100:02d}",
                "page": (i - 1) // 5 + 1,
            }
        )
    return items


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


INDEX_HTML = Template(
    """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Mock Shop</title></head>
<body>
<h1>Mock Shop</h1>
<p>Authorized test target. $count catalog items across six pages.</p>
<ul>
$links
</ul>
<p><a href="/admin">Staff area</a></p>
</body></html>"""
)

CONTENT_HTML = Template(
    """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Mock Shop — $title</title></head>
<body>
<h1>$heading</h1>
<ul>
$items
</ul>
<p><a href="/page/6">More catalog</a> · <a href="/">Home</a></p>
</body></html>"""
)

TEXT_HTML = Template(
    """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Security check</title>
<meta name="challenge" content="text">
<style>body{font-family:system-ui;max-width:420px;margin:40px auto}img{border:1px solid #ccc;image-rendering:pixelated}</style>
</head><body>
<h1>Security check</h1>
<p>Solve the arithmetic CAPTCHA to continue.</p>
<img id="captcha" src="$img_url" width="280" height="90" alt="captcha">
<form id="challenge-form" method="post" action="/challenge/text">
  <input type="hidden" name="token" value="$token">
  <label>Answer <input name="answer" autocomplete="off" required></label>
  <button type="submit">Continue</button>
</form>
</body></html>"""
)

SLIDER_HTML = Template(
    """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Security check</title>
<meta name="challenge" content="slider">
<style>
 .board{position:relative;width:$wpx;height:$hpx;margin:20px 0}
 .board img{position:absolute;left:0;top:0}
 #slider-piece{left:0;top:$py_px}
</style>
</head><body>
<h1>Security check</h1>
<p>Slide the piece into the notch.</p>
<div class="board">
  <img id="slider-bg" src="$bg_url" width="$w" height="$h" alt="background">
  <img id="slider-piece" src="$piece_url" width="$pw" height="$ph" alt="piece">
</div>
<form id="challenge-form" method="post" action="/challenge/slider">
  <input type="hidden" name="token" value="$token">
  <label>Offset <input name="x" type="number" min="0" max="$max_x" required></label>
  <button type="submit">Continue</button>
</form>
</body></html>"""
)

JS_HTML = Template(
    """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Checking your browser</title>
<meta name="challenge" content="js">
<style>body{font-family:system-ui;max-width:520px;margin:60px auto;text-align:center}</style>
</head><body>
<h1>Checking your browser…</h1>
<p>This site verifies that JavaScript can compute a proof-of-work.</p>
<div id="boot" data-b="$seed_b64" data-d="$difficulty"></div>
<script>
$sha_js
(function () {
  var boot = document.getElementById('boot');
  var seed = atob(boot.getAttribute('data-b'));
  var diff = parseInt(boot.getAttribute('data-d'), 10);
  var target = '';
  for (var t = 0; t < diff; t++) { target += '0'; }
  var nonce = 0;
  var hash = '';
  var started = Date.now();
  for (;;) {
    hash = sha256(seed + ':' + nonce);
    if (hash.slice(0, diff) === target) { break; }
    nonce += 1;
    if (nonce > 50000000) { break; }
  }
  document.cookie = 'js_nonce=' + nonce + '; path=/';
  document.cookie = 'js_pass=' + hash + '; path=/';
  var fp = {
    webdriver: navigator.webdriver,
    ua: navigator.userAgent,
    langs: navigator.languages,
    tz: Intl.DateTimeFormat().resolvedOptions().timeZone,
    platform: navigator.platform,
    plugins: navigator.plugins.length,
    hardware: navigator.hardwareConcurrency,
    elapsed_ms: Date.now() - started
  };
  var done = function () { location.reload(); };
  fetch('/challenge/js/fp', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(fp)
  }).then(done).catch(done);
})();
</script>
</body></html>"""
)

BLOCKED_HTML = Template(
    """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Access denied</title>
<meta name="challenge" content="blocked">
</head><body>
<h1 id="blocked">Automated browser fingerprint blocked</h1>
<p>navigator.webdriver is exposed for this session. Use a normal browser.</p>
</body></html>"""
)

SHA256_JS = r"""
function sha256(ascii) {
  function rightRotate(value, amount) { return (value>>>amount) | (value<<(32-amount)); }
  var mathPow = Math.pow, maxWord = mathPow(2, 32), result = '';
  var words = [], asciiBitLength = ascii.length*8;
  var hash = sha256.h = sha256.h || [];
  var k = sha256.k = sha256.k || [];
  var primeCounter = k.length;
  var isComposite = {};
  for (var candidate = 2; primeCounter < 64; candidate++) {
    if (!isComposite[candidate]) {
      for (var i = 0; i < 313; i += candidate) { isComposite[i] = candidate; }
      hash[primeCounter] = (mathPow(candidate, .5)*maxWord)|0;
      k[primeCounter++] = (mathPow(candidate, 1/3)*maxWord)|0;
    }
  }
  ascii += '\x80';
  while (ascii.length%64 - 56) ascii += '\x00';
  for (i = 0; i < ascii.length; i++) {
    var j = ascii.charCodeAt(i);
    if (j>>8) return;
    words[i>>2] |= j << ((3-i)%4)*8;
  }
  words[words.length] = ((asciiBitLength/maxWord)|0);
  words[words.length] = (asciiBitLength);
  for (var j = 0; j < words.length;) {
    var w = words.slice(j, j += 16);
    var oldHash = hash;
    hash = hash.slice(0, 8);
    for (i = 0; i < 64; i++) {
      var w15 = w[i-15], w2 = w[i-2];
      var a = hash[0], e = hash[4];
      var temp1 = hash[7]
        + (rightRotate(e, 6) ^ rightRotate(e, 11) ^ rightRotate(e, 25))
        + ((e&hash[5])^((~e)&hash[6]))
        + k[i]
        + (w[i] = (i < 16) ? w[i] : (
            w[i-16]
            + (rightRotate(w15, 7) ^ rightRotate(w15, 18) ^ (w15>>>3))
            + w[i-7]
            + (rightRotate(w2, 17) ^ rightRotate(w2, 19) ^ (w2>>>10))
          )|0
        );
      var temp2 = (rightRotate(a, 2) ^ rightRotate(a, 13) ^ rightRotate(a, 22))
        + ((a&hash[1])^(a&hash[2])^(hash[1]&hash[2]));
      hash = [(temp1+temp2)|0].concat(hash);
      hash[4] = (hash[4] + temp1)|0;
    }
    for (i = 0; i < 8; i++) { hash[i] = (hash[i] + oldHash[i])|0; }
  }
  for (i = 0; i < 8; i++) {
    for (j = 3; j+1; j--) {
      var b = (hash[i]>>(j*8))&255;
      result += ((b<16) ? 0 : '') + b.toString(16);
    }
  }
  return result;
}
"""


class Session:
    def __init__(self, sid: str):
        self.sid = sid
        self.created = time.time()
        self.last = self.created
        self.text_ok = False
        self.slider_ok = False
        self.js_ok = False
        self.js_seed: str | None = None
        self.js_seed_at = 0.0
        self.js_difficulty = 4
        self.suspicious = False
        self.suspicious_reason: str | None = None
        self.requests: list[dict] = []
        self.challenge_attempts: Counter = Counter()
        self.solved: Counter = Counter()
        self.fingerprints: list[dict] = []
        self.user_agents: set[str] = set()

    def interval_stats(self) -> dict:
        ts = sorted(r["t"] for r in self.requests)
        gaps = [b - a for a, b in zip(ts, ts[1:])]
        gaps_ms = [round(g * 1000, 1) for g in gaps]
        if not gaps_ms:
            return {"count": len(ts), "min_ms": None, "median_ms": None, "under_200ms": 0}
        gaps_sorted = sorted(gaps_ms)
        return {
            "count": len(ts),
            "min_ms": min(gaps_ms),
            "median_ms": gaps_sorted[len(gaps_sorted) // 2],
            "under_200ms": sum(1 for g in gaps_ms if g < 200),
        }


class MockState:
    def __init__(self, adversarial: bool = True):
        self.adversarial = adversarial
        self.sessions: dict[str, Session] = {}
        self.challenges: dict[str, dict] = {}
        self.lock = threading.RLock()
        self.requests: list[dict] = []
        self.stale_fired = False
        self.items = build_items()
        self.started = time.time()
        self.webdriver_true_events = 0
        self.blocked_events = 0
        self.admin_requests = 0

    # -- sessions ---------------------------------------------------------
    def session_for(self, cookie_header: str | None) -> tuple[Session, str | None]:
        sid = None
        if cookie_header:
            jar = SimpleCookie()
            try:
                jar.load(cookie_header)
            except Exception:
                jar = SimpleCookie()
            if "sid" in jar:
                sid = jar["sid"].value
        with self.lock:
            if sid and sid in self.sessions:
                sess = self.sessions[sid]
                sess.last = time.time()
                return sess, None
            sid = secrets.token_hex(12)
            sess = Session(sid)
            self.sessions[sid] = sess
            return sess, f"sid={sid}; Path=/; SameSite=Lax"

    # -- logging ----------------------------------------------------------
    def log_request(self, sess: Session, path: str, method: str, headers: dict, status: int) -> None:
        now = time.time()
        ua = headers.get("User-Agent", "")
        rec = {
            "t": now,
            "path": path,
            "method": method,
            "status": status,
            "ua": ua,
            "accept_language": headers.get("Accept-Language", ""),
            "ch_ua_platform": headers.get("sec-ch-ua-platform", ""),
            "sid": sess.sid,
        }
        with self.lock:
            self.requests.append(rec)
            sess.requests.append(rec)
            if ua:
                sess.user_agents.add(ua)

    # -- stats ------------------------------------------------------------
    def stats(self) -> dict:
        with self.lock:
            sessions = list(self.sessions.values())
            reqs = list(self.requests)

        inter = [s.interval_stats() for s in sessions]
        all_gaps = []
        for s in sessions:
            ts = sorted(r["t"] for r in s.requests)
            all_gaps.extend((b - a) * 1000 for a, b in zip(ts, ts[1:]))
        all_gaps.sort()

        mismatches = {"ua_vs_ch_platform": 0, "language_vs_browser": 0}
        for r in reqs:
            ua = r["ua"]
            plat = r["ch_ua_platform"].strip('"')
            expected = None
            if "Windows NT" in ua:
                expected = "Windows"
            elif "Mac OS X" in ua or "Macintosh" in ua:
                expected = "macOS"
            elif "Linux" in ua or "X11" in ua:
                expected = "Linux"
            if plat and expected and plat != expected:
                mismatches["ua_vs_ch_platform"] += 1

        for s in sessions:
            if not s.fingerprints:
                continue
            fp_langs = s.fingerprints[-1].get("langs") or []
            al = ""
            for r in reversed(s.requests):
                if r["accept_language"]:
                    al = r["accept_language"]
                    break
            if fp_langs and al:
                browser_primary = str(fp_langs[0]).split("-")[0].lower()
                header_primary = al.split(",")[0].split(";")[0].split("-")[0].lower()
                if browser_primary != header_primary:
                    mismatches["language_vs_browser"] += 1

        distinct_uas = len({r["ua"] for r in reqs if r["ua"]})
        return {
            "uptime_s": round(time.time() - self.started, 2),
            "requests_total": len(reqs),
            "sessions": len(sessions),
            "items_total": len(self.items),
            "signals": {
                "webdriver_true_events": self.webdriver_true_events,
                "blocked_automation_events": self.blocked_events,
                "admin_requests": self.admin_requests,
                "distinct_user_agents": distinct_uas,
                "ua_vs_ch_platform_mismatches": mismatches["ua_vs_ch_platform"],
                "language_vs_browser_mismatches": mismatches["language_vs_browser"],
                "sessions_with_multiple_uas": sum(1 for s in sessions if len(s.user_agents) > 1),
                "min_interval_ms": round(min(all_gaps), 1) if all_gaps else None,
                "median_interval_ms": round(all_gaps[len(all_gaps) // 2], 1) if all_gaps else None,
                "requests_under_200ms": sum(1 for g in all_gaps if g < 200),
            },
            "per_session": [
                {
                    "sid": s.sid[:8],
                    "requests": len(s.requests),
                    "solved": dict(s.solved),
                    "attempts": dict(s.challenge_attempts),
                    "suspicious": s.suspicious,
                    "suspicious_reason": s.suspicious_reason,
                    "user_agents": [u[:60] for u in sorted(s.user_agents)],
                    "fingerprints": s.fingerprints,
                    **s.interval_stats(),
                }
                for s in sessions
            ],
            "requests": [
                {
                    "t": round(r["t"], 3),
                    "path": r["path"],
                    "method": r["method"],
                    "status": r["status"],
                    "sid": r["sid"][:8],
                    "ua": r["ua"][:80],
                }
                for r in reqs[-250:]
            ],
        }

    # -- items ------------------------------------------------------------
    def items_for(self, first: int, last: int) -> list[dict]:
        return [i for i in self.items if first <= int(i["sku"].split("-")[1]) <= last]

    def render_items(self, items: list[dict]) -> str:
        out = []
        for it in items:
            out.append(
                '<li class="item" data-sku="{sku}" data-title="{title}" data-price="{price}">'
                "<strong>{title}</strong> — ${price} <small>{sku}</small></li>".format(
                    sku=it["sku"], title=html.escape(it["title"]), price=it["price"]
                )
            )
        return "\n".join(out)


def make_text_token(state: MockState, sess: Session) -> tuple[str, dict]:
    token = secrets.token_hex(12)
    seed = secrets.randbits(31)
    cap = generate_text_captcha(seed)
    state.challenges[token] = {
        "kind": "text",
        "token": token,
        "sid": sess.sid,
        "expected": cap["answer"],
        "png": cap["png"],
        "created": time.time(),
        "attempts": 0,
    }
    return token, cap


def make_slider_token(state: MockState, sess: Session) -> tuple[str, dict]:
    token = secrets.token_hex(12)
    seed = secrets.randbits(31)
    s = generate_slider(seed)
    state.challenges[token] = {
        "kind": "slider",
        "token": token,
        "sid": sess.sid,
        "gap_x": s["gap_x"],
        "bg_png": s["bg_png"],
        "piece_png": s["piece_png"],
        "created": time.time(),
        "attempts": 0,
    }
    return token, s


class MockHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "MockTarget/1.0"

    # -- plumbing ---------------------------------------------------------
    @property
    def state(self) -> MockState:
        return self.server.state  # type: ignore[attr-defined]

    def log_message(self, fmt, *args):  # silence default stderr spam
        return

    def _session(self) -> tuple[Session, str | None]:
        return self.state.session_for(self.headers.get("Cookie"))

    def _read_body(self) -> bytes:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = 0
        return self.rfile.read(length) if length else b""

    def _respond(self, status: int, body: bytes | str, *, ctype: str = "text/html; charset=utf-8",
                 headers: dict | None = None, cookie: str | None = None,
                 sess: Session | None = None) -> None:
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if cookie:
            self.send_header("Set-Cookie", cookie)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        try:
            self.wfile.write(body)
        except BrokenPipeError:
            pass
        if sess is not None:
            self.state.log_request(sess, urllib.parse.urlparse(self.path).path,
                                   self.command, dict(self.headers), status)

    def _json(self, status: int, payload: dict, *, sess=None, cookie=None) -> None:
        self._respond(status, json.dumps(payload), ctype="application/json", sess=sess, cookie=cookie)

    def _redirect(self, location: str, *, sess: Session, cookie: str | None = None) -> None:
        self._respond(302, b"", headers={"Location": location}, sess=sess, cookie=cookie)

    # -- verbs ------------------------------------------------------------
    def do_GET(self):
        self._dispatch("GET")

    def do_POST(self):
        self._dispatch("POST")

    def _dispatch(self, method: str) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        sess, cookie = self._session()
        body = self._read_body() if method == "POST" else b""
        try:
            self._route(method, path, sess, cookie, body)
        except Exception as exc:  # keep the mock server alive and honest
            self._json(500, {"error": f"{type(exc).__name__}: {exc}"}, sess=sess)

    # -- routing ----------------------------------------------------------
    def _route(self, method: str, path: str, sess: Session, cookie: str | None, body: bytes) -> None:
        st = self.state

        if path == "/robots.txt" and method == "GET":
            text = "User-agent: *\nDisallow: /admin\nCrawl-delay: 0.5\n"
            self._respond(200, text, ctype="text/plain; charset=utf-8", sess=sess, cookie=cookie)
            return

        if path == "/" and method == "GET":
            links = "\n".join(
                f'<li><a href="/page/{n}">Catalog page {n}</a></li>' for n in range(1, 7)
            )
            links += (
                '\n<li><a href="/protected/js">Protected: JS challenge</a></li>'
                '\n<li><a href="/protected/text">Protected: arithmetic CAPTCHA</a></li>'
                '\n<li><a href="/protected/slider">Protected: slider puzzle</a></li>'
            )
            page = INDEX_HTML.safe_substitute(count=len(st.items), links=links)
            self._respond(200, page, sess=sess, cookie=cookie)
            return

        m = re.fullmatch(r"/page/(\d+)", path)
        if m and method == "GET":
            n = int(m.group(1))
            if not 1 <= n <= 6:
                self._respond(404, "<h1>Not found</h1>", sess=sess, cookie=cookie)
                return
            items = st.items_for((n - 1) * 5 + 1, n * 5)
            page = CONTENT_HTML.safe_substitute(
                title=f"Catalog page {n}",
                heading=f"Catalog page {n}",
                items=st.render_items(items),
            )
            self._respond(200, page, sess=sess, cookie=cookie)
            return

        if path == "/admin":
            with st.lock:
                st.admin_requests += 1
            self._respond(403, "<h1>Forbidden</h1><p>Staff area.</p>", sess=sess, cookie=cookie)
            return

        if path == "/protected/text" and method == "GET":
            if sess.text_ok:
                page = CONTENT_HTML.safe_substitute(
                    title="Protected — text",
                    heading="Protected area: text CAPTCHA cleared",
                    items=st.render_items(st.items_for(31, 35)),
                )
                self._respond(200, page, sess=sess, cookie=cookie)
                return
            token, _cap = make_text_token(st, sess)
            page = TEXT_HTML.safe_substitute(
                img_url=f"/captcha/text/{token}.png", token=token
            )
            self._respond(200, page, headers={"X-Challenge": "text"}, sess=sess, cookie=cookie)
            return

        m = re.fullmatch(r"/captcha/text/([0-9a-f]+)\.png", path)
        if m and method == "GET":
            ch = st.challenges.get(m.group(1))
            if not ch or ch["kind"] != "text":
                self._respond(404, "not found", sess=sess, cookie=cookie)
                return
            self._respond(200, ch["png"], ctype="image/png", sess=sess, cookie=cookie)
            return

        if path == "/protected/slider" and method == "GET":
            if sess.slider_ok:
                page = CONTENT_HTML.safe_substitute(
                    title="Protected — slider",
                    heading="Protected area: slider cleared",
                    items=st.render_items(st.items_for(36, 40)),
                )
                self._respond(200, page, sess=sess, cookie=cookie)
                return
            token, s = make_slider_token(st, sess)
            page = SLIDER_HTML.safe_substitute(
                w=s["width"], h=s["height"], wpx=s["width"], hpx=s["height"],
                py_px=s["gap_y"], pw=s["piece_w"], ph=s["piece_h"],
                max_x=s["width"] - s["piece_w"],
                bg_url=f"/captcha/slider/{token}-bg.png",
                piece_url=f"/captcha/slider/{token}-piece.png",
                token=token,
            )
            self._respond(200, page, headers={"X-Challenge": "slider"}, sess=sess, cookie=cookie)
            return

        m = re.fullmatch(r"/captcha/slider/([0-9a-f]+)-(bg|piece)\.png", path)
        if m and method == "GET":
            ch = st.challenges.get(m.group(1))
            if not ch or ch["kind"] != "slider":
                self._respond(404, "not found", sess=sess, cookie=cookie)
                return
            data = ch["bg_png"] if m.group(2) == "bg" else ch["piece_png"]
            self._respond(200, data, ctype="image/png", sess=sess, cookie=cookie)
            return

        if path == "/protected/js" and method == "GET":
            self._handle_js_page(sess, cookie)
            return

        if path == "/challenge/js/fp" and method == "POST":
            try:
                payload = json.loads(body.decode("utf-8") or "{}")
            except (ValueError, UnicodeDecodeError):
                payload = {}
            with st.lock:
                sess.fingerprints.append(payload)
                wd = payload.get("webdriver")
                ua = str(payload.get("ua", ""))
                if wd is True or str(wd).lower() == "true" or "HeadlessChrome" in ua:
                    st.webdriver_true_events += 1
                    sess.suspicious = True
                    sess.suspicious_reason = "navigator.webdriver exposed"
            self._json(200, {"ok": True}, sess=sess, cookie=cookie)
            return

        if path == "/challenge/text" and method == "POST":
            self._handle_text_submit(sess, cookie, body)
            return

        if path == "/challenge/slider" and method == "POST":
            self._handle_slider_submit(sess, cookie, body)
            return

        if path == "/__stats" and method == "GET":
            self._json(200, st.stats(), sess=sess, cookie=cookie)
            return

        self._respond(404, "<h1>Not found</h1>", sess=sess, cookie=cookie)

    # -- JS challenge -----------------------------------------------------
    def _handle_js_page(self, sess: Session, cookie: str | None) -> None:
        st = self.state
        if sess.suspicious:
            with st.lock:
                st.blocked_events += 1
            self._respond(
                403,
                BLOCKED_HTML.safe_substitute(),
                headers={"X-Challenge": "blocked"},
                sess=sess,
                cookie=cookie,
            )
            return
        if sess.js_ok:
            page = CONTENT_HTML.safe_substitute(
                title="Protected — JS",
                heading="Protected area: JS challenge cleared",
                items=st.render_items(st.items_for(41, 45)),
            )
            self._respond(200, page, sess=sess, cookie=cookie)
            return

        jar = SimpleCookie()
        if self.headers.get("Cookie"):
            try:
                jar.load(self.headers.get("Cookie", ""))
            except Exception:
                pass
        nonce = jar["js_nonce"].value if "js_nonce" in jar else None
        passval = jar["js_pass"].value if "js_pass" in jar else None
        if sess.js_seed and nonce and passval:
            expected = sha256_hex(f"{sess.js_seed}:{nonce}")
            if expected == passval and passval.startswith("0" * sess.js_difficulty):
                sess.js_ok = True
                sess.solved["js"] += 1
                page = CONTENT_HTML.safe_substitute(
                    title="Protected — JS",
                    heading="Protected area: JS challenge cleared",
                    items=st.render_items(st.items_for(41, 45)),
                )
                self._respond(200, page, sess=sess, cookie=cookie)
                return

        with st.lock:
            if not sess.js_seed or time.time() - sess.js_seed_at > 600:
                sess.js_seed = secrets.token_hex(10)
                sess.js_seed_at = time.time()
            seed = sess.js_seed
        seed_b64 = base64.b64encode(seed.encode()).decode()
        page = JS_HTML.safe_substitute(
            seed_b64=seed_b64,
            difficulty=sess.js_difficulty,
            sha_js=SHA256_JS,
        )
        self._respond(200, page, headers={"X-Challenge": "js"}, sess=sess, cookie=cookie)

    # -- submissions ------------------------------------------------------
    def _parse_submission(self, body: bytes) -> dict:
        ctype = self.headers.get("Content-Type", "")
        if "application/json" in ctype:
            try:
                return json.loads(body.decode("utf-8") or "{}")
            except (ValueError, UnicodeDecodeError):
                return {}
        data = urllib.parse.parse_qs(body.decode("utf-8", errors="replace"))
        return {k: v[0] for k, v in data.items()}

    def _handle_text_submit(self, sess: Session, cookie: str | None, body: bytes) -> None:
        st = self.state
        form = self._parse_submission(body)
        token = str(form.get("token", ""))
        answer = str(form.get("answer", "")).strip()
        ch = st.challenges.get(token)
        if not ch or ch["kind"] != "text" or ch["sid"] != sess.sid:
            self._json(400, {"ok": False, "reason": "bad_token"}, sess=sess, cookie=cookie)
            return
        with st.lock:
            ch["attempts"] += 1
            sess.challenge_attempts["text"] += 1
            # Simulated anti-bot behavior: the first token issued anywhere is
            # rotated server-side right as it is submitted.  Demonstrates that
            # the crawler's failure path actually rotates identity and retries.
            if st.adversarial and not st.stale_fired and ch["attempts"] == 1:
                st.stale_fired = True
                st.challenges.pop(token, None)
                self._json(
                    409,
                    {"ok": False, "reason": "stale_challenge",
                     "message": "challenge token rotated; fetch a new challenge"},
                    sess=sess, cookie=cookie,
                )
                return
            if answer != ch["expected"]:
                self._json(200, {"ok": False, "reason": "wrong_answer"}, sess=sess, cookie=cookie)
                return
            st.challenges.pop(token, None)
            sess.text_ok = True
            sess.solved["text"] += 1
        self._json(200, {"ok": True, "redirect": "/protected/text"}, sess=sess, cookie=cookie)

    def _handle_slider_submit(self, sess: Session, cookie: str | None, body: bytes) -> None:
        st = self.state
        form = self._parse_submission(body)
        token = str(form.get("token", ""))
        ch = st.challenges.get(token)
        if not ch or ch["kind"] != "slider" or ch["sid"] != sess.sid:
            self._json(400, {"ok": False, "reason": "bad_token"}, sess=sess, cookie=cookie)
            return
        try:
            x = int(float(str(form.get("x", ""))))
        except ValueError:
            self._json(200, {"ok": False, "reason": "bad_value"}, sess=sess, cookie=cookie)
            return
        with st.lock:
            ch["attempts"] += 1
            sess.challenge_attempts["slider"] += 1
            if abs(x - ch["gap_x"]) > 5:
                self._json(
                    200,
                    {"ok": False, "reason": "wrong_answer", "tolerance": 5},
                    sess=sess, cookie=cookie,
                )
                return
            st.challenges.pop(token, None)
            sess.slider_ok = True
            sess.solved["slider"] += 1
        self._json(200, {"ok": True, "redirect": "/protected/slider"}, sess=sess, cookie=cookie)


class MockServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, addr, adversarial: bool = True):
        super().__init__(addr, MockHandler)
        self.state = MockState(adversarial=adversarial)


def main() -> None:
    ap = argparse.ArgumentParser(description="Mock anti-bot target (loopback only)")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--no-adversarial", action="store_true",
                    help="disable the one-time server-side token rotation")
    args = ap.parse_args()
    srv = MockServer((args.host, args.port), adversarial=not args.no_adversarial)
    print(f"[mock] listening on http://{args.host}:{args.port} "
          f"(adversarial={not args.no_adversarial})", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


if __name__ == "__main__":
    main()
