"""Stealth layer: coherent JS patches + per-page CDP emulation.

The JS is intentionally conservative: it fixes the tells that Turnstile,
reCAPTCHA and generic bot detectors actually read (webdriver flag, chrome
object, plugin/mime inventory, languages, platform, WebGL strings, canvas
hash stability, screen/viewport geometry) without breaking page features.
"""
from __future__ import annotations

import json
from typing import Any, Dict

from .fingerprints import Fingerprint

_JS_TEMPLATE = r"""
(() => {
  'use strict';
  const FP = __FP_JSON__;
  const isFrame = (() => { try { return window.top !== window.self; } catch (e) { return true; } })();

  // ---------- tiny helpers ----------
  const def = (obj, prop, getter) => {
    try {
      Object.defineProperty(obj, prop, {
        get: getter, configurable: true, enumerable: true
      });
    } catch (e) {}
  };
  const nativeToString = Function.prototype.toString;
  const patchedFns = new WeakMap();
  const mark = (fn, name) => {
    try { patchedFns.set(fn, 'function ' + (name || fn.name || '') + '() { [native code] }'); } catch (e) {}
    return fn;
  };

  // ---------- navigator basics ----------
  const N = Navigator.prototype;
  def(N, 'webdriver', () => false);
  def(N, 'userAgent', () => FP.userAgent);
  def(N, 'appVersion', () => FP.userAgent.replace(/^Mozilla\//, ''));
  def(N, 'platform', () => FP.platform);
  def(N, 'vendor', () => FP.vendor);
  def(N, 'vendorSub', () => '');
  def(N, 'productSub', () => '20030107');
  def(N, 'language', () => FP.languages[0]);
  def(N, 'languages', () => Object.freeze(FP.languages.slice()));
  def(N, 'hardwareConcurrency', () => FP.hardwareConcurrency);
  def(N, 'deviceMemory', () => FP.deviceMemory);
  def(N, 'maxTouchPoints', () => FP.maxTouchPoints);
  def(N, 'pdfViewerEnabled', () => true);
  def(N, 'doNotTrack', () => null);

  // ---------- plugins / mimeTypes (real Chrome ships 5 PDF entries) ----------
  try {
    const mimeDefs = [
      ['application/pdf', 'pdf', 'Portable Document Format'],
      ['text/pdf', 'pdf', 'Portable Document Format'],
    ];
    const pluginNames = [
      ['PDF Viewer', 'internal-pdf-viewer'],
      ['Chrome PDF Viewer', 'internal-pdf-viewer'],
      ['Chromium PDF Viewer', 'internal-pdf-viewer'],
      ['Microsoft Edge PDF Viewer', 'internal-pdf-viewer'],
      ['WebKit built-in PDF', 'internal-pdf-viewer'],
    ];
    const plugins = [];
    pluginNames.forEach((pn) => {
      const p = Object.create(Plugin.prototype);
      const mimes = mimeDefs.map(([type, suffixes, description]) => {
        const m = Object.create(MimeType.prototype);
        def(m, 'type', () => type);
        def(m, 'suffixes', () => suffixes);
        def(m, 'description', () => description);
        def(m, 'enabledPlugin', () => p);
        return m;
      });
      def(p, 'name', () => pn[0]);
      def(p, 'filename', () => pn[1]);
      def(p, 'description', () => 'Portable Document Format');
      def(p, 'length', () => mimes.length);
      mimes.forEach((m, i) => def(p, i, () => m));
      p.item = mark(function item(i) { return mimes[i] || null; }, 'item');
      p.namedItem = mark(function namedItem(n) {
        return mimes.find((m) => m.type === n) || null;
      }, 'namedItem');
      mimes.forEach((m, i) => m.__plugin = p);
      plugins.push(p);
    });
    const pluginArray = Object.create(PluginArray.prototype);
    def(pluginArray, 'length', () => plugins.length);
    plugins.forEach((p, i) => def(pluginArray, i, () => p));
    pluginArray.item = mark(function item(i) { return plugins[i] || null; }, 'item');
    pluginArray.namedItem = mark(function namedItem(n) {
      return plugins.find((p) => p.name === n) || null;
    }, 'namedItem');
    pluginArray.refresh = mark(function refresh() {}, 'refresh');

    const mimeArray = Object.create(MimeTypeArray.prototype);
    // Real Chrome exposes two mime types, not one per plugin alias.
    const allMimes = [];
    for (let i = 0; i < plugins[0].length; i++) allMimes.push(plugins[0][i]);
    def(mimeArray, 'length', () => allMimes.length);
    allMimes.forEach((m, i) => def(mimeArray, i, () => m));
    mimeArray.item = mark(function item(i) { return allMimes[i] || null; }, 'item');
    mimeArray.namedItem = mark(function namedItem(n) {
      return allMimes.find((m) => m.type === n) || null;
    }, 'namedItem');

    def(N, 'plugins', () => pluginArray);
    def(N, 'mimeTypes', () => mimeArray);
  } catch (e) {}

  // ---------- window.chrome ----------
  try {
    if (!window.chrome || typeof window.chrome !== 'object') window.chrome = {};
    if (!window.chrome.runtime) {
      window.chrome.runtime = {
        id: undefined,
        connect: mark(function connect() {
          throw new Error('Could not establish connection. Receiving end does not exist.');
        }, 'connect'),
        sendMessage: mark(function sendMessage() {
          throw new Error('Could not establish connection. Receiving end does not exist.');
        }, 'sendMessage'),
        onConnect: undefined,
        onMessage: undefined,
      };
    }
    if (!window.chrome.app) {
      window.chrome.app = {
        isInstalled: false,
        InstallState: { DISABLED: 'disabled', INSTALLED: 'installed', NOT_INSTALLED: 'not_installed' },
        RunningState: { CANNOT_RUN: 'cannot_run', READY_TO_RUN: 'ready_to_run', RUNNING: 'running' },
        getDetails: mark(function getDetails() { return null; }, 'getDetails'),
        getIsInstalled: mark(function getIsInstalled() { return false; }, 'getIsInstalled'),
      };
    }
    if (!window.chrome.csi) {
      window.chrome.csi = mark(function csi() {
        return { onloadT: Date.now(), startE: Date.now(), pageT: 0, tran: 15 };
      }, 'csi');
    }
    if (!window.chrome.loadTimes) {
      window.chrome.loadTimes = mark(function loadTimes() {
        return {
          requestTime: Date.now() / 1000, startLoadTime: Date.now() / 1000,
          commitLoadTime: Date.now() / 1000, finishDocumentLoadTime: Date.now() / 1000,
          finishLoadTime: Date.now() / 1000, firstPaintTime: Date.now() / 1000,
          firstPaintAfterLoadTime: 0, navigationType: 'Other',
          wasFetchedViaSpdy: true, wasNpnNegotiated: true,
          npnNegotiatedProtocol: 'h2', wasAlternateProtocolAvailable: false,
          connectionInfo: 'h2',
        };
      }, 'loadTimes');
    }
  } catch (e) {}

  // ---------- screen / window geometry ----------
  try {
    const S = Screen.prototype;
    def(S, 'width', () => FP.screen[0]);
    def(S, 'height', () => FP.screen[1]);
    def(S, 'availWidth', () => FP.screen[0]);
    def(S, 'availHeight', () => FP.screen[1]);
    def(S, 'colorDepth', () => FP.colorDepth);
    def(S, 'pixelDepth', () => FP.colorDepth);
    def(window, 'outerWidth', () => FP.outer[0]);
    def(window, 'outerHeight', () => FP.outer[1]);
    def(window, 'devicePixelRatio', () => FP.dpr);
    if (window.Window && Window.prototype) {
      def(Window.prototype, 'outerWidth', () => FP.outer[0]);
      def(Window.prototype, 'outerHeight', () => FP.outer[1]);
      def(Window.prototype, 'devicePixelRatio', () => FP.dpr);
    }
  } catch (e) {}

  // ---------- notifications / permissions coherence ----------
  try {
    if (window.Notification) {
      def(Notification, 'permission', () => 'default');
      const origQuery = Permissions.prototype.query;
      Permissions.prototype.query = mark(function query(desc) {
        if (desc && desc.name === 'notifications') {
          return Promise.resolve({ state: 'prompt', onchange: null });
        }
        return origQuery.apply(this, arguments);
      }, 'query');
    }
  } catch (e) {}

  // ---------- WebGL strings ----------
  try {
    const patchGL = (proto) => {
      if (!proto) return;
      const orig = proto.getParameter;
      proto.getParameter = mark(function getParameter(p) {
        if (p === 37445) return FP.webglVendor;   // UNMASKED_VENDOR_WEBGL
        if (p === 37446) return FP.webglRenderer; // UNMASKED_RENDERER_WEBGL
        return orig.apply(this, arguments);
      }, 'getParameter');
    };
    patchGL(window.WebGLRenderingContext && WebGLRenderingContext.prototype);
    patchGL(window.WebGL2RenderingContext && WebGL2RenderingContext.prototype);
  } catch (e) {}

  // ---------- deterministic canvas perturbation ----------
  // Same profile + same drawing => same hash (stable identity); different
  // profiles differ by seed.  The source canvas is never mutated.
  const seeded = (x, y) => {
    let h = (x * 374761393 + y * 668265263 + FP.seed) | 0;
    h = Math.imul(h ^ (h >>> 13), 1274126177) | 0;
    h = h ^ (h >>> 16);
    return (h >>> 0) / 4294967295;
  };
  const perturb = (data, w, h, stride) => {
    for (let i = 0; i < data.length; i += 4) {
      if (data[i + 3] === 0) continue;
      const px = (i / 4) % w;
      const py = Math.floor((i / 4) / w);
      const r = seeded(px, py);
      if (r < 0.0016) data[i] = Math.max(0, Math.min(255, data[i] + (r < 0.0008 ? 1 : -1)));
    }
  };
  try {
    const origGetImageData = CanvasRenderingContext2D.prototype.getImageData;
    CanvasRenderingContext2D.prototype.getImageData = mark(function getImageData() {
      const out = origGetImageData.apply(this, arguments);
      try { perturb(out.data, out.width, out.height, 4); } catch (e) {}
      return out;
    }, 'getImageData');

    const origToDataURL = HTMLCanvasElement.prototype.toDataURL;
    HTMLCanvasElement.prototype.toDataURL = mark(function toDataURL() {
      try {
        const w = this.width, h = this.height;
        if (w && h && w * h <= 4000000) {
          const off = document.createElement('canvas');
          off.width = w; off.height = h;
          const octx = off.getContext('2d');
          octx.drawImage(this, 0, 0);
          const img = octx.getImageData(0, 0, w, h);
          perturb(img.data, w, h, 4);
          octx.putImageData(img, 0, 0);
          return origToDataURL.apply(off, arguments);
        }
      } catch (e) {}
      return origToDataURL.apply(this, arguments);
    }, 'toDataURL');
  } catch (e) {}

  // ---------- hide our own patches from Function#toString ----------
  try {
    Function.prototype.toString = mark(function toString() {
      if (patchedFns.has(this)) return patchedFns.get(this);
      return nativeToString.call(this);
    }, 'toString');
  } catch (e) {}
})();
"""


def build_init_script(fp: Fingerprint) -> str:
    payload = {
        "seed": fp.seed,
        "userAgent": fp.user_agent,
        "platform": fp.platform,
        "vendor": fp.vendor,
        "languages": list(fp.languages),
        "timezone": fp.timezone,
        "screen": [fp.screen_width, fp.screen_height],
        "outer": [fp.outer_width, fp.outer_height],
        "dpr": fp.device_scale_factor,
        "colorDepth": fp.color_depth,
        "hardwareConcurrency": fp.hardware_concurrency,
        "deviceMemory": fp.device_memory,
        "maxTouchPoints": fp.max_touch_points,
        "webglVendor": fp.webgl_vendor,
        "webglRenderer": fp.webgl_renderer,
    }
    return _JS_TEMPLATE.replace("__FP_JSON__", json.dumps(payload, ensure_ascii=False))


def ua_metadata(fp: Fingerprint) -> Dict[str, Any]:
    return {
        "brands": fp.brands,
        "fullVersionList": fp.full_version_list,
        "fullVersion": fp.chrome_full_version,
        "platform": fp.ua_platform,
        "platformVersion": fp.platform_version,
        "architecture": "x86",
        "model": "",
        "mobile": fp.mobile,
        "bitness": "64",
        "wow64": False,
    }


def apply_emulation(cdp, fp: Fingerprint) -> None:
    """Apply per-page overrides through CDP.  Call before navigation."""
    commands = [
        ("Emulation.setTimezoneOverride", {"timezoneId": fp.timezone}),
        ("Emulation.setLocaleOverride", {"locale": fp.locale}),
        (
            "Emulation.setDeviceMetricsOverride",
            {
                "width": fp.viewport_width,
                "height": fp.viewport_height,
                "deviceScaleFactor": fp.device_scale_factor,
                "mobile": fp.mobile,
                "screenWidth": fp.screen_width,
                "screenHeight": fp.screen_height,
                "screenOrientation": {"type": "landscapePrimary", "angle": 90},
            },
        ),
        (
            "Network.setUserAgentOverride",
            {
                "userAgent": fp.user_agent,
                "acceptLanguage": fp.accept_language,
                "platform": fp.platform,
                "userAgentMetadata": ua_metadata(fp),
            },
        ),
        ("Emulation.setHardwareConcurrencyOverride", {"hardwareConcurrency": fp.hardware_concurrency}),
    ]
    applied = []
    for method, params in commands:
        try:
            cdp.send(method, params)
            applied.append(method)
        except Exception:
            # Older/newer CDP builds may lack a domain; the JS init script
            # still enforces the same value.
            continue
    if fp.mobile:
        try:
            cdp.send("Emulation.setTouchEmulationEnabled", {"enabled": True, "maxTouchPoints": fp.max_touch_points})
        except Exception:
            pass


def verify_cdp_capabilities(cdp) -> Dict[str, bool]:
    """Best-effort feature probe, useful for diagnostics."""
    out = {}
    for method, params in [
        ("Emulation.setTimezoneOverride", {"timezoneId": "UTC"}),
        ("Emulation.setLocaleOverride", {"locale": "en-US"}),
        ("Emulation.setHardwareConcurrencyOverride", {"hardwareConcurrency": 8}),
    ]:
        try:
            cdp.send(method, params)
            out[method] = True
        except Exception:
            out[method] = False
    return out
