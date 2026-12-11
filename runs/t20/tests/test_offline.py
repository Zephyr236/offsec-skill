"""离线单元测试：不联网、不起浏览器。"""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from tavily_cf import config, flow, session  # noqa: E402
from tavily_cf.api import _pick_oid, find_key  # noqa: E402
from tavily_cf.solver import CapSolver, SolverError  # noqa: E402
from tavily_cf.util import pkce_pair, raw_set_cookie, rewrite_auth_host  # noqa: E402


class FakeHeaders(dict):
    def __init__(self, values):
        super().__init__()
        self._values = values

    def get_list(self, name):
        return self._values if name == "set-cookie" else []


class TestRewrite(unittest.TestCase):
    def test_rewrite_custom_to_tenant(self):
        url = ("https://auth.tavily.com/authorize?client_id=x&state=y"
               "&redirect_uri=https%3A%2F%2Fapp.tavily.com%2Fapi%2Fauth%2Fcallback")
        out = rewrite_auth_host(url, "tavily.us.auth0.com", "auth.tavily.com")
        self.assertTrue(out.startswith("https://tavily.us.auth0.com/authorize?"))
        self.assertIn("state=y", out)

    def test_rewrite_keeps_other_host(self):
        url = "https://example.com/authorize?x=1"
        self.assertEqual(rewrite_auth_host(url, "tavily.us.auth0.com", "auth.tavily.com"), url)

    def test_rewrite_already_tenant(self):
        url = "https://tavily.us.auth0.com/authorize?x=1"
        self.assertEqual(rewrite_auth_host(url, "tavily.us.auth0.com", "auth.tavily.com"), url)


class TestPkce(unittest.TestCase):
    def test_lengths(self):
        v, c = pkce_pair()
        self.assertGreaterEqual(len(v), 43)
        self.assertLessEqual(len(v), 128)
        self.assertNotIn("=", v)
        self.assertNotIn("=", c)
        self.assertNotEqual(v, c)

    def test_unique(self):
        self.assertNotEqual(pkce_pair()[0], pkce_pair()[0])


class TestCookies(unittest.TestCase):
    def test_raw_set_cookie(self):
        h = FakeHeaders([
            "foo=bar; Path=/; HttpOnly",
            'auth_verification=%7B%22nonce%22%3A%22abc%22%7D; Path=/; Secure',
        ])
        self.assertEqual(raw_set_cookie(h, "auth_verification"), "%7B%22nonce%22%3A%22abc%22%7D")
        self.assertIsNone(raw_set_cookie(h, "nope"))

    def test_state_roundtrip_and_apply(self):
        state = {
            "version": 1,
            "created_at": 1700000000,
            "email": "a@b.c",
            "cookies": [
                {"name": "appSession", "value": "jwt-value", "domain": "app.tavily.com", "path": "/"},
                {"name": "cf_clearance", "value": "abc", "domain": ".tavily.com", "path": "/"},
            ],
            "origins": [],
        }
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "s.json"
            session.save_state(p, state, email="a@b.c")
            loaded = session.load_state(p)
            self.assertEqual(loaded["email"], "a@b.c")
            self.assertTrue(session.has_app_session(loaded))
            s = session.make_session(loaded)
            self.assertEqual(s.cookies.get("appSession"), "jwt-value")
            self.assertEqual(s.cookies.get("cf_clearance"), "abc")

    def test_missing_state(self):
        with self.assertRaises(FileNotFoundError):
            session.load_state(Path("/nonexistent/session.json"))


class TestFlowHelpers(unittest.TestCase):
    def test_signup_url(self):
        u = "https://tavily.us.auth0.com/u/login/identifier?state=abc"
        self.assertEqual(
            flow.signup_url_from_login(u),
            "https://tavily.us.auth0.com/u/signup/identifier?state=abc",
        )
        self.assertIsNone(flow.signup_url_from_login("https://x/y"))

    def test_callback_parse(self):
        q = flow.parse_callback_q("https://app.tavily.com/api/auth/callback?code=1&state=2")
        self.assertEqual(q["code"], "1")
        self.assertEqual(q["state"], "2")
        self.assertTrue(flow.callback_reached("https://app.tavily.com/api/auth/callback?code=1"))
        self.assertFalse(flow.callback_reached("https://app.tavily.com/home"))


class TestApiHelpers(unittest.TestCase):
    def test_pick_oid(self):
        self.assertEqual(_pick_oid({"oid": "org_1"}), "org_1")
        self.assertEqual(_pick_oid([{"organization": {"oid": "org_2"}}]), "org_2")
        self.assertEqual(_pick_oid({"organizations": [{"organization_id": "org_3"}]}), "org_3")
        self.assertIsNone(_pick_oid({"foo": "bar"}))

    def test_find_key(self):
        keys = {"keys": [
            {"name": "prod", "key_hash": "h1", "key_last4": "abcd"},
            {"name": "dev", "key_hash": "h2", "key_last4": "wxyz"},
        ]}
        self.assertEqual(find_key(keys, "prod")["key_hash"], "h1")
        self.assertEqual(find_key(keys, "wxyz")["key_hash"], "h2")
        self.assertIsNone(find_key(keys, "nope"))


class TestSolver(unittest.TestCase):
    def test_requires_key(self):
        import os

        old = os.environ.pop("CAPSOLVER_API_KEY", None)
        try:
            with self.assertRaises(SolverError):
                CapSolver("")
        finally:
            if old is not None:
                os.environ["CAPSOLVER_API_KEY"] = old


if __name__ == "__main__":
    unittest.main(verbosity=2)
