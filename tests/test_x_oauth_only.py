"""X-subscriber claims are Discord sign-in ONLY (Dec 31, 2026).

Justin's order: an X handle and a Discord username are different
names on different platforms, so a typed username can never prove
the Discord account belongs to the X subscriber. For X codes the
claim page offers ONLY the "I agree - sign in with Discord" button
(no username box, no /accept form), and a direct typed POST to
/accept is refused and records NOTHING. Website subscribers keep
both routes exactly as before.

Same throwaway-copy harness as test_claim_lock.py - never touches
the live app, its DB, real member records, or the network.
"""
import asyncio
import json
import os
import shutil
import sys
import tempfile
import unittest
import urllib.parse

KEY = "test-read-key"
WEB_CODE = "WebCode123ABC"
WEB_EMAIL = "member@example.com"
X_CODE = "XTestCode123XY"
X_HANDLE = "TestHandle"


def _load_app(tmpdir):
    src = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    for name in ("app.py", "disclaimer.md", "gex_heatmap.py",
                 "render_mpl.py"):
        shutil.copy(os.path.join(src, name),
                    os.path.join(tmpdir, name))
    os.environ["SITE_SUBS_READ_KEY"] = KEY
    os.environ["PUBLIC_URL"] = "https://example.test"
    os.environ["DISCORD_CLIENT_ID"] = "123456"
    os.environ["DISCORD_CLIENT_SECRET"] = "test-secret"
    # Another suite in a combined discovery run may already have
    # imported a copy of the app from ITS temp dir; drop the cached
    # module so this suite drives its own copy.
    sys.modules.pop("app", None)
    sys.path.insert(0, tmpdir)
    import app as gexapp
    return gexapp


def call(asgi_app, method, path, json_body=None, form=None):
    body = b""
    headers = []
    if json_body is not None:
        body = json.dumps(json_body).encode()
        headers.append((b"content-type", b"application/json"))
    elif form is not None:
        body = urllib.parse.urlencode(form).encode()
        headers.append(
            (b"content-type", b"application/x-www-form-urlencoded"))
    path_only, _, qs = path.partition("?")
    scope = {"type": "http", "http_version": "1.1", "method": method,
             "scheme": "https", "path": path_only,
             "raw_path": path_only.encode(),
             "query_string": qs.encode(), "headers": headers,
             "client": ("127.0.0.1", 12345),
             "server": ("example.test", 443)}
    msgs = []
    sent = False

    async def receive():
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": body,
                    "more_body": False}
        return {"type": "http.disconnect"}

    async def send(msg):
        msgs.append(msg)

    asyncio.run(asgi_app(scope, receive, send))
    status = next(m["status"] for m in msgs
                  if m["type"] == "http.response.start")
    data = b"".join(m.get("body", b"") for m in msgs
                    if m["type"] == "http.response.body")
    hdrs = {}
    for m in msgs:
        if m["type"] == "http.response.start":
            hdrs = {k.decode().lower(): v.decode()
                    for k, v in m.get("headers", [])}
    return status, data.decode("utf-8", "replace"), hdrs


class Resp:
    def __init__(self, status, text, headers=None):
        self.status_code = status
        self.text = text
        self.headers = headers or {}


class TestXOAuthOnly(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.app = _load_app(cls.tmp.name)
        con = cls.app._subs_db()
        try:
            con.execute(
                "INSERT INTO site_subs (email, plan, status, "
                "invite_link) VALUES (?,?,?,?)",
                (WEB_EMAIL, "Yearly", "active",
                 f"https://t.me/+{WEB_CODE}"))
            con.execute(
                "INSERT INTO x_subs (handle, status, code) "
                "VALUES (?,?,?)", (X_HANDLE, "active", X_CODE))
            con.commit()
        finally:
            con.close()

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def get(self, path):
        return Resp(*call(self.app.app, "GET", path))

    def post(self, path, json_body=None, form=None):
        return Resp(*call(self.app.app, "POST", path,
                          json_body=json_body, form=form))

    def claims_count(self):
        con = self.app._db()
        try:
            self.app._ensure_claims_table(con)
            return con.execute(
                "SELECT COUNT(*) FROM discord_claims").fetchone()[0]
        finally:
            con.close()

    def test_01_x_page_is_signin_only(self):
        r = self.get(f"/discord-claim/{X_CODE}")
        self.assertEqual(r.status_code, 200)
        self.assertIn("/oauth", r.text)
        self.assertIn("sign in with Discord", r.text)
        # No typed route anywhere on the page.
        self.assertNotIn("/accept", r.text)
        self.assertNotIn("discord_username", r.text)

    def test_02_x_typed_post_refused_records_nothing(self):
        before = self.claims_count()
        r = self.post(f"/discord-claim/{X_CODE}/accept",
                      form={"discord_username": "tester"})
        self.assertEqual(r.status_code, 200)
        self.assertIn("Sign in with Discord to claim", r.text)
        self.assertNotIn("claim received", r.text)
        self.assertEqual(self.claims_count(), before)

    def test_03_x_oauth_start_still_works(self):
        r = self.post(f"/discord-claim/{X_CODE}/oauth")
        self.assertIn(r.status_code, (301, 302, 303, 307, 308))
        self.assertIn("discord.com/oauth2/authorize",
                      r.headers.get("location", ""))

    def test_04_website_page_keeps_both_routes(self):
        r = self.get(f"/discord-claim/{WEB_CODE}")
        self.assertEqual(r.status_code, 200)
        self.assertIn("/accept", r.text)
        self.assertIn("/oauth", r.text)
        self.assertIn("discord_username", r.text)

    def test_05_website_typed_post_still_records(self):
        before = self.claims_count()
        r = self.post(f"/discord-claim/{WEB_CODE}/accept",
                      form={"discord_username": "tester"})
        self.assertEqual(r.status_code, 200)
        self.assertIn("claim received", r.text)
        self.assertEqual(self.claims_count(), before + 1)


if __name__ == "__main__":
    unittest.main()
