"""Claim-link lock tests (Dec 31, 2026).

The personal Discord claim link locks once the VM bridge has
processed a claim into a link: the bridge pushes the lock to
POST /discord/claims/lock, and from then on the claim page, the
typed accept and the Discord sign-in path all refuse new claims
for that code. A claim that is only recorded (still pending in
the bridge) must NOT lock anything.

These tests run against a throwaway COPY of the app in a temp
dir (its own usage.db), driven through a minimal in-process ASGI
client - they never touch the live app, its DB, any real member
record, or the network, and they need no extra packages.
"""
import asyncio
import hashlib
import json
import os
import shutil
import sys
import tempfile
import time
import unittest
import urllib.parse

KEY = "test-read-key"
CODE = "TestCode123ABC"
EMAIL = "member@example.com"
UID = "424242424242424242"
OTHER_UID = "555555555555555555"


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
    sys.path.insert(0, tmpdir)
    import app as gexapp
    return gexapp


def call(asgi_app, method, path, json_body=None, form=None):
    """One HTTP request straight into the ASGI app. Returns
    (status, text). No lifespan/startup events are fired."""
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
    return status, data.decode("utf-8", "replace")


class Resp:
    def __init__(self, status, text):
        self.status_code = status
        self.text = text

    def json(self):
        return json.loads(self.text)


class TestClaimLock(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.app = _load_app(cls.tmp.name)
        con = cls.app._subs_db()
        try:
            con.execute(
                "INSERT INTO site_subs (email, plan, status, "
                "invite_link) VALUES (?,?,?,?)",
                (EMAIL, "Yearly", "active",
                 f"https://t.me/+{CODE}"))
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

    def lock(self, discord_id=UID):
        return self.post(
            f"/discord/claims/lock?key={KEY}",
            json_body={"code": CODE, "email": EMAIL,
                       "discord_id": discord_id,
                       "discord_username": "tester"})

    def test_01_page_and_typed_claim_work_before_lock(self):
        r = self.get(f"/discord-claim/{CODE}")
        self.assertEqual(r.status_code, 200)
        self.assertIn("/accept", r.text)
        r = self.post(f"/discord-claim/{CODE}/accept",
                      form={"discord_username": "tester"})
        self.assertEqual(r.status_code, 200)
        self.assertIn("claim received", r.text)
        self.assertEqual(self.claims_count(), 1)
        # A recorded-but-unprocessed claim is NOT a lock.
        self.assertIsNone(self.app._claim_lock(CODE))

    def test_02_lock_endpoint_needs_key(self):
        r = self.post(
            "/discord/claims/lock?key=wrong",
            json_body={"code": CODE, "email": EMAIL,
                       "discord_id": UID})
        self.assertEqual(r.status_code, 404)
        self.assertIsNone(self.app._claim_lock(CODE))

    def test_03_lock_then_all_paths_refuse(self):
        r = self.lock()
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r.json()["locked"])
        self.assertFalse(r.json()["conflict"])
        # Claim page: locked page, no claim form.
        r = self.get(f"/discord-claim/{CODE}")
        self.assertEqual(r.status_code, 200)
        self.assertIn("already been used", r.text)
        self.assertNotIn("/accept", r.text)
        # Typed accept: refused, nothing recorded.
        before = self.claims_count()
        r = self.post(f"/discord-claim/{CODE}/accept",
                      form={"discord_username": "someoneelse"})
        self.assertEqual(r.status_code, 200)
        self.assertIn("already been used", r.text)
        self.assertEqual(self.claims_count(), before)
        # OAuth start: locked page instead of a Discord redirect.
        r = self.post(f"/discord-claim/{CODE}/oauth")
        self.assertEqual(r.status_code, 200)
        self.assertIn("already been used", r.text)

    def test_04_first_lock_wins_conflict_reported(self):
        r = self.lock(discord_id=OTHER_UID)
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r.json()["locked"])
        self.assertTrue(r.json()["conflict"])
        self.assertEqual(r.json()["discord_id"], UID)
        self.assertEqual(self.app._claim_lock(CODE)["discord_id"],
                         UID)

    def test_05_oauth_finish_denied_for_other_account(self):
        from starlette.requests import Request
        req = Request({"type": "http", "method": "POST",
                       "headers": []})
        with open(self.app.DISC_PATH) as f:
            d_hash = hashlib.sha256(f.read().encode()).hexdigest()
        payload = {"claim": CODE, "h": d_hash,
                   "exp": time.time() + 300}
        before = self.claims_count()
        resp = self.app._finish_claim(
            req, payload, {"id": OTHER_UID, "username": "intruder"})
        self.assertIn("different Discord account",
                      resp.body.decode())
        self.assertEqual(self.claims_count(), before)
        # The locked owner finishing again is a harmless done page.
        resp = self.app._finish_claim(
            req, payload, {"id": UID, "username": "tester"})
        self.assertIn("claim received", resp.body.decode())
        self.assertEqual(self.claims_count(), before)

    def test_06_unlock_reopens_the_link(self):
        r = self.post(f"/discord/claims/unlock?key={KEY}",
                      json_body={"code": CODE})
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r.json()["removed"])
        self.assertIsNone(self.app._claim_lock(CODE))
        r = self.get(f"/discord-claim/{CODE}")
        self.assertEqual(r.status_code, 200)
        self.assertIn("/accept", r.text)
        before = self.claims_count()
        r = self.post(f"/discord-claim/{CODE}/accept",
                      form={"discord_username": "newaccount"})
        self.assertEqual(r.status_code, 200)
        self.assertIn("claim received", r.text)
        self.assertEqual(self.claims_count(), before + 1)


if __name__ == "__main__":
    unittest.main()
