#!/usr/bin/env python3
"""Spy Before You Buy - free GEX heatmap web app (Telegram-gated).

Login with Telegram -> app checks live membership of Justin's private
channel on every request. In channel = full access (100 heatmaps/week);
removed from channel = locked out within minutes. Zero manual work.

Env:
  TELEGRAM_BOT_TOKEN - bot token (Space secret, never in code)
  PUBLIC_URL         - e.g. https://<you>-sbyb-gex.hf.space (for login widget)
  SESSION_SECRET     - random string for signing session cookies

Data: free CBOE delayed (~15 min) options chain - labeled on screen.
"""
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import threading
import time
import urllib.parse
import urllib.request

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, FileResponse, JSONResponse, RedirectResponse
from itsdangerous import URLSafeSerializer, BadData, BadSignature

import gex_heatmap
import render_mpl

APP_DIR = os.path.dirname(os.path.abspath(__file__))
CACHE_DIR = os.path.join(APP_DIR, "cache")
DB_PATH = os.path.join(APP_DIR, "usage.db")
os.makedirs(CACHE_DIR, exist_ok=True)

BOT_TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN", "")
BOT_USERNAME = "Gamma_brief_bot"
CHANNEL_ID = "-1003603174198"
PUBLIC_URL = os.environ.get("PUBLIC_URL", "").rstrip("/")

# ---------- discord sign-in (Dec 28 2026) ----------
# Third login path alongside Telegram and email, added at Justin's
# order so a Discord member gets in with one click: Sign in with
# Discord (OAuth2, scopes identify + guilds.members.read) -> the
# app reads the member's own server member record with the user's
# OAuth token and checks the role -> access roles below get a
# session. No bot token lives in this app: the member record comes
# from the user's own grant. Purely additive: Telegram and email
# login are untouched, and a Discord session re-checks the role
# the same way Telegram sessions re-check channel membership, so
# a removed or cancelled member is locked out within minutes.
# Indicators Only does NOT include GEX, so that role alone never
# grants access.
DISCORD_CLIENT_ID = os.environ.get("DISCORD_CLIENT_ID", "")
DISCORD_CLIENT_SECRET = os.environ.get("DISCORD_CLIENT_SECRET", "")
DISCORD_GUILD_ID = os.environ.get(
    "DISCORD_GUILD_ID", "1584789632233644096")
DISCORD_ACCESS_ROLES = {
    "1585472407488041031",   # Member
    "1585487898872913950",   # X Subscriber
    "1585472871223009320",   # Moderator
    "1585473010939207821",   # Admin
    "1585473281929121852",   # Owner
}
SESSION_SECRET = os.environ.get("SESSION_SECRET", "dev-only-change-me")

WEEKLY_LIMIT = 100
CACHE_TTL = 15 * 60          # heatmap cache per ticker
MEMBER_TTL = 15 * 60         # channel-membership re-check interval
WINDOW = 7 * 24 * 3600       # rolling 7-day quota window
TICKER_RE = re.compile(r"^[A-Z]{1,6}(\.[A-Z])?$")

BUILD_LOCK = threading.Lock()
signer = URLSafeSerializer(SESSION_SECRET)
# Set when the boot-time subscription self-heal has finished (or
# given up) in this process. Claim-code lookups that find completely
# empty subscriber tables wait on it briefly instead of 404ing a
# good link during the post-redeploy rebuild window.
_HEAL_DONE = threading.Event()
app = FastAPI(title="SBYB GEX Heatmap")


@app.on_event("startup")
def _startup_self_heal():
    """Boot-time subscription self-heal runs in a thread so app
    startup is never blocked on Stripe. Defined here, resolved at
    startup (after the whole module has loaded)."""
    threading.Thread(target=_self_heal_subs, daemon=True).start()


# ---------- telegram ----------
def verify_tg_auth(params: dict) -> dict | None:
    """Verify Telegram Login Widget data. Returns user dict or None."""
    if not BOT_TOKEN:
        return None
    d = dict(params)
    recv = d.pop("hash", "")
    if not recv or "id" not in d or "auth_date" not in d:
        return None
    check = "\n".join(f"{k}={v}" for k, v in sorted(d.items()))
    secret = hashlib.sha256(BOT_TOKEN.encode()).digest()
    calc = hmac.new(secret, check.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(calc, recv):
        return None
    try:
        if time.time() - int(d["auth_date"]) > 86400:
            return None
    except ValueError:
        return None
    return d


def _tg_api(method: str, payload: dict) -> dict:
    url = f"https://api.telegram.org/bot{BOT_TOKEN}/{method}"
    data = urllib.parse.urlencode(payload).encode()
    req = urllib.request.Request(url, data=data)
    return json.loads(urllib.request.urlopen(req, timeout=15).read())


_member_cache: dict[int, tuple[bool, float]] = {}


def is_channel_member(tg_id: int) -> bool:
    """Live channel-membership check, cached briefly so removals take
    effect within minutes without hammering the API."""
    now = time.time()
    hit = _member_cache.get(tg_id)
    if hit and now - hit[1] < MEMBER_TTL:
        return hit[0]
    ok = False
    try:
        res = _tg_api("getChatMember",
                      {"chat_id": CHANNEL_ID, "user_id": tg_id})
        status = res.get("result", {}).get("status", "")
        ok = status in ("creator", "administrator", "member")
    except Exception:
        # on API failure keep the last known answer if we have one
        if hit:
            return hit[0]
        ok = False
    _member_cache[tg_id] = (ok, now)
    return ok


def session_user(request: Request) -> dict | None:
    tok = request.cookies.get("sbyb_session")
    if not tok:
        return None
    try:
        u = signer.loads(tok)
    except (BadSignature, BadData):
        return None
    if not isinstance(u, dict):
        return None
    if "tg_id" in u:
        if not is_channel_member(int(u["tg_id"])):
            return None
        return u
    # Discord sign-in session (Dec 28 2026): re-check the server
    # role the way Telegram sessions re-check channel membership -
    # once the role is gone, the session stops working.
    discord_id = str(u.get("discord_id") or "")
    if discord_id:
        if not _discord_session_live(u):
            return None
        return {"tg_id": _discord_pseudo_id(discord_id),
                "username": u.get("username", ""),
                "first_name": u.get("first_name", ""),
                "discord_id": discord_id, "via": "discord"}
    # Email sign-in session (Dec 2 2026): re-check the subscription
    # the way Telegram sessions re-check channel membership - once
    # the sub lapses, the session stops working.
    email = (u.get("email") or "").strip().lower()
    if email and _email_session_live(email):
        return {"tg_id": _email_pseudo_id(email),
                "username": email, "first_name": email,
                "email": email, "via": "email"}
    return None


def need_user(request: Request):
    u = session_user(request)
    if not u:
        return None, JSONResponse(
            {"detail": "Log in with Telegram (channel members), with Discord (server members), or with your subscription email to use this tool."},
            status_code=403)
    return u, None


# ---------- usage tracking (per telegram user) ----------
def _db():
    con = sqlite3.connect(DB_PATH, timeout=10)
    con.execute("""CREATE TABLE IF NOT EXISTS builds
                   (tg_id INTEGER, username TEXT, ticker TEXT, ts REAL)""")
    con.execute("CREATE INDEX IF NOT EXISTS ix_builds ON builds (tg_id, ts)")
    return con


def uses_left(tg_id: int) -> int:
    con = _db()
    try:
        n = con.execute(
            "SELECT COUNT(*) FROM builds WHERE tg_id=? AND ts>?",
            (tg_id, time.time() - WINDOW)).fetchone()[0]
        return max(0, WEEKLY_LIMIT - n)
    finally:
        con.close()


def record_build(tg_id: int, username: str, ticker: str):
    con = _db()
    try:
        con.execute(
            "INSERT INTO builds (tg_id, username, ticker, ts) VALUES (?,?,?,?)",
            (tg_id, username, ticker, time.time()))
        con.execute("DELETE FROM builds WHERE ts<?", (time.time() - WINDOW,))
        con.commit()
    finally:
        con.close()


# ---------- heatmap build + cache ----------
def _paths(ticker: str):
    safe = ticker.replace(".", "_")
    return (os.path.join(CACHE_DIR, f"gex-{safe}.png"),
            os.path.join(CACHE_DIR, f"gex-{safe}.txt"),
            os.path.join(CACHE_DIR, f"gex-{safe}.meta"))


def _fresh(png_path: str) -> bool:
    return (os.path.exists(png_path)
            and time.time() - os.path.getmtime(png_path) < CACHE_TTL)


def get_or_build(ticker: str, user: dict):
    """Returns (png_path, read, as_of_ts, extras, from_cache, left). Raises on error."""
    tg_id = int(user["tg_id"])
    username = user.get("username", "")
    png_path, txt_path, meta_path = _paths(ticker)
    extras_path = txt_path + ".extras.json"
    left = uses_left(tg_id)

    def _load_extras():
        try:
            with open(extras_path) as f:
                ex = json.load(f)
            if isinstance(ex, dict) and "cards" in ex and "tiles" in ex:
                return ex
        except (OSError, ValueError):
            pass
        return None

    if _fresh(png_path) and _load_extras() is not None:
        with open(txt_path) as f:
            read = f.read()
        as_of = open(meta_path).read() if os.path.exists(meta_path) else ""
        return png_path, read, as_of, _load_extras(), True, left
    if left <= 0:
        raise PermissionError(
            "You've used all 100 free heatmaps for this week. "
            "Your quota resets 7 days after your first one.")
    with BUILD_LOCK:
        if _fresh(png_path) and _load_extras() is not None:
            with open(txt_path) as f:
                read = f.read()
            as_of = open(meta_path).read() if os.path.exists(meta_path) else ""
            return png_path, read, as_of, _load_extras(), True, left
        d = gex_heatmap.heatmap_data(ticker)
        render_mpl.render(d, png_path)
        read = gex_heatmap.describe(d)
        ex = gex_heatmap.page_extras(d)
        with open(txt_path, "w") as f:
            f.write(read)
        with open(meta_path, "w") as f:
            f.write(d.get("as_of_ts", ""))
        with open(extras_path, "w") as f:
            json.dump(ex, f)
        record_build(tg_id, username, ticker)
        return png_path, read, d.get("as_of_ts", ""), ex, False, uses_left(tg_id)


# ---------- public live SPY heatmap (marketing-site embed) ----------
def _eastern_offset_hours(ts):
    """US Eastern UTC offset from the epoch alone (this VM's
    tzdata is unreliable): EDT (-4) from the second Sunday of
    March 07:00 UTC to the first Sunday of November 06:00 UTC,
    EST (-5) otherwise."""
    import datetime
    year = datetime.datetime.fromtimestamp(
        ts, datetime.timezone.utc).year

    def _sunday(y, m, n):
        first = datetime.date(y, m, 1)
        return 1 + (6 - first.weekday()) % 7 + 7 * (n - 1)

    start = datetime.datetime(
        year, 3, _sunday(year, 3, 2), 7,
        tzinfo=datetime.timezone.utc).timestamp()
    end = datetime.datetime(
        year, 11, _sunday(year, 11, 1), 6,
        tzinfo=datetime.timezone.utc).timestamp()
    return -4 if start <= ts < end else -5


def _public_spy_ttl():
    """Refresh cadence for the public SPY heatmap: 5 minutes
    during US market hours (Mon-Fri 9:30-16:00 ET), 30 minutes
    otherwise - the underlying delayed quotes barely move
    outside the session."""
    import datetime
    ts = time.time()
    et = datetime.datetime.fromtimestamp(
        ts + _eastern_offset_hours(ts) * 3600,
        datetime.timezone.utc)
    if (et.weekday() < 5 and (et.hour, et.minute) >= (9, 30)
            and et.hour < 16):
        return 5 * 60
    return 30 * 60


@app.get("/public/spy-heatmap.png")
def public_spy_heatmap():
    """Public, SPY-only live heatmap image for the marketing
    site's /gex-heatmap/ page (Justin's order, Dec 7 2026). No
    login and no member quota: it serves the shared SPY heatmap
    PNG and rebuilds it once it is older than the cadence above.
    If a rebuild fails, the last good PNG is served rather than
    an error."""
    png_path, txt_path, meta_path = _paths("SPY")
    ttl = _public_spy_ttl()

    def _is_fresh():
        return (os.path.exists(png_path)
                and time.time() - os.path.getmtime(png_path) < ttl)

    if not _is_fresh():
        with BUILD_LOCK:
            if not _is_fresh():
                try:
                    d = gex_heatmap.heatmap_data("SPY")
                    render_mpl.render(d, png_path)
                    with open(txt_path, "w") as f:
                        f.write(gex_heatmap.describe(d))
                    with open(meta_path, "w") as f:
                        f.write(d.get("as_of_ts", ""))
                    with open(txt_path + ".extras.json", "w") as f:
                        json.dump(gex_heatmap.page_extras(d), f)
                except Exception as e:
                    print(f"[public-heatmap] SPY build failed: {e}",
                          flush=True)
    if not os.path.exists(png_path):
        return JSONResponse({"detail": "heatmap unavailable"},
                            status_code=503)
    resp = FileResponse(png_path, media_type="image/png")
    resp.headers["Cache-Control"] = "public, max-age=300"
    resp.headers["Access-Control-Allow-Origin"] = "*"
    return resp


# ---------- pages ----------
LOGIN_PAGE = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SPY BEFORE YOU BUY - GEX Heatmap</title>
<link rel="manifest" href="/manifest.webmanifest">
<meta name="theme-color" content="#000000">
<meta name="mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-status-bar-style" content="black">
<meta name="apple-mobile-web-app-title" content="GEX Heatmap">
<link rel="apple-touch-icon" href="/icons/apple-touch-icon.png">
<link rel="apple-touch-startup-image" media="screen and (device-width: 440px) and (device-height: 956px) and (-webkit-device-pixel-ratio: 3) and (orientation: portrait)" href="/splash/splash-1320x2868.png">
<link rel="apple-touch-startup-image" media="screen and (device-width: 430px) and (device-height: 932px) and (-webkit-device-pixel-ratio: 3) and (orientation: portrait)" href="/splash/splash-1290x2796.png">
<link rel="apple-touch-startup-image" media="screen and (device-width: 428px) and (device-height: 926px) and (-webkit-device-pixel-ratio: 3) and (orientation: portrait)" href="/splash/splash-1284x2778.png">
<link rel="apple-touch-startup-image" media="screen and (device-width: 393px) and (device-height: 852px) and (-webkit-device-pixel-ratio: 3) and (orientation: portrait)" href="/splash/splash-1179x2556.png">
<link rel="apple-touch-startup-image" media="screen and (device-width: 390px) and (device-height: 844px) and (-webkit-device-pixel-ratio: 3) and (orientation: portrait)" href="/splash/splash-1170x2532.png">
<link rel="apple-touch-startup-image" media="screen and (device-width: 375px) and (device-height: 812px) and (-webkit-device-pixel-ratio: 3) and (orientation: portrait)" href="/splash/splash-1125x2436.png">
<link rel="apple-touch-startup-image" media="screen and (device-width: 414px) and (device-height: 896px) and (-webkit-device-pixel-ratio: 3) and (orientation: portrait)" href="/splash/splash-1242x2688.png">
<link rel="apple-touch-startup-image" media="screen and (device-width: 414px) and (device-height: 896px) and (-webkit-device-pixel-ratio: 2) and (orientation: portrait)" href="/splash/splash-828x1792.png">
<link rel="apple-touch-startup-image" media="screen and (device-width: 414px) and (device-height: 736px) and (-webkit-device-pixel-ratio: 3) and (orientation: portrait)" href="/splash/splash-1242x2208.png">
<link rel="apple-touch-startup-image" media="screen and (device-width: 375px) and (device-height: 667px) and (-webkit-device-pixel-ratio: 2) and (orientation: portrait)" href="/splash/splash-750x1334.png">
<link rel="apple-touch-startup-image" media="screen and (device-width: 320px) and (device-height: 568px) and (-webkit-device-pixel-ratio: 2) and (orientation: portrait)" href="/splash/splash-640x1136.png">
<link rel="apple-touch-startup-image" media="screen and (device-width: 1024px) and (device-height: 1366px) and (-webkit-device-pixel-ratio: 2) and (orientation: portrait)" href="/splash/splash-2048x2732.png">
<link rel="apple-touch-startup-image" media="screen and (device-width: 834px) and (device-height: 1194px) and (-webkit-device-pixel-ratio: 2) and (orientation: portrait)" href="/splash/splash-1668x2388.png">
<link rel="apple-touch-startup-image" media="screen and (device-width: 820px) and (device-height: 1180px) and (-webkit-device-pixel-ratio: 2) and (orientation: portrait)" href="/splash/splash-1640x2360.png">
<link rel="apple-touch-startup-image" media="screen and (device-width: 768px) and (device-height: 1024px) and (-webkit-device-pixel-ratio: 2) and (orientation: portrait)" href="/splash/splash-1536x2048.png">
<link rel="icon" type="image/png" sizes="192x192" href="/icons/icon-192.png">
<script>if('serviceWorker' in navigator){window.addEventListener('load',function(){navigator.serviceWorker.register('/sw.js').catch(function(){})})}</script>
<style>
  body { background:#000; color:#fff; font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif; margin:0; padding:24px 16px 48px; }
  .wrap { max-width:920px; margin:0 auto; text-align:center; }
  h1 { font-size:clamp(28px,6vw,52px); font-weight:800; letter-spacing:2px; margin:24px 0 4px; }
  .tag { color:#30857a; letter-spacing:6px; font-size:12px; font-weight:600; margin-bottom:28px; }
  .card { background:#0b0e13; border:1px solid #1c232e; border-radius:14px; padding:32px 24px; max-width:520px; margin:0 auto; }
  .card p { color:#aaa; font-size:15px; line-height:1.6; }
  .foot { color:#555; font-size:12px; margin-top:36px; }
  .foot a { color:#30857a; text-decoration:none; }
</style></head><body><div class="wrap">
  <h1>SPY BEFORE YOU BUY</h1>
  <div class="tag">WAIT. CONFIRM. EXECUTE.</div>
  <div class="card">
    <h2 style="margin-top:0;">Members-only GEX Heatmaps</h2>
    <p>This tool is for Spy Before You Buy members.<br>Log in to check your membership.</p>
    __WIDGET__
    __DISCORD__
    <div style="margin:26px 0 6px;color:#555;font-size:13px;">- or -</div>
    <p>No Telegram? If you subscribed on the website, sign in with your subscription email instead:</p>
    <form method="post" action="/api/email-login" style="margin-top:10px;">
      <input type="email" name="email" required placeholder="you@example.com"
             style="width:100%;box-sizing:border-box;padding:12px;border-radius:8px;border:1px solid #1c232e;background:#000;color:#fff;font-size:15px;">
      <button type="submit" style="margin-top:10px;width:100%;padding:12px;border:0;border-radius:8px;background:#30857a;color:#fff;font-size:15px;font-weight:600;cursor:pointer;">Email me a sign-in link</button>
    </form>
  </div>
  <div class="foot">More from <a href="https://x.com/spybef0rey0ubuy">@spybef0rey0ubuy</a></div>
</div></body></html>
"""

APP_PAGE = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SPY BEFORE YOU BUY - GEX Heatmap</title>
<link rel="manifest" href="/manifest.webmanifest">
<meta name="theme-color" content="#000000">
<meta name="mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-status-bar-style" content="black">
<meta name="apple-mobile-web-app-title" content="GEX Heatmap">
<link rel="apple-touch-icon" href="/icons/apple-touch-icon.png">
<link rel="apple-touch-startup-image" media="screen and (device-width: 440px) and (device-height: 956px) and (-webkit-device-pixel-ratio: 3) and (orientation: portrait)" href="/splash/splash-1320x2868.png">
<link rel="apple-touch-startup-image" media="screen and (device-width: 430px) and (device-height: 932px) and (-webkit-device-pixel-ratio: 3) and (orientation: portrait)" href="/splash/splash-1290x2796.png">
<link rel="apple-touch-startup-image" media="screen and (device-width: 428px) and (device-height: 926px) and (-webkit-device-pixel-ratio: 3) and (orientation: portrait)" href="/splash/splash-1284x2778.png">
<link rel="apple-touch-startup-image" media="screen and (device-width: 393px) and (device-height: 852px) and (-webkit-device-pixel-ratio: 3) and (orientation: portrait)" href="/splash/splash-1179x2556.png">
<link rel="apple-touch-startup-image" media="screen and (device-width: 390px) and (device-height: 844px) and (-webkit-device-pixel-ratio: 3) and (orientation: portrait)" href="/splash/splash-1170x2532.png">
<link rel="apple-touch-startup-image" media="screen and (device-width: 375px) and (device-height: 812px) and (-webkit-device-pixel-ratio: 3) and (orientation: portrait)" href="/splash/splash-1125x2436.png">
<link rel="apple-touch-startup-image" media="screen and (device-width: 414px) and (device-height: 896px) and (-webkit-device-pixel-ratio: 3) and (orientation: portrait)" href="/splash/splash-1242x2688.png">
<link rel="apple-touch-startup-image" media="screen and (device-width: 414px) and (device-height: 896px) and (-webkit-device-pixel-ratio: 2) and (orientation: portrait)" href="/splash/splash-828x1792.png">
<link rel="apple-touch-startup-image" media="screen and (device-width: 414px) and (device-height: 736px) and (-webkit-device-pixel-ratio: 3) and (orientation: portrait)" href="/splash/splash-1242x2208.png">
<link rel="apple-touch-startup-image" media="screen and (device-width: 375px) and (device-height: 667px) and (-webkit-device-pixel-ratio: 2) and (orientation: portrait)" href="/splash/splash-750x1334.png">
<link rel="apple-touch-startup-image" media="screen and (device-width: 320px) and (device-height: 568px) and (-webkit-device-pixel-ratio: 2) and (orientation: portrait)" href="/splash/splash-640x1136.png">
<link rel="apple-touch-startup-image" media="screen and (device-width: 1024px) and (device-height: 1366px) and (-webkit-device-pixel-ratio: 2) and (orientation: portrait)" href="/splash/splash-2048x2732.png">
<link rel="apple-touch-startup-image" media="screen and (device-width: 834px) and (device-height: 1194px) and (-webkit-device-pixel-ratio: 2) and (orientation: portrait)" href="/splash/splash-1668x2388.png">
<link rel="apple-touch-startup-image" media="screen and (device-width: 820px) and (device-height: 1180px) and (-webkit-device-pixel-ratio: 2) and (orientation: portrait)" href="/splash/splash-1640x2360.png">
<link rel="apple-touch-startup-image" media="screen and (device-width: 768px) and (device-height: 1024px) and (-webkit-device-pixel-ratio: 2) and (orientation: portrait)" href="/splash/splash-1536x2048.png">
<link rel="icon" type="image/png" sizes="192x192" href="/icons/icon-192.png">
<script>if('serviceWorker' in navigator){window.addEventListener('load',function(){navigator.serviceWorker.register('/sw.js').catch(function(){})})}</script>
<style>
  * { box-sizing: border-box; }
  body { background:#000; color:#fff; font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif; margin:0; padding:24px 16px 48px; overflow-x:hidden; }
  .wrap { max-width:920px; margin:0 auto; text-align:center; }
  h1 { font-size:clamp(28px,6vw,52px); font-weight:800; letter-spacing:2px; margin:24px 0 4px; }
  .tag { color:#30857a; letter-spacing:6px; font-size:12px; font-weight:600; margin-bottom:28px; }
  .who { color:#888; font-size:13px; margin-bottom:16px; }
  .who a { color:#30857a; text-decoration:none; }
  form { display:flex; gap:10px; justify-content:center; margin-bottom:10px; flex-wrap:wrap; }
  input { background:#111; border:1px solid #333; color:#fff; font-size:18px; padding:12px 16px; border-radius:10px; width:200px; text-transform:uppercase; text-align:center; }
  input:focus { outline:none; border-color:#30857a; }
  button { background:#30857a; color:#fff; border:none; font-size:16px; font-weight:700; padding:12px 28px; border-radius:10px; cursor:pointer; }
  button:disabled { opacity:.5; cursor:wait; }
  #err { color:#f87171; margin:16px 0; display:none; }
  #result { display:none; margin-top:8px; }
  #verdict { display:none; width:100vw; margin-left:calc(50% - 50vw); text-align:center; padding:14px 16px; font-size:19px; font-weight:700; border-top:1px solid; border-bottom:1px solid; }
  #verdict small { display:block; font-weight:400; font-size:13px; color:#aaa; margin-top:4px; }
  #verdict.bearish { background:rgba(239,68,68,.12); border-color:rgba(239,68,68,.5); }
  #verdict.bearish .lv { color:#f87171; }
  #verdict.bullish { background:rgba(34,197,94,.12); border-color:rgba(34,197,94,.5); }
  #verdict.bullish .lv { color:#4ade80; }
  #verdict.neutral { background:rgba(148,163,184,.10); border-color:rgba(148,163,184,.4); }
  #verdict.neutral .lv { color:#cbd5e1; }
  .bleed { width:100vw; margin-left:calc(50% - 50vw); }
  .bleed img { width:100%; display:block; border-top:1px solid #222; border-bottom:1px solid #222; }
  @media (min-width:1400px){ .bleed img { width:88%; margin-left:auto; margin-right:auto; } }
  #tiles { display:none; grid-template-columns:repeat(3,1fr); gap:8px; margin:0 auto 18px; max-width:1100px; padding:0 16px; }
  .tile { background:#0b0e13; border:1px solid #1c232e; border-radius:10px; padding:10px 6px; }
  .tile .k { font-size:10px; letter-spacing:2px; color:#777; }
  .tile .k.long { font-size:8.5px; letter-spacing:1px; white-space:nowrap; }
  .tile .v { font-size:17px; font-weight:700; margin-top:4px; }
  .tile .v.r { color:#f87171; } .tile .v.g { color:#4ade80; } .tile .v.y { color:#facc15; }
  @media (max-width:700px){ #tiles{ grid-template-columns:repeat(3,1fr); } }
  #steps { display:none; max-width:1100px; margin:26px auto 0; padding:0 16px; grid-template-columns:repeat(3,1fr); gap:14px; text-align:left; }
  @media (max-width:700px){ #steps{ grid-template-columns:1fr; } }
  .step { background:#0b0e13; border:1px solid #1c232e; border-radius:14px; padding:20px; }
  .step.hot { border-color:rgba(250,204,21,.55); }
  .step .num { display:inline-flex; width:34px; height:34px; border-radius:50%; background:#30857a; color:#fff; font-weight:800; align-items:center; justify-content:center; margin-bottom:12px; }
  .step.hot .num { background:#facc15; color:#000; }
  .step h4 { font-size:14px; letter-spacing:1px; margin:0 0 10px; }
  .step p { font-size:14px; line-height:1.7; color:#bbb; margin:0; }
  .step p b { color:#fff; }
  .step p b.r { color:#f87171; } .step p b.g { color:#4ade80; } .step p b.y { color:#facc15; }
  .step ul { list-style:none; margin:10px 0 0; padding:0; }
  .step li { position:relative; font-size:14px; line-height:1.55; color:#bbb; padding:5px 0 5px 20px; }
  .step li:before { content:"-"; position:absolute; left:4px; top:5px; color:#30857a; font-weight:800; font-size:15px; }
  .step li b { color:#fff; }
  .step li b.r { color:#f87171; } .step li b.g { color:#4ade80; } .step li b.y { color:#facc15; }
  .play { display:none; background:linear-gradient(180deg,#10151c,#0b0e13); border:1px solid #facc15; border-radius:16px; padding:26px 28px; margin:26px auto 0; max-width:1100px; text-align:left; }
  .play .kicker { color:#facc15; font-size:12px; font-weight:800; letter-spacing:3px; margin-bottom:10px; }
  .play .big { font-size:30px; font-weight:800; margin-bottom:10px; }
  .play .big .put { color:#f87171; } .play .big .call { color:#4ade80; }
  .play p { color:#ccc; font-size:15px; line-height:1.6; margin:0; }
  .play p b { color:#fff; }
  .play .why { margin-top:12px; padding-top:12px; border-top:1px solid #222; color:#999; font-size:14px; }
  .play .facts { color:#999; font-size:14px; line-height:1.5; margin:4px 0 12px; }
  .play ul.pbul { list-style:none; margin:0; padding:0; }
  .play ul.pbul li { position:relative; color:#ccc; font-size:15px; line-height:1.6; padding:5px 0 5px 20px; }
  .play ul.pbul li:before { content:"-"; position:absolute; left:4px; top:5px; color:#facc15; font-weight:800; }
  .fine { color:#999; font-size:13px; line-height:1.6; margin:26px auto 0; max-width:1100px; text-align:center; padding:16px 16px 0; border-top:1px solid #1c232e; }
  .foot { color:#555; font-size:12px; margin-top:36px; }
  .foot a { color:#30857a; text-decoration:none; }
</style></head><body><div class="wrap">
  <h1>SPY BEFORE YOU BUY</h1>
  <div class="tag">WAIT. CONFIRM. EXECUTE.</div>
  <div class="who">Logged in as <b>__NAME__</b> &middot; <a href="/api/logout">log out</a></div>
  <div id="installTip" style="display:none;background:#0b0e13;border:1px solid #30857a;border-radius:10px;padding:10px 14px;margin:0 auto 16px;max-width:520px;font-size:13px;color:#bbb;text-align:left;">
    Get the app version - <b style="color:#fff">add this page to your home screen</b> and it opens full-screen with its own icon, no app store needed. <span id="installHow"></span>
    <div id="iosSteps" style="display:none;margin-top:8px;line-height:1.55;">
      Opened this from Telegram? Tap the compass button below - <b style="color:#fff">Open in Safari</b> - first. Add to Home Screen only appears in Safari.<br>
      1. Tap the <b style="color:#fff">Share</b> icon at the bottom of Safari.<br>
      2. Tap <b style="color:#fff">Add to Home Screen</b>.<br>
      3. Tap <b style="color:#fff">Add</b> - done, it opens like an app.
    </div>
    <button id="installBtn" type="button" style="display:none;background:#30857a;color:#fff;border:0;border-radius:8px;padding:7px 14px;font-size:13px;font-weight:700;cursor:pointer;margin-top:8px;">Install app</button>
    <a href="#" id="installX" style="color:#30857a;text-decoration:none;float:right;">dismiss</a>
  </div>
  <script>
    (function(){
      var standalone = window.matchMedia('(display-mode: standalone)').matches || window.navigator.standalone;
      if (standalone || localStorage.getItem('sbybInstallDismissed')) return;
      var ios = /iphone|ipad|ipod/i.test(navigator.userAgent);
      var how = document.getElementById('installHow');
      if (ios) {
        document.getElementById('iosSteps').style.display = 'block';
      } else {
        how.textContent = 'On Android: tap the browser menu, then Install app or Add to Home screen.';
      }
      var tip = document.getElementById('installTip');
      var btn = document.getElementById('installBtn');
      tip.style.display = 'block';
      document.getElementById('installX').addEventListener('click', function(e){ e.preventDefault(); localStorage.setItem('sbybInstallDismissed','1'); tip.style.display = 'none'; });
      var deferredPrompt = null;
      window.addEventListener('beforeinstallprompt', function(e){
        e.preventDefault();
        deferredPrompt = e;
        how.textContent = 'On Android: tap Install app - one tap, no menu hunting.';
        btn.style.display = 'inline-block';
        tip.style.display = 'block';
      });
      btn.addEventListener('click', function(){
        if (!deferredPrompt) return;
        deferredPrompt.prompt();
        deferredPrompt.userChoice.then(function(choice){
          deferredPrompt = null;
          btn.style.display = 'none';
          if (choice && choice.outcome === 'accepted') { tip.style.display = 'none'; }
        });
      });
      window.addEventListener('appinstalled', function(){ tip.style.display = 'none'; });
    })();
  </script>
  <h2 style="font-weight:600; font-size:20px; margin-bottom:6px;">GEX Heatmap</h2>
  <p style="color:#888; font-size:14px; margin-top:0;">Type any ticker. See where the gamma walls are.</p>
  <form id="f">
    <input id="t" placeholder="$AAPL" maxlength="8" autocomplete="off">
    <button id="b" type="submit">Generate</button>
  </form>
  <div id="err"></div>
  <div id="result">
    <div id="tiles"></div>
    <div id="verdict"></div>
    <div class="bleed"><img id="img" alt="GEX heatmap"></div>
    <div id="steps"></div>
    <div class="play" id="play"></div>
    <p class="fine" id="fine" style="display:none">Not financial advice. This tool is for educational purposes only - options trading involves substantial risk of loss. Always do your own research before making any trade.</p>
  </div>
  <div class="foot">Options data may be delayed (CBOE)<br>
  More from <a href="https://x.com/spybef0rey0ubuy">@spybef0rey0ubuy</a></div>
</div>
<script>
const f=document.getElementById('f'), t=document.getElementById('t'),
      b=document.getElementById('b'), err=document.getElementById('err'),
      res=document.getElementById('result'), img=document.getElementById('img'),
      v=document.getElementById('verdict'), tiles=document.getElementById('tiles'),
      steps=document.getElementById('steps'), fine=document.getElementById('fine'),
      play=document.getElementById('play');
function esc(s){ return String(s).replace(/[&<>"']/g, c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }
f.addEventListener('submit', async e=>{
  e.preventDefault();
  const ticker=t.value.trim().toUpperCase().replace(/^\\$/,'');
  if(!ticker) return;
  err.style.display='none'; res.style.display='none';
  b.disabled=true;
  const STEPS=['Fetching option chain...','Crunching gamma...','Loading heatmap...'];
  let si=0; b.textContent=STEPS[0];
  const stepTimer=setInterval(()=>{ si=(si+1)%STEPS.length; b.textContent=STEPS[si]; },1400);
  try{
    const r=await fetch('/api/go?ticker='+encodeURIComponent(ticker));
    const j=await r.json();
    if(!r.ok) throw new Error(j.detail||'Something went wrong');
    const ex=j.extras||{}, vd=ex.verdict||{};
    tiles.innerHTML=(ex.tiles||[]).map(tl=>'<div class="tile"><div class="k'+(tl.k.length>10?' long':'')+'">'+esc(tl.k)+'</div><div class="v '+esc(tl.c||'')+'">'+esc(tl.v)+'</div></div>').join('');
    tiles.style.display='grid';
    v.className=vd.lean==='BEARISH'?'bearish':vd.lean==='BULLISH'?'bullish':'neutral';
    v.innerHTML='<span class="lv">'+esc(vd.headline||'')+'</span> - '+esc(vd.clause||'');
    v.style.display='block';
    img.src='/i/'+encodeURIComponent(ticker)+'.png?ts='+Date.now();
    steps.innerHTML=(ex.cards||[]).map(c=>{
      const pts=(c.points||[]).map(p=>'<li>'+p+'</li>').join('');
      const body=pts?'<ul>'+pts+'</ul>':(c.html?'<p>'+c.html+'</p>':'');
      return '<div class="step'+(c.hot?' hot':'')+'"><div class="num">'+c.n+'</div><h4>'+esc(c.title)+'</h4>'+body+'</div>';
    }).join('');
    steps.style.display='grid';
    const pl=ex.play;
    if(pl){
      const ppts=(pl.points||[]).map(p=>'<li>'+p+'</li>').join('');
      play.innerHTML='<div class="kicker">MAP POINTS TO</div>'
        +'<div class="big"><span class="'+(pl.side==='puts'?'put':'call')+'">'+esc(pl.strike)+' '+esc(pl.side)+'</span> / '+esc(pl.expiry)+' expiry</div>'
        +'<div class="facts">'+esc(pl.facts||'')+'</div>'
        +'<ul class="pbul">'+ppts+'</ul>';
      play.style.display='block';
    } else { play.style.display='none'; }
    fine.style.display='block';
    res.style.display='block';
    res.scrollIntoView({behavior:'smooth', block:'nearest'});
  }catch(ex){ err.textContent=ex.message; err.style.display='block'; }
  clearInterval(stepTimer);
  b.disabled=false; b.textContent='Generate';
});
</script></body></html>
"""


def login_page() -> str:
    if PUBLIC_URL and BOT_TOKEN:
        widget = (
            f'<script async src="https://telegram.org/js/telegram-widget.js?22" '
            f'data-telegram-login="{BOT_USERNAME}" data-size="large" '
            f'data-auth-url="{PUBLIC_URL}/api/tg-auth" '
            f'data-request-access="write"></script>')
    else:
        widget = ('<p style="color:#f87171">Login not configured yet - '
                  'the site owner needs to set PUBLIC_URL and TELEGRAM_BOT_TOKEN.</p>')
    if DISCORD_CLIENT_ID:
        discord_btn = (
            '<div style="margin:26px 0 6px;color:#555;font-size:13px;">'
            '- or -</div>'
            '<p>In the Discord server? Sign in with Discord instead:</p>'
            '<a href="/auth/discord" style="display:block;margin-top:10px;'
            'padding:12px;border-radius:8px;background:#5865F2;color:#fff;'
            'font-size:15px;font-weight:600;text-decoration:none;">'
            'Sign in with Discord</a>')
    else:
        discord_btn = ""
    return LOGIN_PAGE.replace("__WIDGET__", widget).replace(
        "__DISCORD__", discord_btn)


# ---------- subscriber disclaimer gate ----------
# The link Justin DMs a new X subscriber is /agree/<invite-code>. The page
# shows the full terms; clicking agree logs (code, time, IP, user agent) in
# usage.db and redirects to the one-time Telegram invite https://t.me/+<code>.
DISC_PATH = os.path.join(APP_DIR, "disclaimer.md")
NO_STORE = {"Cache-Control": "no-store, no-cache, must-revalidate, private",
            "Pragma": "no-cache", "Expires": "0"}
CODE_RE = re.compile(r"^[A-Za-z0-9_-]{6,64}$")


def _md_to_html(md: str) -> str:
    import html as _html
    out, para, lst = [], [], None  # lst: current <li> buffer or None

    def flush_para():
        if para:
            out.append(f"<p>{_html.escape(' '.join(para))}</p>")
            para.clear()

    def flush_li():
        nonlocal lst
        if lst is not None:
            out.append(f"<li>{_html.escape(' '.join(lst))}</li>")
            lst = None

    in_list = False
    for raw in md.splitlines():
        line = raw.rstrip()
        s = line.strip()
        if s.startswith("## "):
            flush_para(); flush_li()
            if in_list: out.append("</ul>"); in_list = False
            out.append(f"<h2>{_html.escape(s[3:])}</h2>")
        elif s.startswith("# "):
            flush_para(); flush_li()
            if in_list: out.append("</ul>"); in_list = False
            out.append(f"<h1>{_html.escape(s[2:])}</h1>")
        elif s == "---":
            flush_para(); flush_li()
            if in_list: out.append("</ul>"); in_list = False
            out.append("<hr>")
        elif s.startswith("- "):
            flush_para(); flush_li()
            if not in_list: out.append("<ul>"); in_list = True
            lst = [s[2:]]
        elif not s:
            flush_para(); flush_li()
            if in_list: out.append("</ul>"); in_list = False
        elif line[:1] in (" ", "\t") and lst is not None:
            lst.append(s)
        elif s.startswith("**") and s.endswith("**"):
            flush_para(); flush_li()
            if in_list: out.append("</ul>"); in_list = False
            out.append(f"<p class='ver'>{_html.escape(s.strip('*'))}</p>")
        else:
            if in_list and lst is not None and line[:1] in (" ", "\t"):
                lst.append(s)
            else:
                flush_li()
                if in_list: out.append("</ul>"); in_list = False
                para.append(s)
    flush_para(); flush_li()
    if in_list: out.append("</ul>")
    return "\n".join(out)


AGREE_PAGE = """<!DOCTYPE html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Spy Before You Buy - Terms and Conditions</title>
<style>
body{background:#000;color:#e8ecf1;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;margin:0;padding:24px 16px 140px;}
.wrap{max-width:760px;margin:0 auto;}
.brand{color:#30857a;font-weight:800;letter-spacing:2px;font-size:13px;text-align:center;margin-bottom:4px;}
.tagline{color:#8b94a3;font-size:11px;letter-spacing:3px;text-align:center;margin-bottom:28px;}
h1{font-size:22px;line-height:1.3;}
h2{font-size:16px;margin-top:28px;color:#fff;}
p,li{font-size:14px;line-height:1.65;color:#c9d1d9;}
.ver{color:#8b94a3;font-size:12px;}
hr{border:none;border-top:1px solid #222;margin:24px 0;}
.bar{position:fixed;left:0;right:0;bottom:0;background:#0b0e13;border-top:1px solid #1c232e;padding:14px 16px;text-align:center;}
button{background:#30857a;color:#fff;border:none;border-radius:8px;font-size:16px;font-weight:700;padding:14px 22px;width:100%;max-width:760px;cursor:pointer;}
.nope{color:#8b94a3;font-size:12px;margin-top:10px;}
</style></head><body><div class="wrap">
<div class="brand">SPY BEFORE YOU BUY</div>
<div class="tagline">WAIT. CONFIRM. EXECUTE.</div>
__BODY__
</div>
<div class="bar">
<form method="post" action="/agree/__CODE__/accept">
<button type="submit">Yes, I fully understand and agree</button>
</form>
<div class="nope">If you do not agree, close this page and do not enter the channel.</div>
</div>
</body></html>
"""


@app.get("/agree/{code}", response_class=HTMLResponse)
def agree_page(code: str):
    if not CODE_RE.match(code):
        return HTMLResponse("Invalid link.", status_code=404)
    try:
        with open(DISC_PATH) as f:
            body = _md_to_html(f.read())
    except OSError:
        return HTMLResponse("Terms unavailable - contact the owner.", status_code=500)
    return HTMLResponse(AGREE_PAGE.replace("__BODY__", body).replace("__CODE__", code), headers=NO_STORE)


@app.post("/agree/{code}/accept")
def agree_accept(code: str, request: Request):
    if not CODE_RE.match(code):
        return JSONResponse({"detail": "bad link"}, status_code=404)
    ip = (request.headers.get("x-forwarded-for", "").split(",")[0].strip()
          or (request.client.host if request.client else ""))
    con = _db()
    try:
        con.execute("""CREATE TABLE IF NOT EXISTS agreements
                       (code TEXT, ts REAL, ip TEXT, ua TEXT)""")
        con.execute(
            "INSERT INTO agreements (code, ts, ip, ua) VALUES (?,?,?,?)",
            (code, time.time(), ip, request.headers.get("user-agent", "")[:300]))
        con.commit()
    finally:
        con.close()
    return RedirectResponse(f"https://t.me/+{code}", status_code=302, headers=NO_STORE)


# ---------- subscriber disclaimer gate (Discord) ----------
# Parallel to /agree above, for the Discord server: the link is
# /agree-discord/<discord-invite-code>. Same disclaimer page and logging;
# clicking agree records the code as "dc:<code>" in the same agreements
# table, then redirects to https://discord.gg/<code>. The page is derived
# from AGREE_PAGE by string replacement so styling stays identical - only
# the form action and the do-not-enter line differ.
AGREE_PAGE_DISCORD = AGREE_PAGE.replace(
    'action="/agree/__CODE__/accept"',
    'action="/agree-discord/__CODE__/accept"').replace(
    "If you do not agree, close this page and do not enter the channel.",
    "If you do not agree, close this page and do not enter the server.")


@app.get("/agree-discord/{code}", response_class=HTMLResponse)
def agree_discord_page(code: str):
    if not CODE_RE.match(code):
        return HTMLResponse("Invalid link.", status_code=404)
    try:
        with open(DISC_PATH) as f:
            body = _md_to_html(f.read())
    except OSError:
        return HTMLResponse("Terms unavailable - contact the owner.", status_code=500)
    return HTMLResponse(AGREE_PAGE_DISCORD.replace("__BODY__", body).replace("__CODE__", code), headers=NO_STORE)


@app.post("/agree-discord/{code}/accept")
def agree_discord_accept(code: str, request: Request):
    if not CODE_RE.match(code):
        return JSONResponse({"detail": "bad link"}, status_code=404)
    ip = (request.headers.get("x-forwarded-for", "").split(",")[0].strip()
          or (request.client.host if request.client else ""))
    con = _db()
    try:
        con.execute("""CREATE TABLE IF NOT EXISTS agreements
                       (code TEXT, ts REAL, ip TEXT, ua TEXT)""")
        con.execute(
            "INSERT INTO agreements (code, ts, ip, ua) VALUES (?,?,?,?)",
            ("dc:" + code, time.time(), ip, request.headers.get("user-agent", "")[:300]))
        con.commit()
    finally:
        con.close()
    return RedirectResponse(f"https://discord.gg/{code}", status_code=302, headers=NO_STORE)


# ---------- free Discord funnel tracking (Dec 31, 2026) ----------
# The website's free-join buttons point at /free-click?src=<page>
# instead of straight at the gate: the click is logged (timestamp +
# which button) and the visitor is bounced on to the disclaimer gate.
# Gate completions are already logged in the agreements table as
# "dc:<gate code>". GET /free-funnel (keyed) hands both series to the
# VM, which mirrors them into the member board's FREE FUNNEL section -
# the app DB wipes on redeploys, so the VM mirror is the durable copy.
FREE_GATE_CODE = "Ybz5mGVXpE"
_SRC_RE = re.compile(r"^[a-z0-9-]{1,20}$")


@app.get("/free-click")
def free_click(request: Request, src: str = "site"):
    if not _SRC_RE.match(src or ""):
        src = "site"
    con = _db()
    try:
        con.execute("""CREATE TABLE IF NOT EXISTS free_clicks
                       (ts REAL, src TEXT, ua TEXT)""")
        con.execute(
            "INSERT INTO free_clicks (ts, src, ua) VALUES (?,?,?)",
            (time.time(), src,
             request.headers.get("user-agent", "")[:300]))
        con.commit()
    finally:
        con.close()
    return RedirectResponse(f"/agree-discord/{FREE_GATE_CODE}",
                            status_code=302, headers=NO_STORE)


@app.get("/free-funnel")
def free_funnel(key: str = ""):
    """Keyed: the free-join funnel series - website button clicks and
    disclaimer-gate completions (timestamps), oldest first, last 90
    days. The VM mirrors these into the member board."""
    if not _key_ok(key):
        return JSONResponse({"detail": "not found"}, status_code=404)
    since = time.time() - 90 * 86400
    con = _db()
    try:
        con.execute("""CREATE TABLE IF NOT EXISTS free_clicks
                       (ts REAL, src TEXT, ua TEXT)""")
        con.execute("""CREATE TABLE IF NOT EXISTS agreements
                       (code TEXT, ts REAL, ip TEXT, ua TEXT)""")
        clicks = con.execute(
            "SELECT ts, src FROM free_clicks WHERE ts >= ? ORDER BY ts",
            (since,)).fetchall()
        agrees = con.execute(
            "SELECT ts FROM agreements WHERE code = ? AND ts >= ? "
            "ORDER BY ts", ("dc:" + FREE_GATE_CODE, since)).fetchall()
    finally:
        con.close()
    return {"clicks": [{"ts": t, "src": s} for t, s in clicks],
            "agrees": [t for (t,) in agrees]}


# ---------- subscriber Discord claim page ----------
# The paid member's personal claim link: /discord-claim/<code>, where
# <code> is the same personal code as their Telegram invite / agree
# link (it is in their welcome email). The page shows the same
# disclaimer as the other gates; agreeing AND entering the Discord
# username they joined the server with records a claim row. The VM
# role sync reads the claims (GET /discord/claims), checks the
# disclaimer hash, resolves the username to a Discord user ID, and
# links the account - the paid roles then land through the normal
# sync. No claim = no link = no paid roles. This replaces the !claim
# bot flow, which cannot run here: the bot token stays inside the
# registered connection and never reaches a file or an env var, so
# nothing on this stack can hold a gateway connection.
CLAIM_PAGE = AGREE_PAGE.replace(
    'action="/agree/__CODE__/accept"',
    'action="/discord-claim/__CODE__/accept"').replace(
    "If you do not agree, close this page and do not enter the channel.",
    "If you do not agree, close this page and do not enter the server.").replace(
    '<form method="post" action="/discord-claim/__CODE__/accept">',
    '<form method="post" action="/discord-claim/__CODE__/accept">'
    '<div style="max-width:760px;margin:0 auto 12px;text-align:left">'
    '<label for="du" style="display:block;font-size:14px;margin-bottom:6px">'
    "Your Discord username - the name you joined the server with</label>"
    '<input id="du" name="discord_username" required maxlength="40" '
    'autocomplete="off" style="width:100%;box-sizing:border-box;'
    'padding:12px;border-radius:8px;border:1px solid #1c232e;'
    'background:#0b0e13;color:#fff;font-size:16px"></div>').replace(
    "WAIT. CONFIRM. EXECUTE.</div>",
    "WAIT. CONFIRM. EXECUTE.</div>"
    '<p style="text-align:center">This page turns on your paid Discord '
    "channels. Read the terms, put your Discord username in the box at "
    "the bottom, and tap agree. Your channels switch on within about "
    "15 minutes.</p>").replace(
    '<form method="post" action="/discord-claim/__CODE__/accept">',
    '<div style="max-width:760px;margin:0 auto 16px;text-align:center">'
    '<p style="font-size:14px;color:#c9d1d9">Easiest way - no typing, '
    'no wrong usernames:</p>'
    '<form method="post" action="/discord-claim/__CODE__/oauth">'
    '<button type="submit" style="background:#5865F2;color:#fff;'
    'border:0;border-radius:8px;padding:13px 26px;font-size:16px;'
    'font-weight:700;cursor:pointer;width:100%">I agree - sign in '
    'with Discord</button></form>'
    '<p style="font-size:13px;color:#8b94a3">Discord tells us your '
    'exact username, so your channels switch on first try. '
    'Or type your username in the box below instead.</p></div>'
    '<form method="post" action="/discord-claim/__CODE__/accept">')

# X subscribers claim with Discord sign-in ONLY (Dec 31, 2026,
# Justin's order): an X handle and a Discord username are different
# names on different platforms, so a typed username can never prove
# the Discord account belongs to the X subscriber - the mismatch
# guessing is what kept mis-linking X members. The X claim page
# therefore carries ONLY the "I agree - sign in with Discord"
# button (the OAuth form replaces the agree bar outright - there
# is no username box and no /accept form on the page at all), and
# the typed /accept route refuses X codes outright (see
# discord_claim_accept). Website subscribers keep both routes.
CLAIM_PAGE_X = AGREE_PAGE.replace(
    '<form method="post" action="/agree/__CODE__/accept">\n'
    '<button type="submit">Yes, I fully understand and '
    'agree</button>\n</form>',
    '<form method="post" action="/discord-claim/__CODE__/oauth">\n'
    '<button type="submit" style="background:#5865F2">I agree - '
    'sign in with Discord</button>\n</form>').replace(
    "If you do not agree, close this page and do not enter the channel.",
    "If you do not agree, close this page and do not enter the server.").replace(
    "WAIT. CONFIRM. EXECUTE.</div>",
    "WAIT. CONFIRM. EXECUTE.</div>"
    '<p style="text-align:center">This page turns on your paid '
    "Discord channels. Read the terms, then tap the Discord "
    "sign-in button at the bottom. Sign-in is required for X "
    "subscribers - Discord itself confirms the account is yours, "
    "so your channels switch on first try, within about "
    "15 minutes.</p>")

CLAIM_SIGNIN_REQUIRED_PAGE = """<!DOCTYPE html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Spy Before You Buy - Sign in with Discord</title>
<style>
body{background:#000;color:#e8ecf1;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;margin:0;padding:24px 16px;}
.wrap{max-width:760px;margin:0 auto;}
.brand{color:#30857a;font-weight:800;letter-spacing:2px;font-size:13px;text-align:center;margin-bottom:4px;}
.tagline{color:#8b94a3;font-size:11px;letter-spacing:3px;text-align:center;margin-bottom:28px;}
p,li{font-size:14px;line-height:1.65;color:#c9d1d9;}
a{color:#30857a;}
</style></head><body><div class="wrap">
<div class="brand">SPY BEFORE YOU BUY</div>
<div class="tagline">WAIT. CONFIRM. EXECUTE.</div>
<h1>Sign in with Discord to claim</h1>
<p>X subscribers claim with the Discord sign-in button only -
typing a username is not accepted, because a typed name cannot
prove the Discord account is yours. Nothing was recorded from
that attempt.</p>
<p><a href="/discord-claim/__CODE__">Go back to your claim page</a>
and tap "I agree - sign in with Discord".</p>
</div></body></html>
"""

CLAIM_DONE_PAGE = """<!DOCTYPE html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Spy Before You Buy - Claim received</title>
<style>
body{background:#000;color:#e8ecf1;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;margin:0;padding:24px 16px;}
.wrap{max-width:760px;margin:0 auto;}
.brand{color:#30857a;font-weight:800;letter-spacing:2px;font-size:13px;text-align:center;margin-bottom:4px;}
.tagline{color:#8b94a3;font-size:11px;letter-spacing:3px;text-align:center;margin-bottom:28px;}
p,li{font-size:14px;line-height:1.65;color:#c9d1d9;}
a{color:#30857a;}
</style></head><body><div class="wrap">
<div class="brand">SPY BEFORE YOU BUY</div>
<div class="tagline">WAIT. CONFIRM. EXECUTE.</div>
<h1>Done - claim received</h1>
<p>Your paid Discord channels will switch on within about 15 minutes.</p>
<p>Not in the server yet? Join first:
<a href="/agree-discord/Ybz5mGVXpE">tap here, agree to the terms, and you are in</a> -
your channels open once you are in and the claim runs.</p>
<p>Wrong username? Open your claim link again and submit it with the
right one - the newest one is the one that counts.</p>
<p>If your channels are not open after an hour, reply to your welcome
email and I will sort it out.</p>
</div></body></html>
"""

USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{2,40}$")


def _lookup_invite_code(code):
    """The site_subs row whose personal invite link carries this
    code, or None. The code is the member's proof of subscription,
    same as at the /agree gate."""
    con = _subs_db()
    try:
        rows = con.execute(
            "SELECT email, plan, status, invite_link FROM site_subs"
        ).fetchall()
    finally:
        con.close()
    for email, plan, status, invite in rows:
        c = (invite or "").split("https://t.me/+", 1)[-1]
        if c and c == code:
            return {"email": email, "plan": plan, "status": status}
    # X subscribers are not in site_subs: their mirror rows carry the
    # same personal code (site_sync pushes it from the roster). An
    # active X row resolves to the synthetic identity "x:<handle>",
    # which the Discord role sync maps to the X Subscriber role.
    try:
        con = _db()
        try:
            row = con.execute(
                "SELECT handle, status FROM x_subs WHERE code=?",
                (code,)).fetchone()
        finally:
            con.close()
    except Exception:
        row = None
    if row and (row[1] or "") == "active":
        return {"email": "x:" + row[0].strip().lower(),
                "plan": "X", "status": "active"}
    return None


def _subs_tables_empty():
    """True only when BOTH subscriber tables are completely empty -
    the signature of a fresh boot on a wiped database. Any error
    reads as not-empty, so a lookup never waits on a broken DB."""
    try:
        con = _subs_db()
        try:
            n = con.execute(
                "SELECT COUNT(*) FROM site_subs").fetchone()[0]
            if n:
                return False
            try:
                m = con.execute(
                    "SELECT COUNT(*) FROM x_subs").fetchone()[0]
            except Exception:
                m = 0
            return m == 0
        finally:
            con.close()
    except Exception:
        return False


def _sub_by_invite_code(code):
    """Resolve a personal claim/agree code to its subscriber, or
    None. Post-redeploy guard (Dec 31, 2026): the local database
    wipes on every deploy and the boot self-heal rebuilds it from
    Stripe, but that takes seconds - a member opening their link
    inside that window used to get a 404 on a perfectly good link.
    When both subscriber tables are still completely empty and the
    heal has not finished, wait for it (bounded) and look again.
    A code that matches nobody after the heal is a plain None,
    exactly as before."""
    res = _lookup_invite_code(code)
    if (res is not None or _HEAL_DONE.is_set()
            or not STRIPE_SECRET_KEY or SBYB_TEST_MODE):
        return res
    if _subs_tables_empty():
        _HEAL_DONE.wait(timeout=25)
        res = _lookup_invite_code(code)
    return res


@app.get("/discord-claim/{code}", response_class=HTMLResponse)
def discord_claim_page(code: str):
    sub = _sub_by_invite_code(code) if CODE_RE.match(code) else None
    if not sub:
        return HTMLResponse("Invalid link.", status_code=404)
    if _claim_lock(code):
        return HTMLResponse(CLAIM_LOCKED_PAGE, headers=NO_STORE)
    try:
        with open(DISC_PATH) as f:
            body = _md_to_html(f.read())
    except OSError:
        return HTMLResponse("Terms unavailable - contact the owner.", status_code=500)
    # X subscribers get the sign-in-only page (no username box, no
    # typed form); website subscribers get the full page as before.
    page = CLAIM_PAGE_X if (sub.get("email") or "").startswith("x:") \
        else CLAIM_PAGE
    return HTMLResponse(page.replace("__BODY__", body).replace("__CODE__", code), headers=NO_STORE)


@app.post("/discord-claim/{code}/accept", response_class=HTMLResponse)
async def discord_claim_accept(code: str, request: Request):
    sub = _sub_by_invite_code(code) if CODE_RE.match(code) else None
    if not sub:
        return HTMLResponse("Invalid link.", status_code=404)
    if _claim_lock(code):
        # Already claimed and linked: a typed re-claim from anyone
        # (including a second person holding a shared link) is
        # refused - nothing is recorded.
        return HTMLResponse(CLAIM_LOCKED_PAGE, headers=NO_STORE)
    if (sub.get("email") or "").startswith("x:"):
        # X subscribers: sign-in only (Dec 31, 2026). A typed claim
        # for an X code is refused and NOTHING is recorded - the
        # member claims via the Discord sign-in button instead.
        return HTMLResponse(
            CLAIM_SIGNIN_REQUIRED_PAGE.replace("__CODE__", code),
            headers=NO_STORE)
    # Parse the urlencoded body by hand: request.form() needs the
    # python-multipart package, which this app does not ship.
    raw = (await request.body()).decode("utf-8", "replace")
    form = urllib.parse.parse_qs(raw)
    uname = (form.get("discord_username") or [""])[0].strip()
    if not USERNAME_RE.match(uname):
        return HTMLResponse(
            "That Discord username does not look right - go back and "
            "check it. It is the name on your Discord profile, not "
            "your email.", status_code=400)
    try:
        with open(DISC_PATH) as f:
            disc_text = f.read()
    except OSError:
        return HTMLResponse("Terms unavailable - contact the owner.", status_code=500)
    d_hash = hashlib.sha256(disc_text.encode("utf-8")).hexdigest()
    ip = (request.headers.get("x-forwarded-for", "").split(",")[0].strip()
          or (request.client.host if request.client else ""))
    con = _db()
    try:
        _ensure_claims_table(con)
        con.execute(
            "INSERT INTO discord_claims (code, email, discord_username,"
            " disc_hash, ts, ip) VALUES (?,?,?,?,?,?)",
            (code, sub["email"], uname, d_hash, time.time(), ip))
        con.commit()
    finally:
        con.close()
    return HTMLResponse(CLAIM_DONE_PAGE, headers=NO_STORE)


def _ensure_claims_table(con):
    con.execute("""CREATE TABLE IF NOT EXISTS discord_claims
                   (code TEXT, email TEXT, discord_username TEXT,
                    disc_hash TEXT, ts REAL, ip TEXT)""")
    cols = [r[1] for r in con.execute("PRAGMA table_info(discord_claims)")]
    if "discord_id" not in cols:
        con.execute("ALTER TABLE discord_claims ADD COLUMN discord_id TEXT")


# ---------- claim lock (Dec 31, 2026, Justin's order) ----------
# A personal claim link LOCKS once it has done its job: when the VM
# role sync has processed a claim for a code (the member's Discord
# account is linked and roles granted), it pushes the lock here via
# the keyed POST /discord/claims/lock below, and from then on this
# app refuses every new claim for that code - the page, the typed
# accept and the Discord sign-in path all stop at CLAIM_LOCKED_PAGE,
# and an OAuth finish for a DIFFERENT Discord ID is denied. A claim
# that is merely recorded here is NOT a lock: a typed claim whose
# username matched nobody stays pending in the bridge, no lock is
# pushed, and the member can reopen the same link and fix it (that
# retry path is load-bearing - several members needed it on Dec 30).
# The lock lives in this app's DB, which wipes on redeploy; the
# bridge's own link store on the VM is the durable half and ignores
# re-claims for already-linked codes even if this lock is gone, and
# it re-pushes the lock the next time it sees the claim. Staff
# reset: keyed POST /discord/claims/unlock plus the bridge unlink
# (see discord-bot README, "Claim-link lock and staff reset").
CLAIM_LOCKED_PAGE = """<!DOCTYPE html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Spy Before You Buy - Link already used</title>
<style>
body{background:#000;color:#e8ecf1;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;margin:0;padding:24px 16px;}
.wrap{max-width:760px;margin:0 auto;}
.brand{color:#30857a;font-weight:800;letter-spacing:2px;font-size:13px;text-align:center;margin-bottom:4px;}
.tagline{color:#8b94a3;font-size:11px;letter-spacing:3px;text-align:center;margin-bottom:28px;}
p,li{font-size:14px;line-height:1.65;color:#c9d1d9;}
a{color:#30857a;}
</style></head><body><div class="wrap">
<div class="brand">SPY BEFORE YOU BUY</div>
<div class="tagline">WAIT. CONFIRM. EXECUTE.</div>
<h1>This link has already been used</h1>
<p>Your paid Discord access has already been claimed with this link,
so it cannot be used to claim again - that keeps your access yours.</p>
<p>If you just claimed, you are all set: your channels switch on
within about 15 minutes of claiming.</p>
<p>Already claimed? If the server is not in your Discord yet, join
it here:</p>
<p style="text-align:center;margin:18px 0">
<a href="https://gex.spybeforeyoubuytrading.com/agree-discord/Ybz5mGVXpE"
style="display:inline-block;background:#5865F2;color:#fff;border:0;
border-radius:8px;padding:13px 26px;font-size:16px;font-weight:700;
text-decoration:none">Join the Discord server</a></p>
<p>If you did not claim this link, or you have changed Discord
accounts and need to claim again, reply to your welcome email and
I will sort it out.</p>
</div></body></html>
"""


def _ensure_claim_locks_table(con):
    con.execute("""CREATE TABLE IF NOT EXISTS discord_claim_locks
                   (code TEXT PRIMARY KEY, email TEXT,
                    discord_id TEXT, discord_username TEXT,
                    locked_ts REAL)""")


def _claim_lock(code):
    """The lock row for a claim code, or None. A lock exists only
    for codes the bridge has successfully linked - never for a
    claim that is still pending."""
    con = _db()
    try:
        _ensure_claim_locks_table(con)
        row = con.execute(
            "SELECT code, email, discord_id, discord_username, "
            "locked_ts FROM discord_claim_locks WHERE code=?",
            (code,)).fetchone()
    finally:
        con.close()
    if row is None:
        return None
    return {"code": row[0], "email": row[1], "discord_id": row[2],
            "discord_username": row[3], "locked_ts": row[4]}


@app.post("/discord-claim/{code}/oauth")
def discord_claim_oauth(code: str):
    """Agree + sign in with Discord instead of typing a username.

    The agreement is bound into a signed OAuth state token (claim
    code + current disclaimer hash, 10-minute life) carried in the
    same sbyb_dc_state cookie the login flow uses; the shared
    /auth/discord/callback recognises the token and records the
    claim with the member's exact Discord ID, so no username ever
    has to be typed or matched."""
    sub = _sub_by_invite_code(code) if CODE_RE.match(code) else None
    if not sub:
        return HTMLResponse("Invalid link.", status_code=404)
    if _claim_lock(code):
        return HTMLResponse(CLAIM_LOCKED_PAGE, headers=NO_STORE)
    if not (DISCORD_CLIENT_ID and DISCORD_CLIENT_SECRET and PUBLIC_URL):
        if (sub.get("email") or "").startswith("x:"):
            # No typed fallback exists for X codes - never point an
            # X subscriber at a route that would refuse them.
            return HTMLResponse(
                "Discord sign-in is not switched on yet - reply to "
                "your welcome message and I will sort it out.",
                status_code=503)
        return HTMLResponse(
            "Discord sign-in is not switched on yet - go back and "
            "type your username instead.", status_code=503)
    try:
        with open(DISC_PATH) as f:
            disc_text = f.read()
    except OSError:
        return HTMLResponse("Terms unavailable - contact the owner.",
                            status_code=500)
    d_hash = hashlib.sha256(disc_text.encode("utf-8")).hexdigest()
    state = signer.dumps({"claim": code, "h": d_hash,
                          "exp": time.time() + 600})
    q = urllib.parse.urlencode({
        "client_id": DISCORD_CLIENT_ID,
        "redirect_uri": f"{PUBLIC_URL}/auth/discord/callback",
        "response_type": "code",
        "scope": "identify",
        "state": state,
    })
    resp = RedirectResponse(
        f"https://discord.com/oauth2/authorize?{q}", status_code=302)
    resp.set_cookie("sbyb_dc_state", state, httponly=True,
                    samesite="lax", max_age=600,
                    secure=PUBLIC_URL.startswith("https://"))
    return resp


@app.get("/discord/claims")
def discord_claims_list(key: str = ""):
    """Keyed: every Discord claim on file, oldest first. The VM role
    sync bridges these into account links and remembers which ones
    (by code + ts) it has already processed."""
    if not _key_ok(key):
        return JSONResponse({"detail": "not found"}, status_code=404)
    con = _db()
    try:
        _ensure_claims_table(con)
        rows = con.execute(
            "SELECT code, email, discord_username, disc_hash, ts, "
            "discord_id FROM discord_claims ORDER BY ts").fetchall()
    finally:
        con.close()
    return {"claims": [
        {"code": c, "email": e, "discord_username": u,
         "disc_hash": h, "ts": t, "discord_id": d or ""}
        for c, e, u, h, t, d in rows]}


@app.post("/discord/claims/lock")
def discord_claims_lock(payload: dict, key: str = ""):
    """Keyed: the VM role sync reports a claim as PROCESSED - the
    member's Discord account is now linked - and the code locks.
    First lock wins: a lock naming a different Discord ID than the
    one on file is reported as a conflict and never overwrites.
    Same key guard as /discord/claims."""
    if not _key_ok(key):
        return JSONResponse({"detail": "not found"}, status_code=404)
    code = str(payload.get("code") or "")
    discord_id = str(payload.get("discord_id") or "")
    if not code or not discord_id:
        return JSONResponse(
            {"detail": "code and discord_id required"},
            status_code=400)
    existing = _claim_lock(code)
    if existing and str(existing.get("discord_id") or "") != discord_id:
        return {"locked": True, "conflict": True,
                "discord_id": existing.get("discord_id")}
    con = _db()
    try:
        _ensure_claim_locks_table(con)
        con.execute(
            "INSERT INTO discord_claim_locks (code, email, "
            "discord_id, discord_username, locked_ts) VALUES "
            "(?,?,?,?,?) ON CONFLICT(code) DO UPDATE SET "
            "email=excluded.email, discord_id=excluded.discord_id, "
            "discord_username=excluded.discord_username, "
            "locked_ts=excluded.locked_ts",
            (code, str(payload.get("email") or ""), discord_id,
             str(payload.get("discord_username") or ""), time.time()))
        con.commit()
    finally:
        con.close()
    return {"locked": True, "conflict": False,
            "discord_id": discord_id}


@app.post("/discord/claims/unlock")
def discord_claims_unlock(payload: dict, key: str = ""):
    """Keyed staff reset: drop a code's claim lock so the member can
    claim again (wrong Discord account linked, member changed
    accounts). Pair this with the bridge-side unlink - the VM link
    store is the durable half of the lock, so unlocking here alone
    does not re-open the link. Same key guard as /discord/claims."""
    if not _key_ok(key):
        return JSONResponse({"detail": "not found"}, status_code=404)
    code = str(payload.get("code") or "")
    if not code:
        return JSONResponse({"detail": "code required"},
                            status_code=400)
    con = _db()
    try:
        _ensure_claim_locks_table(con)
        cur = con.execute(
            "DELETE FROM discord_claim_locks WHERE code=?", (code,))
        con.commit()
        removed = cur.rowcount > 0
    finally:
        con.close()
    return {"locked": False, "removed": removed}


# ---------- routes ----------
# ---------- installable app (PWA): manifest, service worker, icons ------
# Public on purpose: browsers fetch these before login and they carry no
# member data. The service worker never caches pages or API responses -
# only the icons - so login and membership checks always hit the network.
MANIFEST = {
    "name": "SPY BEFORE YOU BUY - GEX Heatmap",
    "short_name": "GEX Heatmap",
    "description": ("Members-only GEX heatmap tool - see where the gamma "
                    "walls are on any ticker."),
    "start_url": "/",
    "scope": "/",
    "display": "standalone",
    "background_color": "#000000",
    "theme_color": "#000000",
    "icons": [
        # Plain icon paths, deliberately - and this manifest stays
        # in its pre-Nov-2 shape on Justin's order ('leave the GEX
        # app as-is'). Two Nov 2 experiments were reverted the same
        # night: handle_links 'not-preferred' (link rule) and the
        # ?v=2 versioned icon srcs, the latter re-minted into an
        # installed app that would no longer open. Do not change
        # this manifest casually again.
        {"src": "/icons/icon-192.png", "sizes": "192x192",
         "type": "image/png", "purpose": "any"},
        {"src": "/icons/icon-512.png", "sizes": "512x512",
         "type": "image/png", "purpose": "any"},
        {"src": "/icons/icon-maskable-512.png", "sizes": "512x512",
         "type": "image/png", "purpose": "maskable"},
    ],
}

SW_JS = """// Installable-app service worker. Network for everything except the
// icons, which are cache-first. Pages, logins and heatmaps are never
// cached, so membership checks stay live.
var CACHE = 'sbyb-icons-v4';
var ICONS = ['/icons/icon-192.png', '/icons/icon-512.png',
             '/icons/icon-maskable-512.png', '/icons/apple-touch-icon.png',
             '/icons/sbyb-icon-192.png', '/icons/sbyb-icon-512.png',
             '/icons/sbyb-icon-maskable-512.png',
             '/icons/sbyb-apple-touch-icon.png'];
self.addEventListener('install', function(e) {
  e.waitUntil(caches.open(CACHE).then(function(c) {
    return c.addAll(ICONS);
  }).then(function() { return self.skipWaiting(); }));
});
self.addEventListener('activate', function(e) {
  e.waitUntil(self.clients.claim());
});
self.addEventListener('fetch', function(e) {
  var url = new URL(e.request.url);
  if (url.pathname.indexOf('/icons/') === 0) {
    e.respondWith(caches.match(e.request).then(function(r) {
      return r || fetch(e.request);
    }));
  }
});
"""


@app.get("/manifest.webmanifest")
def manifest():
    return JSONResponse(MANIFEST, media_type="application/manifest+json")


@app.get("/sw.js")
def service_worker():
    return HTMLResponse(SW_JS, media_type="application/javascript")


@app.get("/icons/{name}")
def icon(name: str):
    safe = {"icon-192.png", "icon-512.png", "icon-maskable-512.png",
            "apple-touch-icon.png", "sbyb-icon-192.png",
            "sbyb-icon-512.png", "sbyb-icon-maskable-512.png",
            "sbyb-apple-touch-icon.png"}
    if name not in safe:
        return JSONResponse({"error": "not found"}, status_code=404)
    return FileResponse(os.path.join(APP_DIR, "static", "icons", name),
                        media_type="image/png")


@app.get("/splash/{name}")
def splash(name: str):
    if not re.fullmatch(r"splash-\d+x\d+\.png", name):
        return JSONResponse({"error": "not found"}, status_code=404)
    fp = os.path.join(APP_DIR, "static", "splash", name)
    if not os.path.isfile(fp):
        return JSONResponse({"error": "not found"}, status_code=404)
    return FileResponse(fp, media_type="image/png")


@app.get("/", response_class=HTMLResponse)
def index(request: Request):
    u = session_user(request)
    if not u:
        return login_page()
    if u.get("via") == "email":
        name = u.get("email", "member")
    else:
        name = "@" + u["username"] if u.get("username") else u.get("first_name", "member")
    return APP_PAGE.replace("__NAME__", name)


@app.get("/api/tg-auth")
def tg_auth(request: Request):
    user = verify_tg_auth(dict(request.query_params))
    if not user:
        return JSONResponse(
            {"detail": "Telegram login failed verification."}, status_code=403)
    tg_id = int(user["id"])
    if not is_channel_member(tg_id):
        return HTMLResponse(
            "<body style='background:#000;color:#fff;font-family:sans-serif;text-align:center;padding:60px'>"
            "<h2>This tool is for channel members.</h2>"
            "<p>Join the Spy Before You Buy channel, then log in again.</p></body>",
            status_code=403)
    sess = signer.dumps({"tg_id": tg_id,
                         "username": user.get("username", ""),
                         "first_name": user.get("first_name", "")})
    resp = RedirectResponse("/", status_code=302)
    resp.set_cookie("sbyb_session", sess, httponly=True, samesite="lax",
                    max_age=30 * 24 * 3600,
                    secure=PUBLIC_URL.startswith("https://"))
    return resp


@app.get("/api/logout")
def logout():
    resp = RedirectResponse("/", status_code=302)
    resp.delete_cookie("sbyb_session")
    return resp


# ---------- discord sign-in (OAuth2, Dec 28 2026) ----------
# One-click path for Discord members, alongside Telegram and email
# (Justin's order, Dec 28 2026). The member clicks "Sign in with
# Discord", authorizes once, and lands back here; the app checks
# their role in the SpyBeforeYouBuy server from their own OAuth
# grant and only then sets the same 30-day sbyb_session cookie the
# other logins set, carrying the Discord identity. Sessions
# re-check the role via session_user -> _discord_session_live.


_DISCORD_UA = {"User-Agent": "DiscordBot (https://"
               "spybeforeyoubuytrading.com, 1.0)"}


def _discord_user_get(path: str, access: str) -> dict | None:
    """GET a Discord API path with the member's own OAuth token.
    None on any failure (including 404 = not a server member)."""
    if not access:
        return None
    req = urllib.request.Request(
        f"https://discord.com/api/v10{path}",
        headers={"Authorization": f"Bearer {access}", **_DISCORD_UA})
    try:
        return json.loads(urllib.request.urlopen(req, timeout=15).read())
    except Exception:
        return None


def _discord_roles_ok(member: dict | None) -> bool:
    if not member:
        return False
    roles = set(member.get("roles") or [])
    return bool(roles & DISCORD_ACCESS_ROLES)


_discord_member_cache: dict[str, tuple[bool, float]] = {}


def _discord_session_live(u: dict) -> bool:
    """Role re-check for Discord sessions, mirroring the Telegram
    and email liveness checks: cached for MEMBER_TTL, then the
    member record is re-read with the session's OAuth token. The
    token lives about a week; once it expires the member signs in
    again (one click). Fail closed, keeping the last known answer
    on API failure when there is one."""
    discord_id = str(u.get("discord_id") or "")
    now = time.time()
    hit = _discord_member_cache.get(discord_id)
    if hit and now - hit[1] < MEMBER_TTL:
        return hit[0]
    access = str(u.get("dc_access") or "")
    if not access or float(u.get("dc_exp") or 0) < now + 60:
        if hit:
            return hit[0]
        return False
    member = _discord_user_get(
        f"/users/@me/guilds/{DISCORD_GUILD_ID}/member", access)
    if member is None:
        if hit:
            return hit[0]
        ok = False
    else:
        ok = _discord_roles_ok(member)
    _discord_member_cache[discord_id] = (ok, now)
    return ok


def _discord_pseudo_id(discord_id: str) -> int:
    """Stable negative stand-in tg_id for a Discord identity, so
    quota and build tracking (keyed on tg_id) work unchanged and
    can never collide with a real Telegram user id (positive) or
    an email pseudo id (different hash input)."""
    h = hashlib.sha256(
        f"discord:{discord_id}".encode()).hexdigest()
    return -(int(h[:12], 16) % 900_000_000_000 + 1)


def _discord_deny(msg: str) -> HTMLResponse:
    return HTMLResponse(
        "<body style='background:#000;color:#fff;font-family:sans-serif;"
        "text-align:center;padding:60px'>"
        f"<h2>{msg}</h2>"
        "<p>Access comes with a SpyBeforeYouBuy membership. If you "
        "just joined, make sure you finished the join steps in the "
        "server, then sign in again.</p></body>",
        status_code=403)


@app.get("/auth/discord")
def discord_login(request: Request):
    if not (DISCORD_CLIENT_ID and DISCORD_CLIENT_SECRET and PUBLIC_URL):
        return _discord_deny("Discord sign-in is not switched on yet.")
    state = secrets.token_urlsafe(24)
    q = urllib.parse.urlencode({
        "client_id": DISCORD_CLIENT_ID,
        "redirect_uri": f"{PUBLIC_URL}/auth/discord/callback",
        "response_type": "code",
        "scope": "identify guilds.members.read",
        "state": state,
    })
    resp = RedirectResponse(
        f"https://discord.com/oauth2/authorize?{q}", status_code=302)
    resp.set_cookie("sbyb_dc_state", state, httponly=True,
                    samesite="lax", max_age=600,
                    secure=PUBLIC_URL.startswith("https://"))
    return resp


def _claim_state_payload(state: str):
    """The signed claim token from /discord-claim/<code>/oauth, or
    None. Login states are plain random strings, so a failed loads()
    simply means 'this is a login, not a claim'."""
    try:
        data = signer.loads(state)
    except Exception:
        return None
    if isinstance(data, dict) and data.get("claim"):
        return data
    return None


def _finish_claim(request: Request, payload: dict, me: dict):
    """Record a Discord claim from an OAuth identity: the member
    agreed on the claim page (hash bound into the signed state) and
    Discord itself vouches for the user ID, so the claim row carries
    the exact ID and the bridge never has to resolve a typed name."""
    code = str(payload.get("claim") or "")
    if float(payload.get("exp") or 0) < time.time():
        return _discord_deny(
            "That claim link expired. Open your personal link and "
            "tap the Discord button again.")
    sub = _sub_by_invite_code(code) if CODE_RE.match(code) else None
    if not sub:
        return _discord_deny("That claim link is not valid anymore.")
    try:
        with open(DISC_PATH) as f:
            disc_text = f.read()
    except OSError:
        return _discord_deny("Terms unavailable - contact the owner.")
    d_hash = hashlib.sha256(disc_text.encode("utf-8")).hexdigest()
    if payload.get("h") != d_hash:
        return _discord_deny(
            "The terms changed while you were signing in. Open your "
            "personal link and tap the Discord button again.")
    lock = _claim_lock(code)
    if lock:
        # Belt and braces for a sign-in started before the lock
        # landed: the same Discord account finishing its own claim
        # is harmless (the bridge already linked it); a DIFFERENT
        # account is denied and nothing is recorded.
        if str(lock.get("discord_id") or "") != str(me.get("id") or ""):
            return _discord_deny(
                "This link has already been used to claim access "
                "with a different Discord account. If that was not "
                "you, reply to your welcome email and I will sort "
                "it out.")
        resp = HTMLResponse(CLAIM_DONE_PAGE, headers=NO_STORE)
        resp.delete_cookie("sbyb_dc_state")
        return resp
    ip = (request.headers.get("x-forwarded-for", "").split(",")[0].strip()
          or (request.client.host if request.client else ""))
    con = _db()
    try:
        _ensure_claims_table(con)
        con.execute(
            "INSERT INTO discord_claims (code, email, discord_username,"
            " disc_hash, ts, ip, discord_id) VALUES (?,?,?,?,?,?,?)",
            (code, sub["email"], str(me.get("username") or ""),
             d_hash, time.time(), ip, str(me.get("id") or "")))
        con.commit()
    finally:
        con.close()
    resp = HTMLResponse(CLAIM_DONE_PAGE, headers=NO_STORE)
    resp.delete_cookie("sbyb_dc_state")
    return resp


@app.get("/auth/discord/callback")
def discord_callback(request: Request, code: str = "",
                     state: str = ""):
    saved = request.cookies.get("sbyb_dc_state", "")
    if not code or not saved or not hmac.compare_digest(saved, state):
        return _discord_deny("Discord sign-in failed. Try again.")
    data = urllib.parse.urlencode({
        "client_id": DISCORD_CLIENT_ID,
        "client_secret": DISCORD_CLIENT_SECRET,
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": f"{PUBLIC_URL}/auth/discord/callback",
    }).encode()
    req = urllib.request.Request(
        "https://discord.com/api/oauth2/token", data=data,
        headers={"Content-Type": "application/x-www-form-urlencoded",
                 **_DISCORD_UA})
    try:
        tok = json.loads(urllib.request.urlopen(req, timeout=15).read())
        access = tok["access_token"]
        expires = time.time() + float(tok.get("expires_in", 604800))
    except Exception:
        return _discord_deny("Discord sign-in failed. Try again.")
    me = _discord_user_get("/users/@me", access)
    if not me:
        return _discord_deny("Discord sign-in failed. Try again.")
    claim_payload = _claim_state_payload(state)
    if claim_payload is not None:
        return _finish_claim(request, claim_payload, me)
    discord_id = str(me["id"])
    member = _discord_user_get(
        f"/users/@me/guilds/{DISCORD_GUILD_ID}/member", access)
    if not _discord_roles_ok(member):
        return _discord_deny(
            "This tool is for SpyBeforeYouBuy Discord members.")
    _discord_member_cache[discord_id] = (True, time.time())
    sess = signer.dumps({
        "discord_id": discord_id,
        "username": me.get("username", ""),
        "first_name": me.get("global_name") or me.get("username", ""),
        "dc_access": access, "dc_exp": expires})
    resp = RedirectResponse("/", status_code=302)
    resp.set_cookie("sbyb_session", sess, httponly=True,
                    samesite="lax", max_age=30 * 24 * 3600,
                    secure=PUBLIC_URL.startswith("https://"))
    resp.delete_cookie("sbyb_dc_state")
    return resp


# ---------- email sign-in (magic link, Dec 2 2026) ----------
# Second login path alongside Telegram, for website subscribers
# without Telegram (Justin's order, Dec 2 2026). Fail-closed: only
# an email with a LIVE site_subs record (active / trialing /
# lifetime) is ever sent a link, and the request form always
# answers with the same generic page so it never leaks who is or
# is not a subscriber. The link carries a one-time token (30-minute
# expiry, stored hashed); clicking it sets the same 30-day
# sbyb_session cookie the Telegram login sets, carrying the email
# identity. Email sessions re-check subscription liveness the way
# Telegram sessions re-check channel membership (session_user).
EMAIL_TOKEN_TTL = 30 * 60
EMAIL_LIVE_STATUSES = ("active", "trialing", "lifetime")


def _email_sub_live(email: str) -> bool:
    """True when site_subs holds a live subscription for this email.
    Cancel-at-period-end rows keep their live status until the
    period actually ends (the webhook flips them to 'canceled'
    then); refunded rows read 'refunded'. Fail closed on error."""
    try:
        con = _subs_db()
        try:
            row = con.execute(
                "SELECT status FROM site_subs WHERE LOWER(email)=?",
                (email.strip().lower(),)).fetchone()
        finally:
            con.close()
    except Exception:
        return False
    return bool(row) and row[0] in EMAIL_LIVE_STATUSES


_email_live_cache: dict[str, tuple[bool, float]] = {}


def _email_session_live(email: str) -> bool:
    """Cached liveness re-check for email sessions - same idea and
    interval as the channel-membership re-check, so a lapsed
    subscription stops the session within minutes."""
    now = time.time()
    key = email.strip().lower()
    hit = _email_live_cache.get(key)
    if hit and now - hit[1] < MEMBER_TTL:
        return hit[0]
    ok = _email_sub_live(key)
    _email_live_cache[key] = (ok, now)
    return ok


def _email_pseudo_id(email: str) -> int:
    """Stable negative stand-in tg_id for an email identity, so
    quota and build tracking (keyed on tg_id) work unchanged and
    can never collide with a real Telegram user id (positive)."""
    h = hashlib.sha256(email.strip().lower().encode()).hexdigest()
    return -(int(h[:12], 16) % 900_000_000_000 + 1)


def _email_tokens_db():
    con = _db()
    con.execute("""CREATE TABLE IF NOT EXISTS email_login_tokens
                   (token_hash TEXT PRIMARY KEY, email TEXT,
                    expires_ts REAL, used_ts REAL, created_ts REAL)""")
    return con


def _email_login_page(msg: str) -> HTMLResponse:
    return HTMLResponse(
        "<body style='background:#000;color:#fff;font-family:sans-serif;"
        "text-align:center;padding:60px'>"
        "<h2>Spy Before You Buy - GEX Heatmap</h2>"
        f"<p>{msg}</p>"
        "<p><a style='color:#30857a' href='/'>Back to the app</a></p>"
        "</body>")


@app.post("/api/email-login")
async def email_login(request: Request):
    from urllib.parse import parse_qs
    form = parse_qs((await request.body()).decode("utf-8", "replace"))
    email = (form.get("email", [""])[0] or "").strip().lower()
    generic = _email_login_page(
        "If that email has an active subscription, a sign-in link "
        "is on its way. Check your inbox (and junk folder) - the "
        "link works once and expires in 30 minutes.")
    if not _fl_email_ok(email) or not _email_sub_live(email):
        return generic
    con = _email_tokens_db()
    try:
        row = con.execute(
            "SELECT MAX(created_ts) FROM email_login_tokens "
            "WHERE email=?", (email,)).fetchone()
        if row and row[0] and time.time() - row[0] < 60:
            return generic  # one live link per email per minute
        token = secrets.token_urlsafe(32)
        th = hashlib.sha256(token.encode()).hexdigest()
        con.execute(
            "UPDATE email_login_tokens SET used_ts=? "
            "WHERE email=? AND used_ts IS NULL", (time.time(), email))
        con.execute(
            "INSERT INTO email_login_tokens(token_hash, email, "
            "expires_ts, used_ts, created_ts) VALUES(?,?,?,?,?)",
            (th, email, time.time() + EMAIL_TOKEN_TTL, None,
             time.time()))
        con.commit()
    finally:
        con.close()
    link = (f"{PUBLIC_URL}/api/email-auth?token={token}" if PUBLIC_URL
            else f"/api/email-auth?token={token}")
    _resend_send(
        email, "Your SpyBeforeYouBuy sign-in link",
        "Here is your sign-in link for the SpyBeforeYouBuy GEX "
        "heatmap app:\n\n"
        f"{link}\n\n"
        "Tap it to sign in - it works once and expires in 30 "
        "minutes. If you did not ask for this, you can ignore "
        "this email.\n\n"
        "SpyBeforeYouBuy")
    return generic


@app.get("/api/email-auth")
def email_auth(token: str = ""):
    bad = _email_login_page(
        "That sign-in link does not work - it may have expired or "
        "already been used. Go back to the app and ask for a "
        "fresh one.")
    if not token:
        return bad
    th = hashlib.sha256(token.encode()).hexdigest()
    con = _email_tokens_db()
    try:
        row = con.execute(
            "SELECT email, expires_ts, used_ts FROM "
            "email_login_tokens WHERE token_hash=?", (th,)).fetchone()
        if not row or row[2] is not None or row[1] < time.time():
            return bad
        email = row[0]
        if not _email_sub_live(email):
            return bad
        con.execute(
            "UPDATE email_login_tokens SET used_ts=? "
            "WHERE token_hash=?", (time.time(), th))
        con.commit()
    finally:
        con.close()
    sess = signer.dumps({"email": email, "via": "email"})
    resp = RedirectResponse("/", status_code=302)
    resp.set_cookie("sbyb_session", sess, httponly=True, samesite="lax",
                    max_age=30 * 24 * 3600,
                    secure=PUBLIC_URL.startswith("https://"))
    return resp


@app.get("/api/quota")
def quota(request: Request):
    u, err = need_user(request)
    if err:
        return err
    return {"left": uses_left(int(u["tg_id"])), "limit": WEEKLY_LIMIT}


@app.get("/api/go")
def go(ticker: str, request: Request):
    u, err = need_user(request)
    if err:
        return err
    ticker = ticker.strip().upper().lstrip("$")
    if not TICKER_RE.match(ticker):
        return JSONResponse(
            {"detail": "Enter a valid ticker (letters only, e.g. AAPL)."},
            status_code=400)
    try:
        _png, read, as_of, ex, _cached, left = get_or_build(ticker, u)
    except PermissionError as e:
        return JSONResponse({"detail": str(e)}, status_code=429)
    except RuntimeError:
        return JSONResponse(
            {"detail": f"No options data for {ticker} - check the ticker and try again."},
            status_code=404)
    except Exception:
        return JSONResponse(
            {"detail": "Couldn't build the heatmap right now - try again in a minute."},
            status_code=500)
    return {"read": read, "as_of": as_of, "extras": ex, "left": left}


@app.get("/i/{name}.png")
def image(name: str, request: Request):
    u, err = need_user(request)
    if err:
        return err
    ticker = name.strip().upper()
    if not TICKER_RE.match(ticker):
        return JSONResponse({"detail": "bad ticker"}, status_code=400)
    png_path, _, _ = _paths(ticker)
    if not os.path.exists(png_path):
        return JSONResponse({"detail": "not built yet"}, status_code=404)
    return FileResponse(png_path, media_type="image/png")


# ---------- website subscriptions (Stripe -> Telegram access) ----------
# The Spy Before You Buy site sells subscriptions WITHOUT X (Justin's
# order, Oct 29 2026). Flow: Stripe Payment Link checkout -> webhook here
# records the subscriber and mints a personal one-time Telegram invite ->
# buyer lands on /access and gets the disclaimer-gate link -> the VM-side
# roster sync (telegram-subscribers/site_sync.py) mirrors the row, tracks
# the join, and removes the member when the subscription lapses, is
# cancelled past its paid period, or is refunded.
#
# Everything below is INERT until these env vars are set on Render:
#   STRIPE_WEBHOOK_SECRET - webhook signing secret (turns the webhook on)
#   SITE_SUBS_READ_KEY    - shared secret for the /stripe/subs read API
#   STRIPE_PLAN_MAP       - optional JSON mapping a payment-link id,
#                           price id, or amount_total (cents, as string)
#                           to a plan label; the checkout metadata "plan"
#                           wins when present.
# No new dependencies: the webhook signature is verified with stdlib HMAC.
STRIPE_WEBHOOK_SECRET = os.environ.get("STRIPE_WEBHOOK_SECRET", "")
SITE_SUBS_READ_KEY = os.environ.get("SITE_SUBS_READ_KEY", "")
SBYB_TEST_MODE = os.environ.get("SBYB_TEST_MODE", "") == "1"
try:
    STRIPE_PLAN_MAP = json.loads(os.environ.get("STRIPE_PLAN_MAP", "{}"))
except Exception:
    STRIPE_PLAN_MAP = {}
GATE_BASE = PUBLIC_URL or "https://gex.spybeforeyoubuytrading.com"
IO_PLAN = "Indicators Only"  # TradingView access only - never Telegram
STRIPE_SECRET_KEY = os.environ.get("STRIPE_SECRET_KEY", "")
STRIPE_PORTAL_URL = os.environ.get("STRIPE_PORTAL_URL", "")


def _subs_db():
    con = _db()
    con.execute("""CREATE TABLE IF NOT EXISTS site_subs(
        email TEXT PRIMARY KEY,
        plan TEXT, status TEXT,
        stripe_customer_id TEXT, stripe_subscription_id TEXT,
        checkout_session_id TEXT, invite_link TEXT,
        current_period_end REAL, created_ts REAL, updated_ts REAL)""")
    cols = {r[1] for r in con.execute("PRAGMA table_info(site_subs)")}
    if "tv_username" not in cols:
        con.execute("ALTER TABLE site_subs ADD COLUMN tv_username TEXT")
    if "welcome_sent_ts" not in cols:
        con.execute("ALTER TABLE site_subs ADD COLUMN welcome_sent_ts REAL")
    if "trial_repeat" not in cols:
        con.execute("ALTER TABLE site_subs ADD COLUMN trial_repeat INTEGER")
    if "canceled_ts" not in cols:
        con.execute("ALTER TABLE site_subs ADD COLUMN canceled_ts REAL")
    if "cancel_at_period_end" not in cols:
        con.execute("ALTER TABLE site_subs ADD COLUMN "
                    "cancel_at_period_end INTEGER DEFAULT 0")
    # Referral program "give a month, get a month" (Nov 7 2026).
    # referred_by / ref_state / first_charge_ts live on the friend's
    # row; ref_bank / ref_earned on the referrer's row. The durable
    # copies are Stripe metadata stamps (sbyb_ref_*), restored by
    # the boot self-heal exactly like the identity registry, so a
    # database wipe cannot erase referral state.
    if "referred_by" not in cols:
        con.execute("ALTER TABLE site_subs ADD COLUMN referred_by TEXT")
    if "ref_state" not in cols:
        con.execute("ALTER TABLE site_subs ADD COLUMN ref_state TEXT")
    if "first_charge_ts" not in cols:
        con.execute(
            "ALTER TABLE site_subs ADD COLUMN first_charge_ts REAL")
    if "ref_bank" not in cols:
        con.execute("ALTER TABLE site_subs ADD COLUMN ref_bank INTEGER")
    if "ref_earned" not in cols:
        con.execute(
            "ALTER TABLE site_subs ADD COLUMN ref_earned INTEGER")
    con.execute("""CREATE TABLE IF NOT EXISTS referrals(
        friend_email TEXT PRIMARY KEY, referrer_email TEXT,
        state TEXT, created_ts REAL, charge_ts REAL, earned_ts REAL,
        note TEXT)""")
    # Ledger completeness (Nov 7 2026 tracking pass): the moment a
    # banked reward is actually consumed by a renewal is recorded
    # (applied_ts, FIFO per referrer), and the friend row carries
    # the durable copies (ref_earned_ts / ref_applied_ts /
    # ref_note) so the whole ledger rebuilds from Stripe metadata
    # after a wipe.
    ref_cols = {r[1] for r in con.execute("PRAGMA table_info(referrals)")}
    if "applied_ts" not in ref_cols:
        con.execute("ALTER TABLE referrals ADD COLUMN applied_ts REAL")
    if "ref_earned_ts" not in cols:
        con.execute(
            "ALTER TABLE site_subs ADD COLUMN ref_earned_ts REAL")
    if "ref_applied_ts" not in cols:
        con.execute(
            "ALTER TABLE site_subs ADD COLUMN ref_applied_ts REAL")
    if "ref_note" not in cols:
        con.execute("ALTER TABLE site_subs ADD COLUMN ref_note TEXT")
    if "ref_email_sent_ts" not in cols:
        con.execute(
            "ALTER TABLE site_subs ADD COLUMN ref_email_sent_ts REAL")
    # One card, one subscription (Nov 14 2026): the card registry
    # maps a card fingerprint to the member who first used it; the
    # clash log is the audit trail the owner alert reads.
    con.execute("""CREATE TABLE IF NOT EXISTS card_registry(
        fingerprint TEXT PRIMARY KEY, email TEXT, customer_id TEXT,
        sub_id TEXT, first_seen_ts REAL, last_seen_ts REAL)""")
    con.execute("""CREATE TABLE IF NOT EXISTS card_clashes(
        id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, email TEXT,
        other_email TEXT, sub_id TEXT, refund_id TEXT,
        refund_cents INTEGER)""")
    # One-trial / one-refund identity registry (Nov 2 2026). Local
    # mirror only - the durable stamps live on Stripe (subscription +
    # customer metadata) and this table is rebuilt from them at boot
    # by _self_heal_subs, so a database wipe cannot erase who has
    # already used a trial or a refund.
    con.execute("""CREATE TABLE IF NOT EXISTS identity_flags(
        kind TEXT, key TEXT, trial_used_ts REAL, refund_used_ts REAL,
        source TEXT, updated_ts REAL, PRIMARY KEY(kind, key))""")
    idf_cols = {r[1] for r in con.execute(
        "PRAGMA table_info(identity_flags)")}
    if "save_used_ts" not in idf_cols:
        con.execute(
            "ALTER TABLE identity_flags ADD COLUMN save_used_ts REAL")
    if "switch_used_ts" not in idf_cols:
        con.execute(
            "ALTER TABLE identity_flags ADD COLUMN switch_used_ts REAL")
    # Cancel-save flow (Nov 14 2026): the Q1 reason rides the
    # subscription row so the daily digest can print it; the full
    # answers live in cancel_feedback and are pulled to the VM by
    # site_sync. save_events is the redemption/block audit log.
    if "cancel_reason" not in cols:
        con.execute(
            "ALTER TABLE site_subs ADD COLUMN cancel_reason TEXT")
    con.execute("""CREATE TABLE IF NOT EXISTS save_events(
        id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, email TEXT,
        event TEXT, reason TEXT, sub_id TEXT)""")
    con.execute("""CREATE TABLE IF NOT EXISTS cancel_feedback(
        id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, email TEXT,
        sub_id TEXT, plan TEXT, q1 TEXT, q2 TEXT, q3 TEXT)""")
    # Exit-survey flow (Nov 28 2026): the email-cancel survey has
    # five questions and a source marker, so it needs three more
    # columns than the original 3-question site form.
    cf_cols = {r[1] for r in con.execute(
        "PRAGMA table_info(cancel_feedback)")}
    if "q4" not in cf_cols:
        con.execute(
            "ALTER TABLE cancel_feedback ADD COLUMN q4 TEXT")
    if "q5" not in cf_cols:
        con.execute(
            "ALTER TABLE cancel_feedback ADD COLUMN q5 TEXT")
    if "source" not in cf_cols:
        con.execute(
            "ALTER TABLE cancel_feedback ADD COLUMN source TEXT")
    if "comment" not in cf_cols:
        con.execute(
            "ALTER TABLE cancel_feedback ADD COLUMN comment TEXT")
    if "q6" not in cf_cols:
        con.execute(
            "ALTER TABLE cancel_feedback ADD COLUMN q6 TEXT")
    # Win-back offers (Nov 14 2026): one row per win-back email
    # sent. The durable never-twice guard is the sbyb_winback_sent_ts
    # stamp on the Stripe customer; this log is reporting only.
    con.execute("""CREATE TABLE IF NOT EXISTS winback_log(
        id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, email TEXT,
        customer_id TEXT, code TEXT, plan TEXT)""")
    con.execute("""CREATE TABLE IF NOT EXISTS stripe_events(
        event_id TEXT PRIMARY KEY, type TEXT, ts REAL)""")
    con.execute("""CREATE TABLE IF NOT EXISTS tv_claims(
        email TEXT, tv_username TEXT, matched INTEGER, ts REAL)""")
    # Telegram join mirror for the owner dashboard (Nov 2 2026). Join
    # state is owned by the VM roster bot (telegram-subscribers/
    # roster.db, which persists); site_sync pushes a copy here through
    # the keyed /stripe/telegram-status endpoint so the dashboard can
    # show Joined vs Invite sent. A redeploy wipes this table like
    # everything else - it refills on the next 15-minute sync, and the
    # dashboard falls back to the invite link on file until it does.
    con.execute("""CREATE TABLE IF NOT EXISTS telegram_joins(
        email TEXT PRIMARY KEY, status TEXT, tg_username TEXT,
        joined_at TEXT, updated_ts REAL)""")
    # X-subscriber mirror for the owner dashboard (Nov 2 2026
    # addendum). X subs are a SEPARATE plan from website subs: no
    # Stripe, no site_subs row - they live in the VM roster
    # (roster.db, source='x', Justin confirms in/out). site_sync
    # pushes a full snapshot here through the same keyed endpoint;
    # a redeploy wipes the mirror and the next sync refills it.
    con.execute("""CREATE TABLE IF NOT EXISTS x_subs(
        handle TEXT PRIMARY KEY, status TEXT, tg_username TEXT,
        created_at TEXT, joined_at TEXT, updated_ts REAL,
        code TEXT)""")
    # TradingView grant mirror for the owner dashboard (Nov 2 2026).
    # Grants are executed by hand through Justin's TradingView (no TV
    # API), so the record of who holds what lives in a small VM file
    # (telegram-subscribers/tv_grants.json, maintained by the
    # subscriptions hub when it grants or removes). site_sync pushes
    # a full snapshot here; without a record for a subscriber's
    # username the dashboard honestly shows the grant as pending.
    con.execute("""CREATE TABLE IF NOT EXISTS tv_grants(
        tv TEXT PRIMARY KEY, indicators TEXT, granted TEXT,
        note TEXT, updated_ts REAL)""")
    return con


def _verify_stripe_sig(payload: bytes, sig_header: str, secret: str) -> bool:
    """Standard Stripe webhook signature check (t + '.' + raw body,
    HMAC-SHA256, any matching v1 wins, 5-minute timestamp tolerance)."""
    if not sig_header:
        return False
    ts, sigs = "", []
    for part in sig_header.split(","):
        if "=" not in part:
            continue
        k, v = part.split("=", 1)
        if k.strip() == "t":
            ts = v.strip()
        elif k.strip() == "v1":
            sigs.append(v.strip())
    if not ts or not sigs:
        return False
    try:
        if abs(time.time() - int(ts)) > 300:
            return False
    except ValueError:
        return False
    signed = ts.encode() + b"." + payload
    expect = hmac.new(secret.encode(), signed, hashlib.sha256).hexdigest()
    return any(hmac.compare_digest(expect, s) for s in sigs)


def _make_site_invite(email: str):
    """Personal one-time channel invite for a site subscriber."""
    if SBYB_TEST_MODE:
        code = hashlib.sha256(
            f"test:{email}:{time.time()}".encode()).hexdigest()[:16]
        return f"https://t.me/+TEST{code}"
    if not BOT_TOKEN:
        print(f"[stripe] invite mint skipped for {email}: no bot token",
              flush=True)
        return None
    try:
        res = _tg_api("createChatInviteLink", {
            "chat_id": CHANNEL_ID,
            "name": ("site:" + email)[:32],
            "member_limit": 1,
        })
        link = res.get("result", {}).get("invite_link")
        if not link:
            print(f"[stripe] invite mint failed for {email}: {res}",
                  flush=True)
        return link
    except Exception as e:
        print(f"[stripe] invite mint error for {email}: {e}", flush=True)
        return None


def _stamp_invite(con, email, invite):
    """Best-effort (Dec 31, 2026): stamp the member's personal
    invite link onto their Stripe customer metadata (sbyb_invite) -
    the same durable store the boot self-heal already restores the
    TradingView username, referral state and identity flags from.
    The local database wipes on every redeploy; with the invite on
    Stripe, the self-heal rebuilds the row with the ORIGINAL link,
    so a claim link that has already been sent can never die or
    silently change codes. Called whenever an invite is minted,
    restored from the VM mirror, or set by a plan switch. Never
    raises - a stamp failure must not break checkout, self-heal or
    invite repair."""
    if not STRIPE_SECRET_KEY or SBYB_TEST_MODE or not invite:
        return
    row = con.execute(
        "SELECT stripe_customer_id FROM site_subs WHERE email=?",
        (email,)).fetchone()
    cid = row[0] if row else None
    if not cid:
        return
    try:
        _stripe_post(f"customers/{cid}",
                     {"metadata[sbyb_invite]": invite})
        print(f"[stripe] invite stamped for {email}", flush=True)
    except Exception as e:
        print(f"[stripe] invite stamp failed for {email}: {e}",
              flush=True)


def _ensure_invite(con, email):
    """Mint and store a Telegram invite for a subscriber who should
    have one but does not - a checkout-time mint can fail silently
    (Telegram hiccup, rights), and until Nov 1 2026 nothing ever
    retried, leaving the subscriber with no way in. Returns the
    invite link on file afterwards."""
    row = con.execute(
        "SELECT plan, status, invite_link FROM site_subs WHERE email=?",
        (email,)).fetchone()
    if not row:
        return None
    plan, status, invite = row
    if plan == IO_PLAN or invite:
        return invite
    if status not in ("active", "trialing", "lifetime", "past_due"):
        return invite
    invite = _make_site_invite(email)
    if invite:
        con.execute(
            "UPDATE site_subs SET invite_link=?, updated_ts=? "
            "WHERE email=?", (invite, time.time(), email))
        _set_invoice_footer(con, email, invite)
        _stamp_invite(con, email, invite)
    return invite


INVOICE_FOOTER_TEMPLATE = (
    "Your SpyBeforeYouBuy access: join the Telegram channel with your "
    "personal link: {link} - your welcome email from "
    "support@spybeforeyoubuytrading.com has your full access details "
    "(check your junk folder if it is not in your inbox).")


def _set_invoice_footer(con, email, invite):
    """Best-effort (Justin's order, Nov 22 2026): print the member's
    personal Telegram link on their Stripe invoices by setting
    invoice_settings.footer on their customer record, so a member
    who never sees the welcome email (junk folder) still gets the
    link on Stripe's own invoice email. Runs when an invite is first
    minted. Never raises - a footer failure must not break checkout,
    self-heal or invite repair."""
    if not STRIPE_SECRET_KEY or SBYB_TEST_MODE or not invite:
        return
    row = con.execute(
        "SELECT stripe_customer_id FROM site_subs WHERE email=?",
        (email,)).fetchone()
    cid = row[0] if row else None
    if not cid:
        return
    try:
        _stripe_post(f"customers/{cid}", {
            "invoice_settings[footer]":
                INVOICE_FOOTER_TEMPLATE.format(link=invite)})
        print(f"[stripe] invoice footer set for {email}", flush=True)
    except Exception as e:
        print(f"[stripe] invoice footer failed for {email}: {e}",
              flush=True)


def _footer_backfill():
    """One-pass backfill (Nov 22 2026): set the invoice footer for
    every existing member who has a Stripe customer id and a personal
    invite on file, then read each customer back from Stripe and
    verify the footer landed verbatim. The dashboard exposes no
    per-customer footer field, so this API pass is the only route.
    Returns one result dict per row."""
    results = []
    con = _subs_db()
    try:
        rows = con.execute(
            "SELECT email, plan, stripe_customer_id, invite_link "
            "FROM site_subs ORDER BY created_ts").fetchall()
    finally:
        con.close()
    for email, plan, cid, invite in rows:
        if plan == IO_PLAN:
            results.append({"email": email, "set": False,
                            "reason": "indicators only - no invite"})
            continue
        if not invite:
            results.append({"email": email, "set": False,
                            "reason": "no invite on file"})
            continue
        if not cid:
            results.append({"email": email, "set": False,
                            "reason": "no stripe customer id on file"})
            continue
        want = INVOICE_FOOTER_TEMPLATE.format(link=invite)
        try:
            _stripe_post(f"customers/{cid}",
                         {"invoice_settings[footer]": want})
            cust = _stripe_get(f"customers/{cid}")
            got = ((cust.get("invoice_settings") or {})
                   .get("footer") or "")
            results.append({"email": email, "set": True,
                            "readback_ok": got == want})
        except Exception as e:
            results.append({"email": email, "set": False,
                            "reason": f"stripe error: {e}"[:200]})
    return results


def _stripe_sub_period_end(sub_id):
    """Fetch a subscription from the Stripe API and return its
    current period end - top level, or items[0] on newer API versions
    (the field moved there). None without an API key or on failure.
    The checkout session itself carries no period end, and a fresh
    subscription may not emit an updated event for days, so checkout
    completion backfills from the API instead of storing NULL."""
    if not STRIPE_SECRET_KEY or not sub_id or SBYB_TEST_MODE:
        return None
    try:
        req = urllib.request.Request(
            f"https://api.stripe.com/v1/subscriptions/{sub_id}")
        req.add_header("Authorization", f"Bearer {STRIPE_SECRET_KEY}")
        sub = json.loads(urllib.request.urlopen(req, timeout=15).read())
        if sub.get("current_period_end"):
            return sub["current_period_end"]
        items = (sub.get("items") or {}).get("data") or []
        if items:
            return items[0].get("current_period_end")
    except Exception as e:
        print(f"[stripe] period-end fetch failed for {sub_id}: {e}",
              flush=True)
    return None


def _sub_plan(obj, session=None):
    meta = (session or obj).get("metadata") or {}
    if meta.get("plan"):
        return meta["plan"]
    for key in (obj.get("payment_link"), str(obj.get("amount_total") or "")):
        if key and key in STRIPE_PLAN_MAP:
            return STRIPE_PLAN_MAP[key]
    if obj.get("subscription"):
        plan = _plan_for_subscription_price(obj["subscription"])
        if plan:
            return plan
    return "Membership"


def _on_checkout_completed(con, obj):
    email = ((obj.get("customer_details") or {}).get("email")
             or obj.get("customer_email") or "")
    email = email.strip().lower()
    if not email:
        return
    mode = obj.get("mode")
    if mode == "payment":
        status = "lifetime"
    elif obj.get("payment_status") == "no_payment_required":
        # Free-trial start: full access now, first charge when it converts.
        status = "trialing"
    else:
        status = "active"
    tv_username = None
    for f in obj.get("custom_fields") or []:
        key = (f.get("key") or "").lower()
        label = ((f.get("label") or {}).get("custom") or "").lower()
        if "tradingview" in key or "tradingview" in label:
            tv_username = ((f.get("text") or {}).get("value") or "").strip() \
                or None
    plan = _sub_plan(obj)
    row = con.execute(
        """SELECT invite_link, status, stripe_subscription_id
           FROM site_subs WHERE email=?""", (email,)).fetchone()
    invite = row[0] if row else None
    old_sub_id = row[2] if row else None
    if plan == IO_PLAN:
        invite = None  # Indicators Only never gets a Telegram invite
    elif not invite or (row and row[1] in ("canceled", "unpaid", "refunded")):
        invite = _make_site_invite(email) or invite
    now = time.time()
    period_end = _stripe_sub_period_end(obj.get("subscription"))
    con.execute(
        """INSERT INTO site_subs(email, plan, status, stripe_customer_id,
               stripe_subscription_id, checkout_session_id, invite_link,
               current_period_end, created_ts, updated_ts, tv_username)
           VALUES(?,?,?,?,?,?,?,?,?,?,?)
           ON CONFLICT(email) DO UPDATE SET
             plan=excluded.plan, status=excluded.status,
             stripe_customer_id=excluded.stripe_customer_id,
             checkout_session_id=excluded.checkout_session_id,
             invite_link=excluded.invite_link, updated_ts=excluded.updated_ts,
             current_period_end=COALESCE(excluded.current_period_end,
                 site_subs.current_period_end),
             stripe_subscription_id=COALESCE(
                 excluded.stripe_subscription_id,
                 site_subs.stripe_subscription_id),
             tv_username=COALESCE(excluded.tv_username, site_subs.tv_username)""",
        (email, plan, status, obj.get("customer"),
         obj.get("subscription"), obj.get("id"), invite, period_end,
         now, now, tv_username))
    print(f"[stripe] checkout completed: {email} plan={plan} "
          f"status={status} session={obj.get('id')} "
          f"invite={'yes' if invite else 'NO'}", flush=True)
    if invite:
        _stamp_invite(con, email, invite)
    # One card, one subscription (Nov 14 2026): register this
    # checkout's card, or kill the subscription on a clash - before
    # anything else (attribution, trial stamps, Lifetime handling)
    # treats the new subscription as real.
    if _enforce_card_rule(con, obj, email):
        return
    if mode == "payment" and old_sub_id:
        # Lifetime bought: stop the recurring subscription so the member
        # is never double-charged. If the cancel cannot run (no API key
        # configured), the id stays on file and the roster sync flags
        # the overlap for manual cancelling.
        if _cancel_stripe_subscription(old_sub_id):
            con.execute(
                """UPDATE site_subs SET stripe_subscription_id=NULL
                   WHERE email=?""", (email,))
    # Referral attribution (Nov 7 2026): runs BEFORE the trial
    # enforcement below stamps this subscription, so the identity
    # registry still shows any PRIOR trial under a different
    # subscription - that is what blocks repeat gaming.
    _attribute_referral(con, obj, email)
    if status == "trialing" and obj.get("subscription"):
        # One free trial per person, ever (locked policy, Nov 2
        # 2026): stamp this identity as trial-used, or end the
        # trial on the spot if any identity key was already used.
        row_tv = con.execute(
            "SELECT tv_username FROM site_subs WHERE email=?",
            (email,)).fetchone()
        _enforce_trial_policy(
            con, email, obj.get("subscription"), obj.get("customer"),
            tv_username or (row_tv[0] if row_tv else None))


def _find_sub(con, obj):
    sub_id = obj.get("id") if obj.get("object") == "subscription" \
        else obj.get("subscription")
    row = None
    if sub_id:
        row = con.execute(
            "SELECT email FROM site_subs WHERE stripe_subscription_id=?",
            (sub_id,)).fetchone()
    if not row and obj.get("customer"):
        row = con.execute(
            "SELECT email FROM site_subs WHERE stripe_customer_id=?",
            (obj["customer"],)).fetchone()
    return row[0] if row else None


def _sub_updated_plan(obj):
    """Plan label for a subscription object, from its price id via
    STRIPE_PLAN_MAP (price ids are the keys used at activation)."""
    for item in (obj.get("items") or {}).get("data") or []:
        price_id = ((item.get("price") or {}).get("id")) or ""
        if price_id in STRIPE_PLAN_MAP:
            return STRIPE_PLAN_MAP[price_id]
    return None


def _cancel_stripe_subscription(sub_id):
    """Cancel a recurring subscription via the Stripe API (used when a
    member buys Lifetime so they are never double-charged). Needs
    STRIPE_SECRET_KEY; without it the roster sync flags the overlap
    for manual cancelling instead."""
    if not STRIPE_SECRET_KEY or not sub_id or SBYB_TEST_MODE:
        return False
    try:
        req = urllib.request.Request(
            f"https://api.stripe.com/v1/subscriptions/{sub_id}",
            method="DELETE")
        req.add_header("Authorization", f"Bearer {STRIPE_SECRET_KEY}")
        urllib.request.urlopen(req, timeout=15).read()
        return True
    except Exception:
        return False


def _on_subscription_updated(con, obj):
    email = _find_sub(con, obj)
    if not email:
        return
    _row = con.execute(
        "SELECT status FROM site_subs WHERE email=?",
        (email,)).fetchone()
    if _row and _row[0] == "lifetime":
        # A Lifetime record (e.g. a /switch Lifetime conversion):
        # late events for the old recurring subscription, found
        # via the customer fallback, must not touch it.
        return
    # Newer Stripe API versions moved current_period_end off the
    # subscription object onto its items - fall back so the roster
    # sync keeps seeing the real period end.
    period_end = obj.get("current_period_end")
    if not period_end:
        items = (obj.get("items") or {}).get("data") or []
        if items:
            period_end = items[0].get("current_period_end")
    con.execute(
        """UPDATE site_subs SET status=?, current_period_end=?,
           stripe_subscription_id=?, cancel_at_period_end=?,
           updated_ts=? WHERE email=?""",
        (obj.get("status"), period_end, obj.get("id"),
         1 if obj.get("cancel_at_period_end") else 0,
         time.time(), email))
    # Self-heal: a subscriber entitled to Telegram access who still
    # has no invite (checkout-time mint failed) gets one minted here.
    _ensure_invite(con, email)
    # Plan switches (upgrades/downgrades via the Stripe customer portal)
    # change entitlements: Indicators Only has no Telegram access, full
    # plans do. Moving up to a full plan mints a fresh invite; the
    # roster sync enforces the Telegram side from the plan on file.
    new_plan = _sub_updated_plan(obj)
    if new_plan:
        row = con.execute(
            "SELECT plan, invite_link FROM site_subs WHERE email=?",
            (email,)).fetchone()
        old_plan, invite = row if row else (None, None)
        if new_plan != old_plan:
            if new_plan != IO_PLAN and (old_plan == IO_PLAN or not invite):
                invite = _make_site_invite(email) or invite
                con.execute(
                    "UPDATE site_subs SET invite_link=? WHERE email=?",
                    (invite, email))
                _stamp_invite(con, email, invite)
            con.execute(
                "UPDATE site_subs SET plan=? WHERE email=?",
                (new_plan, email))
    if obj.get("status") == "trialing":
        # One-trial enforcement, backup path: if the checkout event
        # was missed (the Nov 1 failure class), the identity is
        # still stamped - or a repeat trial ended - here. A repeat
        # marker already on the subscription is mirrored to the row.
        meta = obj.get("metadata") or {}
        if meta.get("sbyb_trial_repeat"):
            con.execute(
                "UPDATE site_subs SET trial_repeat=1 WHERE email=?",
                (email,))
        if not meta.get("sbyb_trial_used_ts"):
            started = obj.get("trial_start") or obj.get("created") or 0
            if started and time.time() - started > 86400:
                # A trial that has already been running for over a
                # day started before this enforcement could see it
                # begin (or long before): grandfathered, it keeps
                # its terms. Its own trial_start still seeds the
                # registry at boot, so any FUTURE trial by this
                # identity is caught as a repeat.
                pass
            else:
                row = con.execute(
                    "SELECT tv_username FROM site_subs WHERE email=?",
                    (email,)).fetchone()
                _enforce_trial_policy(
                    con, email, obj.get("id"), obj.get("customer"),
                    row[0] if row else None)


def _on_subscription_deleted(con, obj):
    email = _find_sub(con, obj)
    if email:
        _row = con.execute(
            "SELECT status FROM site_subs WHERE email=?",
            (email,)).fetchone()
        if _row and _row[0] == "lifetime":
            # Lifetime record - the deleted subscription is the
            # old recurring one from a Lifetime conversion.
            return
        con.execute(
            """UPDATE site_subs SET status='canceled',
               current_period_end=?, canceled_ts=?, updated_ts=?
               WHERE email=?""",
            (obj.get("current_period_end") or time.time(),
             obj.get("canceled_at") or time.time(),
             time.time(), email))


def _on_payment_failed(con, obj):
    email = _find_sub(con, obj)
    if email:
        con.execute(
            """UPDATE site_subs SET status='past_due', updated_ts=?
               WHERE email=? AND status IN ('active','trialing')""",
            (time.time(), email))


def _on_charge_reversed(con, obj, refund=False):
    email = _find_sub(con, obj)
    if email:
        con.execute(
            "UPDATE site_subs SET status='refunded', updated_ts=? WHERE email=?",
            (time.time(), email))
        if refund:
            # One refund per person, ever (locked policy, Nov 2
            # 2026): stamp the identity refund-used, durably.
            _stamp_refund_used(con, email)


@app.post("/stripe/webhook")
async def stripe_webhook(request: Request):
    if not STRIPE_WEBHOOK_SECRET:
        return JSONResponse({"detail": "webhooks not configured"},
                            status_code=503)
    payload = await request.body()
    if not _verify_stripe_sig(payload,
                               request.headers.get("stripe-signature", ""),
                               STRIPE_WEBHOOK_SECRET):
        return JSONResponse({"detail": "bad signature"}, status_code=400)
    try:
        event = json.loads(payload)
    except Exception:
        return JSONResponse({"detail": "bad payload"}, status_code=400)
    etype = event.get("type", "")
    obj = (event.get("data") or {}).get("object") or {}
    con = _subs_db()
    try:
        cur = con.execute(
            "INSERT OR IGNORE INTO stripe_events(event_id, type, ts) "
            "VALUES (?,?,?)", (event.get("id", ""), etype, time.time()))
        con.commit()
        if cur.rowcount == 0:
            return {"received": True, "duplicate": True}
        if etype == "checkout.session.completed":
            _on_checkout_completed(con, obj)
        elif etype == "customer.subscription.updated":
            _on_subscription_updated(con, obj)
        elif etype == "customer.subscription.deleted":
            _on_subscription_deleted(con, obj)
        elif etype == "invoice.payment_failed":
            _on_payment_failed(con, obj)
        elif etype == "invoice.paid":
            _on_invoice_paid(con, obj)
        elif etype == "charge.refunded":
            _on_charge_reversed(con, obj, refund=True)
        elif etype == "charge.dispute.created":
            _on_charge_reversed(con, obj)
        con.commit()
    finally:
        con.close()
    return {"received": True}


ACCESS_PAGE = """<!doctype html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SPY BEFORE YOU BUY - Your access</title>
<style>
body{background:#000;color:#fff;font-family:Arial,sans-serif;text-align:center;
padding:64px 24px;margin:0}
h1{font-stretch:condensed;letter-spacing:1px;font-size:25px;margin:0 0 6px;
white-space:nowrap}
.tag{color:#7ec8b4;letter-spacing:4px;font-size:12px;margin-bottom:36px}
p{color:#cfd8d5;max-width:520px;margin:0 auto 28px;line-height:1.55}
a.btn{display:inline-block;background:#5e8f86;color:#fff;text-decoration:none;
padding:14px 30px;border-radius:999px;font-weight:bold;letter-spacing:1px}
.small{color:#7d8a87;font-size:13px;margin-top:26px}
.big{font-size:27px;font-weight:bold;letter-spacing:.5px;margin:0 0 14px}
ol.steps{text-align:left;max-width:520px;margin:0 auto 26px;color:#cfd8d5;
line-height:1.6;padding-left:22px}
ol.steps li{margin-bottom:16px}
ol.steps b{color:#fff}
a.guide{color:#a8ddd2;font-weight:bold;text-decoration:none;
background:rgba(94,143,134,.22);padding:3px 10px;border-radius:999px;
white-space:nowrap}
a.guide:hover{background:rgba(94,143,134,.4)}
</style></head><body>
<h1>SPY BEFORE YOU BUY</h1>
<div class="tag">WAIT. CONFIRM. EXECUTE.</div>
__BODY__
</body></html>"""


_GUIDE_LINE = (
    '<div class="small">Need help setting up? '
    '<a class="guide" href="https://spybeforeyoubuytrading.com/#guide">'
    "Read the step-by-step guide.</a></div>")


_JUNK_NOTE = (
    '<div style="max-width:640px;margin:18px auto 0;background:#f2f5f4;'
    "border:1px solid #e0e8e6;border-radius:12px;padding:12px 16px;"
    "font-size:12.5px;line-height:1.55;color:#5c6b68;display:flex;"
    'gap:10px;align-items:flex-start;text-align:left">'
    '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" '
    'stroke="#1f9d74" stroke-width="2" stroke-linecap="round" '
    'stroke-linejoin="round" aria-hidden="true" '
    'style="flex:none;margin-top:1px"><rect x="2" y="4" width="20" '
    'height="16" rx="2"/><path d="m22 7-10 6L2 7"/></svg>'
    "<span>Your access email is on its way to the email you "
    "just used. It can take a few hours to arrive, so check "
    "your inbox and your junk or spam folder over the next "
    "few hours. If it lands in junk or spam, "
    '<strong style="color:#14201e">mark it Not spam</strong> and '
    "add support@spybeforeyoubuytrading.com to your safe senders "
    "- all your access and account emails come from that "
    "address.</span></div>")


def _access_steps(tv_note=""):
    """The three simple steps every full-plan buyer follows - email
    first (that path survives a lost tab), TradingView second, GEX
    app third. Copy tightened to Justin's wording Nov 1 2026; step 3
    added Dec 22, 2026."""
    return (
        "<p>Your payment worked. Three quick steps and you have "
        "everything:</p>"
        "<ol class=\"steps\">"
        "<li><b>Join the Telegram channel.</b> Your private link is in "
        "an email called \"Your SpyBeforeYouBuy access is ready\" - "
        "tap the link in it to join. Not there in about 20 minutes? "
        "Check your spam folder.</li>"
        "<li><b>Switch on your TradingView indicators.</b> Tap the "
        "button below and enter your username. No account yet? Make a "
        "free one at tradingview.com first, then come back and enter "
        "it the same way. Your indicators are switched on by hand, "
        "so they can take up to 24 hours to appear under "
        "Invite-only scripts.</li>"
        "<li><b>Put the GEX app on your phone.</b> Access is "
        "granted through your Telegram account, so join the channel "
        "in step 1 first - that unlocks your app login. Then follow "
        "the iPhone / Samsung steps "
        "<a href=\"https://spybeforeyoubuytrading.com/gex-heatmap/"
        "#gex-app-install\">here</a>.</li></ol>"
        f"{tv_note}"
        '<a class="btn" href="/tradingview">'
        "ENTER MY TRADINGVIEW USERNAME</a>"
        f'<div class="small">Questions? Email {SUPPORT_EMAIL}</div>'
        f"{_GUIDE_LINE}")


@app.get("/access", response_class=HTMLResponse)
def access_page(session_id: str = ""):
    # Success page (redesign ordered Nov 1 2026): the welcome email is
    # the main path, so this page always lands on clear next steps -
    # never a dead end. When the checkout session resolves, the
    # personal Telegram link is shown here too as a backup.
    row = None
    if session_id:
        con = _subs_db()
        try:
            row = con.execute(
                """SELECT email, plan, status, invite_link, tv_username
                   FROM site_subs
                   WHERE checkout_session_id=?""", (session_id,)).fetchone()
            if row and not row[3] and row[1] != IO_PLAN:
                _ensure_invite(con, row[0])
                con.commit()
                row = con.execute(
                    """SELECT email, plan, status, invite_link,
                       tv_username FROM site_subs
                       WHERE checkout_session_id=?""",
                    (session_id,)).fetchone()
        finally:
            con.close()
    if row and row[1] == IO_PLAN:
        tv_line = (
            f'<div class="small">TradingView username on file: {row[4]} '
            "- your indicators are being switched on.</div>"
            if row[4] else "")
        body = (
            '<div class="big">You are in - your payment worked.</div>'
            "<p>Your plan is TradingView indicators only, so there is "
            "no Telegram link with it. One step left: enter your "
            "TradingView username so I can switch your indicators on. "
            "If you do not have a TradingView account yet, make a free "
            "one at tradingview.com first, then enter your username. "
            "Your indicators are switched on by hand, so they can "
            "take up to 24 hours to appear under Invite-only "
            "scripts.</p>"
            f"{tv_line}"
            '<a class="btn" href="/tradingview">'
            "ENTER MY TRADINGVIEW USERNAME</a>"
            f'<div class="small">Questions? Email {SUPPORT_EMAIL}</div>'
            f'<div class="small">Plan: {row[1]} - {row[0]}</div>'
            f"{_MANAGE_LINE}"
            f"{_SWITCH_LINE}"
            f"{_referral_block(row[0])}"
            f"{_GUIDE_LINE}")
    elif row:
        tv_note = (
            f'<p class="small" style="margin-top:0">TradingView username '
            f"on file: {row[4]} - your indicators are being switched "
            "on.</p>" if row[4] else "")
        personal = ""
        if row[3]:
            code = row[3].split("https://t.me/+", 1)[-1]
            personal = (
                "<p>Your Telegram link is ready right now as well - no "
                "need to wait for the email. It is tied to your "
                "subscription and works once, so keep it to yourself:</p>"
                f'<a class="btn" href="{GATE_BASE}/agree/{code}">'
                "GET MY TELEGRAM ACCESS</a>"
                f'<div class="small">Plan: {row[1]} - {row[0]}</div>')
        portal = (f'<div class="small"><a href="{STRIPE_PORTAL_URL}">'
                  f"Manage or upgrade my subscription</a></div>"
                  if STRIPE_PORTAL_URL else "")
        body = ('<div class="big">You are in.</div>'
                f"{_JUNK_NOTE}"
                f"{personal}{_access_steps(tv_note)}{portal}"
                f"{_MANAGE_LINE}"
                f"{_SWITCH_LINE}"
                f"{_referral_block(row[0])}")
    else:
        body = ('<div class="big">Almost there.</div>'
                f"{_JUNK_NOTE}"
                f"{_access_steps()}{_MANAGE_LINE}{_SWITCH_LINE}")
    return ACCESS_PAGE.replace("__BODY__", body)


TV_GOOD_STATUSES = ("active", "trialing", "lifetime", "past_due")

_TV_FORM = """<p>Website subscribers: enter the email you subscribed with
and your TradingView username. Access is switched on only for active
website subscriptions.</p>
<form method="post" action="/tradingview">
<p><input name="email" type="email" required placeholder="Email you subscribed with"
style="padding:12px 16px;border-radius:8px;border:1px solid #3a4542;background:#111;color:#fff;width:320px;max-width:84vw"></p>
<p><input name="tv_username" type="text" required placeholder="TradingView username (exact)"
style="padding:12px 16px;border-radius:8px;border:1px solid #3a4542;background:#111;color:#fff;width:320px;max-width:84vw"></p>
<p><button class="btn" type="submit" style="border:0;cursor:pointer">SWITCH ON MY INDICATORS</button></p>
</form>
<div class="small">No TradingView account yet? A free one is all you need -
sign up at tradingview.com, then come back with your username.</div>"""


@app.get("/ref/{code}")
def ref_redirect(code: str):
    """A member's personal referral link: resolve the code to a
    paying member and bounce to the referral Monthly Payment
    Link with the code riding as client_reference_id, which the
    checkout webhook reads back for attribution."""
    code = (code or "").strip().upper()
    referrer = None
    con = _subs_db()
    try:
        for (em, st) in con.execute(
                "SELECT email, status FROM site_subs").fetchall():
            if _ref_code(em) == code and st in REF_GOOD:
                referrer = em
                break
    finally:
        con.close()
    link = _referral_link_url() if referrer else None
    if referrer and link:
        sep = "&" if "?" in link else "?"
        return RedirectResponse(
            f"{link}{sep}client_reference_id={code}"
            f"&prefilled_promo_code={REF_PROMO_CODE}",
            status_code=302)
    body = ('<div class="big">That referral link does not look '
            "right.</div><p>Check the link your friend sent you, "
            "or head to the site and pick Monthly from there - "
            "and if you were sent a referral link, ask them to "
            "send it again so the discount applies.</p>"
            f'<div class="small">Questions? Email {SUPPORT_EMAIL}'
            "</div>")
    return HTMLResponse(ACCESS_PAGE.replace("__BODY__", body))


_REF_FORM = """<p>Members: enter the email you subscribed with to get
your personal referral link.</p>
<form method="post" action="/referral">
<p><input name="email" type="email" required placeholder="Email you subscribed with"
style="padding:12px 16px;border-radius:8px;border:1px solid #3a4542;background:#111;color:#fff;width:320px;max-width:84vw"></p>
<p><button class="btn" type="submit" style="border:0;cursor:pointer">GET MY REFERRAL LINK</button></p>
</form>
<p class="small">Give a month, get a month: a friend who joins
Monthly through your link gets their first month for $10 instead
of $20. Once their first payment is 3 days old,
a free month is added to your account and comes off your
next renewal automatically. You can bank up to 12 free months.</p>"""


@app.get("/referral", response_class=HTMLResponse)
def referral_page():
    return ACCESS_PAGE.replace("__BODY__", _REF_FORM)


@app.post("/referral", response_class=HTMLResponse)
async def referral_submit(request: Request):
    from urllib.parse import parse_qs
    form = parse_qs((await request.body()).decode("utf-8", "replace"))
    email = (form.get("email", [""])[0] or "").strip().lower()[:254]
    info = _referral_info(email) if email else None
    if not info:
        body = ('<div class="big">No active membership found.</div>'
                "<p>That email does not match a paying membership. "
                "Referral links are for members - if you just "
                "signed up, give it a minute and try again, and "
                "make sure the email is the one you subscribed "
                "with.</p>" + _REF_FORM)
        return ACCESS_PAGE.replace("__BODY__", body)
    fr = info["friends"]
    joined = fr.get("pending", 0) + fr.get("earned", 0)
    body = (
        '<div class="big">Your referral link</div>'
        f'<p><span id="reflink"><b>{info["link"]}</b></span></p>'
        f'{_referral_share_html(info["link"])}'
        "<p>Share it anywhere. A friend who joins Monthly "
        "through it gets their first month for $10 instead of "
        "$20, and once their first payment is 3 days old, "
        "you bank a free month - it comes off "
        "your next renewal automatically.</p>"
        f'<div class="small">Free months banked: {info["bank"]} '
        f'of 12 - free months earned so far: {info["earned"]} - '
        f"friends joined through your link: {joined}</div>"
        f'<div class="small">Questions? Email {SUPPORT_EMAIL}'
        "</div>")
    return ACCESS_PAGE.replace("__BODY__", body)


@app.post("/referrals/run")
def referrals_run(key: str = ""):
    """Keyed: run the referral earning pass now (the cron calls
    this every 2 hours; a pass with nothing pending is a no-op)."""
    if not _key_ok(key):
        return JSONResponse({"detail": "not found"}, status_code=404)
    return _referral_run()


@app.get("/stripe/referrals")
def stripe_referrals(key: str = ""):
    """Keyed: the full referral ledger - every member's code,
    everyone who joined through it, each referred signup's
    lifecycle stage, and blocked attempts with their reason."""
    if not _key_ok(key):
        return JSONResponse({"detail": "not found"}, status_code=404)
    con = _subs_db()
    try:
        return {"referrals": _referral_ledger(con)}
    finally:
        con.close()


@app.get("/stripe/referral-events")
def stripe_referral_events(key: str = "", since: float = 0):
    """Keyed: referral events at or after `since` (unix seconds)
    for the daily subscriber digest - referred_signup,
    referral_blocked, reward_banked, reward_applied."""
    if not _key_ok(key):
        return JSONResponse({"detail": "not found"}, status_code=404)
    con = _subs_db()
    try:
        return {"events": _referral_events(con, since)}
    finally:
        con.close()


@app.post("/stripe/referral-setup")
def stripe_referral_setup(key: str = ""):
    """Keyed, idempotent: make sure the referral coupon ($10 off
    once) and the referral Monthly Payment Link exist in Stripe,
    copying the live Monthly link's trial and TradingView field.
    Run once at program setup; safe to re-run."""
    if not _key_ok(key):
        return JSONResponse({"detail": "not found"}, status_code=404)
    if not STRIPE_SECRET_KEY:
        return JSONResponse({"detail": "stripe key not configured"},
                            status_code=500)
    out = {}
    try:
        coupons = _stripe_get("coupons?limit=100").get("data") or []
        coupon = next(
            (c for c in coupons
             if (c.get("metadata") or {}).get("sbyb") == "referral10"
             and c.get("valid")), None)
        if not coupon:
            coupon = _stripe_post("coupons", {
                "amount_off": "1000", "currency": "usd",
                "duration": "once",
                "name": "Referral - first month $10 off",
                "metadata[sbyb]": "referral10"})
        out["coupon_id"] = coupon.get("id")
        promos = _stripe_get(
            "promotion_codes?limit=100").get("data") or []
        promo = next(
            (p for p in promos
             if p.get("code") == REF_PROMO_CODE and p.get("active")),
            None)
        if not promo:
            # This account's API version wants the coupon nested
            # under promotion[...] (the flat coupon param is
            # rejected as unknown).
            promo = _stripe_post("promotion_codes", {
                "promotion[type]": "coupon",
                "promotion[coupon]": coupon.get("id"),
                "code": REF_PROMO_CODE,
                "metadata[sbyb]": "referral10"})
        out["promo_code"] = promo.get("code")
        links = _stripe_get("payment_links?limit=100").get("data") or []
        link = next(
            (l for l in links
             if (l.get("metadata") or {}).get("sbyb")
             == "referral_monthly" and l.get("active")), None)
        if not link:
            src = next(
                (l for l in links
                 if (l.get("url") or "").endswith(
                     "14A00i4QC86D0Rq0X1cs806")), None)
            if not src:
                return JSONResponse(
                    {"detail": "monthly source link not found",
                     **out}, status_code=502)
            items = _stripe_get(
                f"payment_links/{src['id']}/line_items?limit=10"
            ).get("data") or []
            price_id = (items[0].get("price") or {}).get("id") \
                if items else None
            if not price_id:
                return JSONResponse(
                    {"detail": "monthly price not found", **out},
                    status_code=502)
            src_full = _stripe_get(f"payment_links/{src['id']}")
            fields = {
                "line_items[0][price]": price_id,
                "line_items[0][quantity]": "1",
                "metadata[sbyb]": "referral_monthly",
                "allow_promotion_codes": "true"}
            sd = src_full.get("subscription_data") or {}
            if sd.get("trial_period_days"):
                fields["subscription_data[trial_period_days]"] = \
                    str(sd["trial_period_days"])
            for i, cf in enumerate(
                    src_full.get("custom_fields") or []):
                fields[f"custom_fields[{i}][key]"] = cf.get("key")
                label = cf.get("label") or {}
                fields[f"custom_fields[{i}][label][type]"] = "custom"
                fields[f"custom_fields[{i}][label][custom]"] = \
                    label.get("custom") or ""
                fields[f"custom_fields[{i}][type]"] = \
                    cf.get("type") or "text"
                if cf.get("optional"):
                    fields[f"custom_fields[{i}][optional]"] = "true"
            link = _stripe_post("payment_links", fields)
        out["link_id"] = link.get("id")
        out["link_url"] = link.get("url")
        if link.get("url"):
            _REF_LINK_CACHE.update(
                {"url": link["url"], "ts": time.time()})
        return out
    except Exception as e:
        return JSONResponse(
            {"detail": f"stripe setup failed: {e}", **out},
            status_code=502)


@app.post("/stripe/notrial-setup")
def stripe_notrial_setup(payload: dict = None, key: str = ""):
    """Keyed, idempotent (Dec 7 2026, Justin's order - free trials
    removed everywhere): create a NO-TRIAL Monthly Payment Link
    copying the live Monthly link's price, TradingView custom
    field, promo-code setting and confirmation behaviour; create a
    matching no-trial referral link (metadata sbyb=referral_monthly,
    notrial=1) and deactivate the old referral links. The old
    Monthly link is deactivated only when the caller passes
    {"deactivate_monthly_id": "<old link id>"} - the swap runs the
    create first, repoints the site and PROMO_PLANS, then calls
    again to deactivate, so checkout never points at a dead link.
    Safe to re-run: existing notrial links are reused."""
    if not _key_ok(key):
        return JSONResponse({"detail": "not found"}, status_code=404)
    if not STRIPE_SECRET_KEY:
        return JSONResponse({"detail": "stripe key not configured"},
                            status_code=500)
    payload = payload or {}
    out = {}
    try:
        links = _stripe_get("payment_links?limit=100").get("data") or []

        def _copy_fields(src_full, items):
            price_id = (items[0].get("price") or {}).get("id") \
                if items else None
            if not price_id:
                raise RuntimeError("source link has no priced item")
            fields = {
                "line_items[0][price]": price_id,
                "line_items[0][quantity]": "1",
                "allow_promotion_codes": "true"
                if src_full.get("allow_promotion_codes") else "false"}
            for i, cf in enumerate(src_full.get("custom_fields")
                                   or []):
                fields[f"custom_fields[{i}][key]"] = cf.get("key")
                label = cf.get("label") or {}
                fields[f"custom_fields[{i}][label][type]"] = "custom"
                fields[f"custom_fields[{i}][label][custom]"] = \
                    label.get("custom") or ""
                fields[f"custom_fields[{i}][type]"] = \
                    cf.get("type") or "text"
                if cf.get("optional"):
                    fields[f"custom_fields[{i}][optional]"] = "true"
            ac = src_full.get("after_completion") or {}
            if ac.get("type") == "hosted_confirmation":
                fields["after_completion[type]"] = \
                    "hosted_confirmation"
                msg = (ac.get("hosted_confirmation") or {}).get(
                    "custom_message")
                if msg:
                    fields["after_completion[hosted_confirmation]"
                           "[custom_message]"] = msg
            elif ac.get("type") == "redirect":
                rurl = (ac.get("redirect") or {}).get("url")
                if rurl:
                    fields["after_completion[type]"] = "redirect"
                    fields["after_completion[redirect][url]"] = rurl
            return fields

        src_link = next(
            (l for l in links
             if l.get("id") == PROMO_PLANS["monthly"]["link_id"]),
            None)
        if not src_link:
            src_link = next(
                (l for l in links
                 if (l.get("url") or "").endswith(
                     "14A00i4QC86D0Rq0X1cs806")), None)
        if not src_link:
            return JSONResponse(
                {"detail": "monthly source link not found", **out},
                status_code=502)
        out["src_monthly_id"] = src_link.get("id")
        out["src_trial_days"] = (
            src_link.get("subscription_data") or {}).get(
                "trial_period_days")
        new_monthly = next(
            (l for l in links
             if (l.get("metadata") or {}).get("sbyb")
             == "monthly_notrial" and l.get("active")), None)
        if not new_monthly:
            src_full = _stripe_get(
                f"payment_links/{src_link['id']}")
            items = _stripe_get(
                f"payment_links/{src_link['id']}/line_items?limit=10"
            ).get("data") or []
            fields = _copy_fields(src_full, items)
            fields["metadata[sbyb]"] = "monthly_notrial"
            new_monthly = _stripe_post("payment_links", fields)
        out["new_monthly_id"] = new_monthly.get("id")
        out["new_monthly_url"] = new_monthly.get("url")
        check = _stripe_get(f"payment_links/{new_monthly['id']}")
        out["new_monthly_trial_days"] = (
            check.get("subscription_data") or {}).get(
                "trial_period_days")
        out["new_monthly_custom_fields"] = [
            (cf.get("label") or {}).get("custom")
            for cf in check.get("custom_fields") or []]
        out["new_monthly_allow_promo"] = check.get(
            "allow_promotion_codes")
        out["new_monthly_after_completion"] = (
            check.get("after_completion") or {}).get("type")
        out["src_confirmation_message"] = (
            (src_link.get("after_completion") or {}).get(
                "hosted_confirmation") or {}).get("custom_message")
        out["new_confirmation_message"] = (
            (check.get("after_completion") or {}).get(
                "hosted_confirmation") or {}).get("custom_message")
        others = {}
        for _pn, _pp in PROMO_PLANS.items():
            if _pn == "monthly":
                continue
            _ol = _stripe_get(f"payment_links/{_pp['link_id']}")
            others[_pn] = (
                (_ol.get("after_completion") or {}).get(
                    "hosted_confirmation") or {}).get("custom_message")
        out["other_confirmation_messages"] = others
        new_ref = next(
            (l for l in links
             if (l.get("metadata") or {}).get("sbyb")
             == "referral_monthly"
             and (l.get("metadata") or {}).get("notrial") == "1"
             and l.get("active")), None)
        if not new_ref:
            nm_full = _stripe_get(f"payment_links/{new_monthly['id']}")
            nm_items = _stripe_get(
                f"payment_links/{new_monthly['id']}"
                "/line_items?limit=10").get("data") or []
            rfields = _copy_fields(nm_full, nm_items)
            rfields["metadata[sbyb]"] = "referral_monthly"
            rfields["metadata[notrial]"] = "1"
            new_ref = _stripe_post("payment_links", rfields)
        out["new_referral_id"] = new_ref.get("id")
        out["new_referral_url"] = new_ref.get("url")
        deact = []
        for l in links:
            if (l.get("metadata") or {}).get("sbyb") \
                    == "referral_monthly" and l.get("active") \
                    and l.get("id") != new_ref.get("id"):
                _stripe_post(f"payment_links/{l['id']}",
                             {"active": "false"})
                deact.append(l.get("id"))
        out["old_referrals_deactivated"] = deact
        cm = payload.get("confirmation_message")
        if cm:
            upd = {
                "after_completion[type]": "hosted_confirmation",
                "after_completion[hosted_confirmation]"
                "[custom_message]": cm}
            for _lid in payload.get(
                    "confirmation_link_ids",
                    [new_monthly["id"], new_ref["id"]]):
                _stripe_post(f"payment_links/{_lid}", upd)
            out["confirmation_message_set"] = True
        want = payload.get("deactivate_monthly_id")
        if want and want != new_monthly.get("id"):
            _stripe_post(f"payment_links/{want}",
                         {"active": "false"})
            out["monthly_deactivated"] = want
        if new_ref.get("url"):
            _REF_LINK_CACHE.update(
                {"url": new_ref["url"], "ts": time.time()})
        return out
    except Exception as e:
        return JSONResponse(
            {"detail": f"notrial setup failed: {e}", **out},
            status_code=502)


@app.post("/stripe/trial-restore")
def stripe_trial_restore(payload: dict = None, key: str = ""):
    """Keyed (Dec 9 2026, Justin's order - the 3-day free trial is
    BACK on Monthly only): reactivate the pre-Dec-7 Monthly link
    (cs800, 3-day trial already configured) and the pre-Dec-7
    referral link (cs805, trial + REF10). Call again with
    {"deactivate": ["<plink id>", ...]} to deactivate the Dec 7
    no-trial links (cs806 / cs807) once the site points at the
    trial links. Reports the live settings of both restored links
    so the caller can verify the trial before switching traffic."""
    if not _key_ok(key):
        return JSONResponse({"detail": "not found"}, status_code=404)
    if not STRIPE_SECRET_KEY:
        return JSONResponse({"detail": "stripe key not configured"},
                            status_code=500)
    payload = payload or {}
    out = {}
    MONTHLY_TRIAL_ID = "plink_1UWiKEAK6giYlerxHKeQ984B"
    REFERRAL_TRIAL_ID = "plink_1UZFvvAK6giYlerx82HaYR8V"
    try:
        for lid, label in ((MONTHLY_TRIAL_ID, "monthly"),
                           (REFERRAL_TRIAL_ID, "referral")):
            cur = _stripe_get(f"payment_links/{lid}")
            if not cur.get("active"):
                cur = _stripe_post(f"payment_links/{lid}",
                                   {"active": "true"})
            out[f"{label}_id"] = cur.get("id")
            out[f"{label}_url"] = cur.get("url")
            out[f"{label}_active"] = cur.get("active")
            out[f"{label}_trial_days"] = (
                cur.get("subscription_data") or {}).get(
                    "trial_period_days")
            out[f"{label}_allow_promo"] = cur.get(
                "allow_promotion_codes")
            out[f"{label}_custom_fields"] = [
                (cf.get("label") or {}).get("custom")
                for cf in cur.get("custom_fields") or []]
            out[f"{label}_confirmation_message"] = (
                (cur.get("after_completion") or {}).get(
                    "hosted_confirmation") or {}).get("custom_message")
        _REF_LINK_CACHE.update(
            {"url": out.get("referral_url"), "ts": time.time()})
        deact = []
        for lid in payload.get("deactivate") or []:
            if lid in (MONTHLY_TRIAL_ID, REFERRAL_TRIAL_ID):
                continue
            _stripe_post(f"payment_links/{lid}", {"active": "false"})
            chk = _stripe_get(f"payment_links/{lid}")
            deact.append({"id": lid, "active": chk.get("active"),
                          "url": chk.get("url")})
        out["deactivated"] = deact
        return out
    except Exception as e:
        return JSONResponse(
            {"detail": f"trial restore failed: {e}", **out},
            status_code=502)


# ---------- recurring random promos (Justin's program, Nov 13 2026) ----------
# Every other week, one promo: 10% or 15% off the FIRST payment on
# Monthly, Quarterly, Yearly and Lifetime (duration=once coupons
# restricted to the shared membership product; plan scope is set by
# which Payment Links accept codes). Indicators Only is excluded;
# Lifetime joined the program on Justin's order Nov 20 2026 (it
# stays final sale on refunds - promos only). The referral REF10
# path is separate and untouched. Stripe itself is
# the state store (promotion code active flag + expires_at backstop),
# so a redeploy cannot resurrect or lose a promo. The site banner
# reads the public GET /promo/state; the site-promo-machine cron
# flips codes through the keyed endpoints below.
PROMO_CODES = {10: "SAVE10", 15: "SAVE15", 20: "SAVE20", 25: "SAVE25",
               30: "SAVE30", 40: "SAVE40", 50: "SAVE50"}
# Tiered flash sale (Justin's order Dec 12, 2026): each plan gets its
# own percent, all four codes live at once. All plans share ONE Stripe
# product, so coupons cannot be locked per-plan; instead each code
# carries a restrictions[minimum_amount] floor (cents) so a bigger
# code can never apply to a cheaper plan than its tier:
# SAVE25 no floor (Monthly), SAVE30 >= $45 (blocks Monthly),
# SAVE40 >= $150 (blocks Monthly/Quarterly), SAVE50 >= $500
# (Lifetime only). Cross-use can never beat the intended tier.
TIERED_PLAN_PCT = {"monthly": 25, "quarterly": 30,
                   "yearly": 40, "lifetime": 50}
TIERED_MIN_CENTS = {25: 0, 30: 4500, 40: 15000, 50: 50000}
TIERED_BANNER = ("FLASH SALE: 25-50% OFF. The longer you commit, "
                 "the more you save. Lifetime half price. "
                 "Ends tonight.")
PROMO_PLANS = {
    "monthly": {
        "link_id": "plink_1UpTffAK6giYlerxsmm4RrdI",
        "price_id": "price_1UWo3AAK6giYlerxRkrK2dqN",
        "url": "https://buy.stripe.com/5kQ6oGerc2Mj57GgVZcs809"},
    "quarterly": {
        "link_id": "plink_1UWiLDAK6giYlerxmsrkVKwR",
        "price_id": "price_1UWiGQAK6giYlerxF8hY4i74",
        "url": "https://buy.stripe.com/9B6bJ06YK72z43C9txcs801"},
    "yearly": {
        "link_id": "plink_1UWiMLAK6giYlerxVA0WjXF1",
        "price_id": "price_1UWiGQAK6giYlerxTHlDrB38",
        "url": "https://buy.stripe.com/3cIfZg6YK0EbdEc5dhcs802"},
    "lifetime": {
        "link_id": "plink_1UWiNIAK6giYlerxqVSiaUfY",
        "price_id": "price_1UWiGQAK6giYlerxyHEKdkzE",
        "url": "https://buy.stripe.com/aFaaEWbf04Ur7fO0X1cs803"},
}
_PROMO_STATE_CACHE = {"data": None, "ts": 0.0}

_PRICE_PLAN = {"price_1UWiGQAK6giYlerxdra2TD2c": "Monthly"}
for _pname, _p in PROMO_PLANS.items():
    _PRICE_PLAN[_p["price_id"]] = {
        "monthly": "Monthly", "quarterly": "Quarterly",
        "yearly": "Yearly", "lifetime": "Lifetime"}[_pname]


def _plan_for_subscription_price(sub_id):
    """Fallback plan resolution (Dec 7 2026): fetch the subscription
    and map its price id to a plan. Used when a checkout session
    carries no plan metadata and its payment-link id / amount are
    not in STRIPE_PLAN_MAP - e.g. after a Payment Link is replaced
    (the no-trial Monthly swap) while the prices stay the same."""
    if not STRIPE_SECRET_KEY or SBYB_TEST_MODE:
        return None
    try:
        req = urllib.request.Request(
            f"https://api.stripe.com/v1/subscriptions/{sub_id}")
        req.add_header("Authorization", f"Bearer {STRIPE_SECRET_KEY}")
        sub = json.loads(urllib.request.urlopen(req, timeout=15).read())
        items = (sub.get("items") or {}).get("data") or []
        if items:
            price_id = (items[0].get("price") or {}).get("id")
            if price_id in _PRICE_PLAN:
                return _PRICE_PLAN[price_id]
    except Exception as e:
        print(f"[stripe] price plan lookup failed for {sub_id}: {e}",
              flush=True)
    return None


def _promo_all_codes():
    return _stripe_get("promotion_codes?limit=100").get("data") or []


def _promo_floor(promo):
    return ((promo.get("restrictions") or {})
            .get("minimum_amount") or 0)


def _promo_find_code(code_str, floor=0):
    """Find a promotion code by name AND minimum-amount floor.
    Tiered-flash codes are floored variants (SAVE30 >= $45 etc.);
    the single-code program uses the unrestricted variants. Stripe
    allows duplicate code strings, so the floor is part of the
    identity - exactly one variant per name is ever active."""
    promos = _promo_all_codes()
    return next((p for p in promos if p.get("code") == code_str
                 and int(_promo_floor(p)) == int(floor)), None)


def _promo_state(force=False):
    """Live promo state derived from Stripe. Cached 60 seconds.
    A code counts as live only when it is active and unexpired."""
    now = time.time()
    if (not force and _PROMO_STATE_CACHE["data"] is not None
            and now - _PROMO_STATE_CACHE["ts"] < 60):
        return _PROMO_STATE_CACHE["data"]
    state = {"active": False}
    # Tiered flash first: live only when ALL FOUR tier codes are
    # active, unexpired and stamped sbyb_mode=tiered. A partial
    # tiered set reads as no promo (fail-closed), never as a
    # single-code sale at the wrong percent.
    tier_live = {}
    for plan, pct in TIERED_PLAN_PCT.items():
        promo = _promo_find_code(PROMO_CODES[pct],
                                 TIERED_MIN_CENTS[pct])
        if not promo or not promo.get("active"):
            tier_live = None
            break
        md = promo.get("metadata") or {}
        if md.get("sbyb_mode") != "tiered":
            tier_live = None
            break
        exp = promo.get("expires_at")
        if not exp:
            raw = md.get("sbyb_ends_at")
            exp = int(raw) if raw else None
        if exp and exp <= now:
            tier_live = None
            break
        tier_live[plan] = {"percent": pct, "code": PROMO_CODES[pct],
                           "ends_at": exp}
    if tier_live:
        ends = min(v["ends_at"] for v in tier_live.values()
                   if v["ends_at"])
        state = {"active": True, "mode": "tiered", "ends_at": ends,
                 "tiers": tier_live, "banner": TIERED_BANNER}
        _PROMO_STATE_CACHE.update({"data": state, "ts": now})
        return state
    for pct, code_str in PROMO_CODES.items():
        promo = _promo_find_code(code_str)
        if not promo or not promo.get("active"):
            continue
        if (promo.get("metadata") or {}).get("sbyb_mode") == "tiered":
            continue
        # Window end: the code's own expires_at when set, else the
        # ends_at stamped into its metadata at activation (this API
        # version will not update expires_at after creation, so the
        # metadata stamp is the backstop - past it, the promo reads
        # as off even if a deactivation is ever missed).
        exp = promo.get("expires_at")
        if not exp:
            raw = (promo.get("metadata") or {}).get("sbyb_ends_at")
            exp = int(raw) if raw else None
        if exp and exp <= now:
            continue
        state = {"active": True, "percent": pct, "code": code_str,
                 "ends_at": exp}
        break
    _PROMO_STATE_CACHE.update({"data": state, "ts": now})
    return state


@app.get("/promo/state")
@app.get("/sale/state")
def promo_state():
    """Public read for the site banner. Fail-closed: any error, or no
    live promo, returns {"active": false} and the site shows nothing.
    /sale/state is a neutral alias (added Nov 25, 2026): ad blockers
    in some visitors' browsers kill requests to URLs containing
    "promo", so the site banner reads this path instead. Identical
    JSON either way; /promo/state keeps working for everything else."""
    try:
        if not STRIPE_SECRET_KEY:
            return {"active": False}
        state = _promo_state()
        if not state.get("active"):
            return {"active": False}
        if state.get("mode") == "tiered":
            return {
                "active": True,
                "mode": "tiered",
                "ends_at": state.get("ends_at"),
                "banner": state.get("banner"),
                "tiers": {plan: {"percent": t["percent"],
                                 "code": t["code"]}
                          for plan, t in state["tiers"].items()},
                "checkout": {
                    plan: (f"{PROMO_PLANS[plan]['url']}"
                           f"?prefilled_promo_code={t['code']}")
                    for plan, t in state["tiers"].items()},
            }
        code = state["code"]
        return {
            "active": True,
            "percent": state["percent"],
            "code": code,
            "ends_at": state.get("ends_at"),
            "checkout": {
                name: f"{p['url']}?prefilled_promo_code={code}"
                for name, p in PROMO_PLANS.items()},
        }
    except Exception:
        return {"active": False}


@app.options("/promo/state")
@app.options("/sale/state")
def promo_state_options():
    """CORS preflight for the marketing site's cross-origin fetch
    (fix Nov 18, 2026: without this the preflight got a 405 and every
    browser blocked the fetch, so the promo banner never rendered).
    /sale/state covered too - it is the alias the banner now uses."""
    return JSONResponse({}, status_code=200, headers={
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Methods": "GET, OPTIONS",
        "Access-Control-Allow-Headers": "*",
        "Access-Control-Max-Age": "86400",
    })


@app.options("/free-levels/signup")
def free_levels_signup_options():
    """CORS preflight for the marketing site's free-levels signup
    form (fix Nov 25, 2026: the endpoint shipped Nov 23 without
    one, so the preflight got a 405 and browsers blocked the
    form's fetch - same failure as /promo/state on Nov 18)."""
    return JSONResponse({}, status_code=200, headers={
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Methods": "POST, OPTIONS",
        "Access-Control-Allow-Headers": "*",
        "Access-Control-Max-Age": "86400",
    })


@app.middleware("http")
async def _promo_state_cors(request, call_next):
    """The marketing site (spybeforeyoubuytrading.com) fetches
    /promo/state cross-origin. The endpoint is public and
    non-sensitive, so allow any origin - on this route only.
    /free-levels/signup is the same shape (public signup form on
    the marketing site) and gets the same treatment."""
    resp = await call_next(request)
    if request.url.path in ("/promo/state", "/sale/state", "/free-levels/signup"):
        resp.headers["Access-Control-Allow-Origin"] = "*"
    return resp


@app.post("/promo/setup")
def promo_setup(key: str = ""):
    """Keyed, idempotent: create the first-payment coupons for
    every percent in PROMO_CODES (restricted to the shared
    membership product), their promotion codes (created inactive),
    and make the plan Payment Links (Monthly/Quarterly/Yearly/
    Lifetime) accept promotion codes."""
    if not _key_ok(key):
        return JSONResponse({"detail": "not found"}, status_code=404)
    if not STRIPE_SECRET_KEY:
        return JSONResponse({"detail": "stripe key not configured"},
                            status_code=500)
    out = {"coupons": {}, "codes": {}, "links": {}, "link_errors": {}}
    try:
        products = []
        for name, p in PROMO_PLANS.items():
            price = _stripe_get(f"prices/{p['price_id']}")
            prod = price.get("product")
            out.setdefault("products", {})[name] = prod
            if prod and prod not in products:
                products.append(prod)
        out["product_ids"] = products
        coupons = _stripe_get("coupons?limit=100").get("data") or []
        for pct, code_str in PROMO_CODES.items():
            tag = f"promo{pct}"
            coupon = next(
                (c for c in coupons
                 if (c.get("metadata") or {}).get("sbyb") == tag
                 and c.get("valid")), None)
            if not coupon:
                fields = {
                    "percent_off": str(pct), "duration": "once",
                    "name": f"Promo - {pct}% off first payment",
                    "metadata[sbyb]": tag}
                for i, prod in enumerate(products):
                    fields[f"applies_to[products][{i}]"] = prod
                coupon = _stripe_post("coupons", fields)
            out["coupons"][str(pct)] = coupon.get("id")
            promo = _promo_find_code(code_str)
            if not promo:
                promo = _stripe_post("promotion_codes", {
                    "promotion[type]": "coupon",
                    "promotion[coupon]": coupon.get("id"),
                    "code": code_str, "active": "false",
                    "metadata[sbyb]": tag})
            out["codes"][code_str] = {
                "id": promo.get("id"), "active": promo.get("active")}
        for name, p in PROMO_PLANS.items():
            try:
                link = _stripe_get(f"payment_links/{p['link_id']}")
                if not link.get("allow_promotion_codes"):
                    link = _stripe_post(
                        f"payment_links/{p['link_id']}",
                        {"allow_promotion_codes": "true"})
                out["links"][name] = link.get("allow_promotion_codes")
            except Exception as e:
                out["link_errors"][name] = str(e)[:200]
        return out
    except Exception as e:
        return JSONResponse(
            {"detail": f"promo setup failed: {e}", **out},
            status_code=502)


@app.post("/promo/activate")
def promo_activate(payload: dict, key: str = ""):
    """Keyed: switch one promo code on (the UNRESTRICTED variant, so
    it discounts every plan), with the window end stamped in
    metadata as backstop, and every other code variant off -
    including any floored tiered variants."""
    if not _key_ok(key):
        return JSONResponse({"detail": "not found"}, status_code=404)
    if not STRIPE_SECRET_KEY:
        return JSONResponse({"detail": "stripe key not configured"},
                            status_code=500)
    pct = payload.get("percent")
    ends_at = payload.get("ends_at")
    if pct not in PROMO_CODES or not ends_at:
        return JSONResponse(
            {"detail": "percent (one of PROMO_CODES) and ends_at required"},
            status_code=400)
    try:
        target = _promo_find_code(PROMO_CODES[pct], 0)
        if not target:
            return JSONResponse(
                {"detail": f"promo code {PROMO_CODES[pct]} missing - "
                           f"run /promo/setup first"},
                status_code=409)
        for promo in _promo_all_codes():
            if promo.get("code") not in PROMO_CODES.values():
                continue
            if promo["id"] == target["id"]:
                _stripe_post(f"promotion_codes/{promo['id']}", {
                    "active": "true",
                    "metadata[sbyb_ends_at]": str(int(ends_at)),
                    "metadata[sbyb_mode]": ""})
            elif promo.get("active"):
                _stripe_post(f"promotion_codes/{promo['id']}", {
                    "active": "false", "metadata[sbyb_mode]": ""})
        _PROMO_STATE_CACHE.update({"data": None, "ts": 0.0})
        return {"ok": True, "state": _promo_state(force=True)}
    except Exception as e:
        return JSONResponse({"detail": f"activate failed: {e}"},
                            status_code=502)


@app.post("/promo/create-code")
def promo_create_code(payload: dict, key: str = ""):
    """Keyed utility: create a promotion code for an existing promo
    percent, optionally with a minimum-amount restriction set at
    creation (Stripe rejects restriction updates on existing codes
    in this API version). Returns the created code or the Stripe
    error verbatim."""
    if not _key_ok(key):
        return JSONResponse({"detail": "not found"}, status_code=404)
    if not STRIPE_SECRET_KEY:
        return JSONResponse({"detail": "stripe key not configured"},
                            status_code=500)
    pct = payload.get("percent")
    code_str = (payload.get("code") or "").strip()
    if pct not in PROMO_CODES or not code_str:
        return JSONResponse(
            {"detail": "percent (one of PROMO_CODES) and code "
                       "required"}, status_code=400)
    try:
        coupons = _stripe_get("coupons?limit=100").get("data") or []
        coupon = next(
            (c for c in coupons
             if (c.get("metadata") or {}).get("sbyb") == f"promo{pct}"
             and c.get("valid")), None)
        if not coupon:
            return JSONResponse(
                {"detail": f"coupon promo{pct} missing"},
                status_code=409)
        fields = {"promotion[type]": "coupon",
                  "promotion[coupon]": coupon["id"],
                  "code": code_str, "active": "false",
                  "metadata[sbyb]": f"promo{pct}"}
        floor = payload.get("minimum_amount")
        if floor:
            fields["restrictions[minimum_amount]"] = str(int(floor))
            fields["restrictions[minimum_amount_currency]"] = "usd"
        promo = _stripe_post("promotion_codes", fields)
        return {"ok": True, "id": promo.get("id"),
                "code": promo.get("code"),
                "active": promo.get("active"),
                "restrictions": promo.get("restrictions")}
    except Exception as e:
        return JSONResponse({"detail": f"create-code failed: {e}"},
                            status_code=502)


@app.post("/promo/tiered-activate")
def promo_tiered_activate(payload: dict, key: str = ""):
    """Keyed: launch the tiered flash (25/30/40/50 by plan).
    Restrictions are immutable after creation in this Stripe API
    version, so the tier codes are floored VARIANTS of SAVE30/40/50
    (created here if missing, floor verified on readback) plus the
    unrestricted SAVE25. Every other promo code - including the
    unrestricted SAVE30/40/50 - is switched off, so exactly one
    variant per name is active and a prefilled code can only ever
    resolve to the floored one. If a floor cannot be created and
    verified, nothing is activated."""
    if not _key_ok(key):
        return JSONResponse({"detail": "not found"}, status_code=404)
    if not STRIPE_SECRET_KEY:
        return JSONResponse({"detail": "stripe key not configured"},
                            status_code=500)
    ends_at = payload.get("ends_at")
    if not ends_at:
        return JSONResponse({"detail": "ends_at required"},
                            status_code=400)
    try:
        tier = {}
        for pct, floor in TIERED_MIN_CENTS.items():
            promo = _promo_find_code(PROMO_CODES[pct], floor)
            if not promo and floor:
                made = promo_create_code(
                    {"percent": pct, "code": PROMO_CODES[pct],
                     "minimum_amount": floor}, key=key)
                if isinstance(made, JSONResponse):
                    return JSONResponse(
                        {"detail": "tiered floor creation failed, "
                                   "nothing activated"},
                        status_code=502)
                promo = _promo_find_code(PROMO_CODES[pct], floor)
            if not promo or int(_promo_floor(promo)) != int(floor):
                return JSONResponse(
                    {"detail": f"floored {PROMO_CODES[pct]} "
                               f"(>={floor}) unavailable, nothing "
                               f"activated"}, status_code=502)
            tier[pct] = promo
        tier_ids = {p["id"] for p in tier.values()}
        for promo in _promo_all_codes():
            if promo.get("code") not in PROMO_CODES.values():
                continue
            if promo["id"] in tier_ids:
                _stripe_post(f"promotion_codes/{promo['id']}", {
                    "active": "true",
                    "metadata[sbyb_ends_at]": str(int(ends_at)),
                    "metadata[sbyb_mode]": "tiered"})
            elif promo.get("active"):
                _stripe_post(f"promotion_codes/{promo['id']}", {
                    "active": "false", "metadata[sbyb_mode]": ""})
        _PROMO_STATE_CACHE.update({"data": None, "ts": 0.0})
        return {"ok": True,
                "floors_cents": {PROMO_CODES[p]: f for p, f in
                                 TIERED_MIN_CENTS.items()},
                "state": _promo_state(force=True)}
    except Exception as e:
        return JSONResponse(
            {"detail": f"tiered activate failed: {e}"},
            status_code=502)


@app.post("/promo/verify-checkout")
def promo_verify_checkout(payload: dict, key: str = ""):
    """Keyed verification: create a Stripe Checkout Session for a
    plan price with a named ACTIVE promotion code applied, report
    the totals, then expire the session immediately. No purchase,
    no customer. Used to prove tiered-flash prices and that floored
    codes are rejected on cheaper plans."""
    if not _key_ok(key):
        return JSONResponse({"detail": "not found"}, status_code=404)
    if not STRIPE_SECRET_KEY:
        return JSONResponse({"detail": "stripe key not configured"},
                            status_code=500)
    plan = payload.get("plan")
    code_str = (payload.get("code") or "").strip()
    if plan not in PROMO_PLANS or not code_str:
        return JSONResponse({"detail": "plan and code required"},
                            status_code=400)
    try:
        promo = next((p for p in _promo_all_codes()
                      if p.get("code") == code_str
                      and p.get("active")), None)
        if not promo:
            return {"ok": False, "plan": plan, "code": code_str,
                    "error": "no active code with that name"}
        mode = "payment" if plan == "lifetime" else "subscription"
        fields = {
            "mode": mode,
            "line_items[0][price]": PROMO_PLANS[plan]["price_id"],
            "line_items[0][quantity]": "1",
            "discounts[0][promotion_code]": promo["id"],
            "success_url": "https://spybeforeyoubuytrading.com/",
            "cancel_url": "https://spybeforeyoubuytrading.com/",
            "metadata[sbyb]": "promo-verify",
        }
        try:
            sess = _stripe_post("checkout/sessions", fields)
        except Exception as e:
            return {"ok": False, "plan": plan, "code": code_str,
                    "floor_cents": int(_promo_floor(promo)),
                    "error": str(e)[:300]}
        price = _stripe_get(
            f"prices/{PROMO_PLANS[plan]['price_id']}")
        link_items = _stripe_get(
            f"payment_links/{PROMO_PLANS[plan]['link_id']}"
            f"/line_items?limit=5").get("data") or []
        out = {"ok": True, "plan": plan, "code": code_str,
               "price_unit_amount": price.get("unit_amount"),
               "price_currency": price.get("currency"),
               "link_line_items": [
                   {"price": (li.get("price") or {}).get("id"),
                    "unit_amount": (li.get("price") or {})
                    .get("unit_amount"),
                    "amount_total": li.get("amount_total")}
                   for li in link_items],
               "floor_cents": int(_promo_floor(promo)),
               "amount_subtotal": sess.get("amount_subtotal"),
               "amount_total": sess.get("amount_total"),
               "amount_discount": ((sess.get("total_details")
                                    or {}).get("amount_discount"))}
        try:
            _stripe_post(f"checkout/sessions/{sess['id']}/expire", {})
            out["expired"] = True
        except Exception as e:
            out["expired"] = False
            out["expire_error"] = str(e)[:200]
        return out
    except Exception as e:
        return JSONResponse(
            {"detail": f"verify-checkout failed: {e}"},
            status_code=502)


@app.post("/promo/tiered-deactivate")
def promo_tiered_deactivate(key: str = ""):
    """Keyed: end the tiered flash - every promo code variant off,
    mode stamps cleared. Floors stay on the tier variants (they are
    immutable and those variants are tier-only); the unrestricted
    variants remain for the single-code program."""
    if not _key_ok(key):
        return JSONResponse({"detail": "not found"}, status_code=404)
    if not STRIPE_SECRET_KEY:
        return JSONResponse({"detail": "stripe key not configured"},
                            status_code=500)
    try:
        for promo in _promo_all_codes():
            if promo.get("code") not in PROMO_CODES.values():
                continue
            if promo.get("active"):
                _stripe_post(f"promotion_codes/{promo['id']}", {
                    "active": "false", "metadata[sbyb_mode]": ""})
        _PROMO_STATE_CACHE.update({"data": None, "ts": 0.0})
        return {"ok": True, "state": _promo_state(force=True)}
    except Exception as e:
        return JSONResponse(
            {"detail": f"tiered deactivate failed: {e}"},
            status_code=502)


@app.post("/promo/deactivate")
def promo_deactivate(key: str = ""):
    """Keyed: switch both promo codes off."""
    if not _key_ok(key):
        return JSONResponse({"detail": "not found"}, status_code=404)
    if not STRIPE_SECRET_KEY:
        return JSONResponse({"detail": "stripe key not configured"},
                            status_code=500)
    try:
        for promo in _promo_all_codes():
            if promo.get("code") not in PROMO_CODES.values():
                continue
            if promo.get("active"):
                _stripe_post(f"promotion_codes/{promo['id']}", {
                    "active": "false", "metadata[sbyb_mode]": ""})
        _PROMO_STATE_CACHE.update({"data": None, "ts": 0.0})
        return {"ok": True, "state": _promo_state(force=True)}
    except Exception as e:
        return JSONResponse({"detail": f"deactivate failed: {e}"},
                            status_code=502)


@app.get("/tradingview", response_class=HTMLResponse)
def tv_claim_page():
    return ACCESS_PAGE.replace("__BODY__", _TV_FORM)


@app.post("/tradingview", response_class=HTMLResponse)
async def tv_claim_submit(request: Request):
    from urllib.parse import parse_qs
    form = parse_qs((await request.body()).decode("utf-8", "replace"))
    email = (form.get("email", [""])[0] or "").strip().lower()[:254]
    tv = (form.get("tv_username", [""])[0] or "").strip().lstrip("@")[:64]
    matched = 0
    if email and tv:
        con = _subs_db()
        try:
            row = con.execute(
                "SELECT status FROM site_subs WHERE email=?",
                (email,)).fetchone()
            if row and row[0] in TV_GOOD_STATUSES:
                matched = 1
                con.execute(
                    """UPDATE site_subs SET tv_username=?, updated_ts=?
                       WHERE email=?""", (tv, time.time(), email))
                # A TradingView username becoming known later joins
                # the identity registry under the same trial/refund
                # stamps, so it cannot be used to dodge them.
                _link_tv_key(con, email, tv)
            con.execute(
                "INSERT INTO tv_claims VALUES(?,?,?,?)",
                (email, tv, matched, time.time()))
            con.commit()
        finally:
            con.close()
    # Same answer either way: the page never reveals whether an email
    # belongs to a subscriber.
    body = ("<p>Thanks - if that email matches an active website "
            "subscription, the indicators will be switched on for that "
            "TradingView username. They appear in TradingView under "
            "Indicators, then Invite-only scripts.</p>")
    return ACCESS_PAGE.replace("__BODY__", body)


@app.get("/stripe/subs")
def stripe_subs(key: str = ""):
    """Machine read for the VM roster sync. 404 unless the shared key
    configured on Render matches - reveals nothing when unconfigured."""
    if not SITE_SUBS_READ_KEY or not hmac.compare_digest(key,
                                                         SITE_SUBS_READ_KEY):
        return JSONResponse({"detail": "not found"}, status_code=404)
    con = _subs_db()
    try:
        rows = con.execute(
            """SELECT email, plan, status, stripe_customer_id,
               stripe_subscription_id, checkout_session_id, invite_link,
               current_period_end, created_ts, updated_ts, tv_username,
               welcome_sent_ts, trial_repeat, referred_by, ref_state,
               first_charge_ts, ref_bank, ref_earned, ref_earned_ts,
               ref_applied_ts, ref_email_sent_ts, cancel_reason,
               canceled_ts, cancel_at_period_end, ref_note
               FROM site_subs""").fetchall()
        flags = {r[0]: (r[1], r[2], r[3]) for r in con.execute(
            "SELECT key, trial_used_ts, refund_used_ts, save_used_ts "
            "FROM identity_flags WHERE kind='email'")}
    finally:
        con.close()
    cols = ("email", "plan", "status", "stripe_customer_id",
            "stripe_subscription_id", "checkout_session_id", "invite_link",
            "current_period_end", "created_ts", "updated_ts", "tv_username",
            "welcome_sent_ts", "trial_repeat", "referred_by", "ref_state",
            "first_charge_ts", "ref_bank", "ref_earned", "ref_earned_ts",
            "ref_applied_ts", "ref_email_sent_ts", "cancel_reason",
            "canceled_ts", "cancel_at_period_end", "ref_note")
    subs = []
    for r in rows:
        d = dict(zip(cols, r))
        d["trial_repeat"] = 1 if d.get("trial_repeat") else 0
        d["ref_code"] = _ref_code(d["email"])
        d["ref_bank"] = d.get("ref_bank") or 0
        d["ref_earned"] = d.get("ref_earned") or 0
        trial_ts, refund_ts, save_ts = flags.get(
            d["email"], (None, None, None))
        d["trial_used_ts"] = trial_ts
        d["refund_used_ts"] = refund_ts
        d["save_used_ts"] = save_ts
        subs.append(d)
    return {"subs": subs}


@app.post("/stripe/telegram-status")
def stripe_telegram_status(payload: dict, key: str = ""):
    """Keyed mirror push from the VM roster sync: Telegram join state
    per website subscriber (pending = invite sent, active = joined,
    removed). The roster on the VM is the source of truth; this copy
    exists only so /dashboard can show join state. Same key guard as
    /stripe/subs - 404 on mismatch, reveals nothing."""
    if not _key_ok(key):
        return JSONResponse({"detail": "not found"}, status_code=404)
    joins = payload.get("joins") or []
    if not isinstance(joins, list):
        return JSONResponse({"detail": "bad payload"}, status_code=400)
    # Optional full snapshot of the roster's X subscribers (separate
    # plan). Present = replace the mirror with exactly this list, so
    # handles deleted from the roster disappear here too. Absent =
    # leave the mirror untouched (older pushers).
    x_subs = payload.get("x_subs")
    if x_subs is not None and not isinstance(x_subs, list):
        return JSONResponse({"detail": "bad payload"}, status_code=400)
    # Optional full snapshot of TradingView grants (hub-maintained
    # tv_grants.json on the VM). Same snapshot rules as x_subs.
    tv_grants = payload.get("tv_grants")
    if tv_grants is not None and not isinstance(tv_grants, list):
        return JSONResponse({"detail": "bad payload"}, status_code=400)
    con = _subs_db()
    try:
        n = 0
        for j in joins:
            if not isinstance(j, dict):
                continue
            email = (j.get("email") or "").strip().lower()[:254]
            if not email or "@" not in email:
                continue
            con.execute(
                """INSERT INTO telegram_joins(email, status, tg_username,
                       joined_at, updated_ts) VALUES(?,?,?,?,?)
                   ON CONFLICT(email) DO UPDATE SET
                     status=excluded.status,
                     tg_username=excluded.tg_username,
                     joined_at=excluded.joined_at,
                     updated_ts=excluded.updated_ts""",
                (email, (j.get("status") or "")[:32],
                 (j.get("tg_username") or "")[:64] or None,
                 (j.get("joined_at") or "")[:32] or None, time.time()))
            n += 1
        nx = None
        if x_subs is not None:
            con.execute("DELETE FROM x_subs")
            nx = 0
            for x in x_subs:
                if not isinstance(x, dict):
                    continue
                handle = (x.get("handle") or "").strip()[:128]
                if not handle:
                    continue
                con.execute(
                    """INSERT INTO x_subs(handle, status, tg_username,
                           created_at, joined_at, updated_ts, code)
                       VALUES(?,?,?,?,?,?,?)""",
                    (handle, (x.get("status") or "")[:32],
                     (x.get("tg_username") or "")[:64] or None,
                     (x.get("created_at") or "")[:32] or None,
                     (x.get("joined_at") or "")[:32] or None,
                     time.time(),
                     (x.get("code") or "")[:64] or None))
                nx += 1
        ng = None
        if tv_grants is not None:
            con.execute("DELETE FROM tv_grants")
            ng = 0
            for g in tv_grants:
                if not isinstance(g, dict):
                    continue
                tvn = _norm_tv(g.get("tv_username") or g.get("tv"))
                if not tvn:
                    continue
                inds = g.get("indicators") or []
                if not isinstance(inds, list):
                    inds = [str(inds)]
                con.execute(
                    """INSERT INTO tv_grants(tv, indicators, granted,
                           note, updated_ts) VALUES(?,?,?,?,?)""",
                    (tvn, json.dumps([str(i)[:24] for i in inds][:12]),
                     str(g.get("granted") or "")[:32] or None,
                     str(g.get("note") or "")[:120] or None,
                     time.time()))
                ng += 1
        con.commit()
    finally:
        con.close()
    return {"stored": n, "x_stored": nx, "grants_stored": ng}


# ---------- owner dashboard (read-only, keyed) ----------
# Justin's private view of the subscriber registry (ordered Nov 2
# 2026): who is subscribed, what plan, what state, how long is left.
# Read-only by design - cancellations and refunds stay in Stripe /
# through the hub. Same key guard as /stripe/subs: without the key
# the page is a plain 404 and no subscriber data ever renders.
_PLAN_PRICES = {
    "Monthly": "$20/mo",
    "Quarterly": "$45/qtr",
    "Yearly": "$150/yr",
    "Lifetime": "$500 once",
    IO_PLAN: "$10/mo",
}
_PLAN_AMOUNTS = {
    "Monthly": 20,
    "Quarterly": 45,
    "Yearly": 150,
    "Lifetime": 500,
    IO_PLAN: 10,
}
_PLAN_MONTHLY_EQ = {
    "Monthly": 20,
    "Quarterly": 15,
    "Yearly": 12.5,
    "Lifetime": 0,
    IO_PLAN: 10,
}
_STATUS_LABELS = {
    "trialing": "Trialing",
    "active": "Active",
    "past_due": "Past due",
    "canceled": "Canceled",
    "cancelled": "Canceled",
    "refunded": "Refunded",
    "unpaid": "Unpaid",
    "lifetime": "Lifetime",
}

DASHBOARD_PAGE = """<!doctype html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<meta name="theme-color" content="#04090a">
<link rel="manifest" href="/dashboard/manifest.webmanifest?key=__KEY__">
<meta name="mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-status-bar-style" content="black">
<meta name="apple-mobile-web-app-title" content="SBYB Subs">
<link rel="apple-touch-icon" href="/icons/sbyb-apple-touch-icon.png">
<link rel="icon" type="image/png" sizes="192x192"
href="/icons/sbyb-icon-192.png">
<title>Subscribers - SpyBeforeYouBuy</title>
<style>
*{box-sizing:border-box}
body{background:#04090a;color:#e8ecef;margin:0;
font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Arial,sans-serif;
padding:20px 14px 48px}
.wrap{max-width:880px;margin:0 auto}
.brand{color:#7fb3c8;font-weight:800;letter-spacing:2px;font-size:12px}
h1{font-size:24px;margin:4px 0 2px}
.sub{color:#8fa3ad;font-size:13px;margin-bottom:18px;line-height:1.6}
.strip{display:grid;grid-template-columns:repeat(auto-fit,minmax(104px,1fr));
gap:10px;margin-bottom:14px}
.tile{background:#0a151a;border:1px solid #175263;border-radius:12px;
padding:12px 12px 10px}
.tile .n{font-size:26px;font-weight:800;line-height:1}
.tile .k{color:#8fa3ad;font-size:11px;letter-spacing:1px;margin-top:5px;
text-transform:uppercase}
.tile.warn{border-color:#8a6d1f}
.tile.warn .n{color:#f2c94c}
.card{background:#0a151a;border:1px solid #1d323c;border-radius:12px;
padding:14px 16px;margin-bottom:12px}
.card .top{display:flex;flex-wrap:wrap;gap:8px;align-items:center;
justify-content:space-between}
.email{font-weight:700;font-size:16px;word-break:break-all}
.badge{display:inline-block;padding:3px 10px;border-radius:999px;
font-size:12px;font-weight:700;letter-spacing:.4px;white-space:nowrap}
.b-trialing{background:#175263;color:#dff3fa}
.b-active,.b-lifetime{background:#14532d;color:#bbf7d0}
.b-past_due,.b-unpaid{background:#7c2d12;color:#fed7aa}
.b-canceled,.b-refunded{background:#3f1d1d;color:#fca5a5}
.b-other{background:#263238;color:#cfd8dc}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));
gap:8px 18px;margin-top:12px}
.f .k{color:#8fa3ad;font-size:11px;letter-spacing:1px;text-transform:uppercase}
.f .v{font-size:14px;margin-top:2px;word-break:break-word}
.f .v .s{display:block;color:#8fa3ad;font-size:12px;margin-top:1px}
.chip{display:inline-block;background:#175263;color:#dff3fa;border-radius:6px;
padding:1px 7px;font-size:12px;margin:1px 2px 1px 0}
.chip.red{background:#7c2d12;color:#fed7aa}
.mut{color:#8fa3ad}
h2{font-size:19px;margin:28px 0 2px}
.secnote{color:#8fa3ad;font-size:13px;margin-bottom:14px}
.line{font-size:14px;color:#c9d4da;margin:3px 0;line-height:1.55}
.attn{border:1px solid #8a6d1f;background:#171106;border-radius:12px;
padding:6px 16px 10px;margin-bottom:6px}
.aitem{padding:8px 0;border-top:1px solid #2a2110;font-size:14px;line-height:1.5}
.aitem:first-child{border-top:none}
.aitem .why{color:#f2c94c;font-weight:700}
.controls{display:flex;flex-wrap:wrap;gap:8px;margin:0 0 14px}
.controls input,.controls select{background:#0a151a;color:#e8ecef;
border:1px solid #1d323c;border-radius:8px;padding:9px 10px;font-size:14px}
.controls input{flex:1;min-width:170px}
details{margin-top:10px}
summary{cursor:pointer;color:#7fb3c8;font-size:13px}
details .line{color:#8fa3ad;font-size:13px;word-break:break-all}
.foot{color:#637a84;font-size:12px;margin-top:20px;line-height:1.6}
</style></head><body><div class="wrap">
<div class="brand">SPY BEFORE YOU BUY</div>
<h1>Subscribers</h1>
<div class="sub">Private dashboard - read only.<br>__ASOF__</div>
__ATTENTION__
<h2>Website subscribers</h2>
<div class="secnote">From the Stripe-backed registry - trials, refunds
and period timing live here.</div>
<div class="controls"><input id="q" type="search"
placeholder="Search email, username, handle">
<select id="fs"><option value="">All statuses</option>__STATUSOPTS__</select>
<select id="fp"><option value="">All plans</option>__PLANOPTS__</select></div>
__STRIP__
__SUMMARY2__
__CARDS__
__GRANTSYNC__
<h2>X subscribers</h2>
<div class="secnote">Separate plan, billed on X - tracked in the
Telegram roster, confirmed in and out by Justin. Nothing below is a
website subscription.</div>
__XSECTION__
<div class="foot">Actions (cancel, refund) stay in Stripe for website
subscribers. Telegram shows Joined when the roster sync has seen the
join, otherwise Invite sent from the invite link on file. X, join and
grant data are snapshots the roster sync pushes every 15 minutes.
Next-charge amounts are the plan list prices.
<button id="installbtn" style="display:none;background:#175263;
color:#dff3fa;border:none;border-radius:8px;padding:10px 18px;
font-size:14px;font-weight:700;cursor:pointer;margin-top:12px">
Install the SBYB app</button>
<div id="installtip" style="margin-top:10px">Tip: put this on your home
screen like the GEX app - open your browser menu and tap
'Install app' (or 'Add to Home screen').</div></div>
</div>
<script>
var q=document.getElementById('q'),fs=document.getElementById('fs'),
fp=document.getElementById('fp');
function filt(){
 var s=q.value.toLowerCase(),st=fs.value,pl=fp.value;
 document.querySelectorAll('.card[data-search]').forEach(function(c){
  var okS=!s||c.dataset.search.indexOf(s)>=0;
  var isX=c.dataset.scope==='x';
  var okSt=isX||!st||c.dataset.status===st;
  var okPl=isX||!pl||c.dataset.plan===pl;
  c.style.display=(okS&&okSt&&okPl)?'':'none';});
}
[q,fs,fp].forEach(function(e){e.addEventListener('input',filt);});
</script>
<script>
if('serviceWorker' in navigator){window.addEventListener('load',
function(){navigator.serviceWorker.register('/sw.js')
.catch(function(){})})}
var _dip=null;
window.addEventListener('beforeinstallprompt',function(e){
 e.preventDefault();_dip=e;
 document.getElementById('installbtn').style.display='inline-block';
 document.getElementById('installtip').style.display='none';});
document.getElementById('installbtn').addEventListener('click',
function(){if(!_dip)return;_dip.prompt();
 _dip.userChoice.then(function(){_dip=null;
 document.getElementById('installbtn').style.display='none';});});
if(window.matchMedia('(display-mode: standalone)').matches||
 window.navigator.standalone){
 document.getElementById('installtip').style.display='none';}
</script>
</body></html>"""


@app.get("/dashboard/manifest.webmanifest")
def dashboard_manifest(key: str = ""):
    """Installable-app manifest for the subscriber dashboard (the
    'SBYB Subs' home-screen app, sibling of the GEX Heatmap app).
    Keyed exactly like the page: the start_url carries the read key,
    so the manifest is never served without it - 404 otherwise.
    handle_links not-preferred mirrors the GEX app: links to this
    domain open in the browser, the app opens from its icon."""
    if not _key_ok(key):
        return JSONResponse({"detail": "not found"}, status_code=404)
    man = {
        "name": "SPY BEFORE YOU BUY - Subscribers",
        "short_name": "SBYB Subs",
        "description": ("Owner dashboard - SpyBeforeYouBuy website "
                        "and X subscribers, trials, renewals and "
                        "indicator grants at a glance."),
        "start_url": "/dashboard?key=" + key,
        "scope": "/dashboard",
        "handle_links": "not-preferred",
        "display": "standalone",
        "background_color": "#04090a",
        "theme_color": "#04090a",
        "icons": [
            {"src": "/icons/sbyb-icon-192.png?v=1", "sizes": "192x192",
             "type": "image/png", "purpose": "any"},
            {"src": "/icons/sbyb-icon-512.png?v=1", "sizes": "512x512",
             "type": "image/png", "purpose": "any"},
            {"src": "/icons/sbyb-icon-maskable-512.png?v=1",
             "sizes": "512x512", "type": "image/png",
             "purpose": "maskable"},
        ],
    }
    return JSONResponse(man, media_type="application/manifest+json")


@app.get("/dashboard", response_class=HTMLResponse)
def dashboard(key: str = ""):
    """Justin's private subscriber dashboard. 404 unless the shared
    key configured on Render matches - reveals nothing when
    unconfigured, and the page itself is noindex."""
    if not _key_ok(key):
        return HTMLResponse("Not found", status_code=404)
    from datetime import datetime, timezone
    from html import escape as _esc
    from zoneinfo import ZoneInfo
    tz = ZoneInfo("America/Winnipeg")
    now = time.time()
    today = datetime.fromtimestamp(now, tz).date()
    con = _subs_db()
    try:
        rows = con.execute(
            """SELECT email, plan, status, invite_link,
               current_period_end, created_ts, tv_username,
               welcome_sent_ts, trial_repeat, stripe_customer_id,
               stripe_subscription_id, canceled_ts
               FROM site_subs""").fetchall()
        flags = {r[0]: (r[1], r[2]) for r in con.execute(
            "SELECT key, trial_used_ts, refund_used_ts "
            "FROM identity_flags WHERE kind='email'")}
        joins = {r[0]: (r[1], r[2]) for r in con.execute(
            "SELECT email, status, tg_username FROM telegram_joins")}
        xrows = con.execute(
            """SELECT handle, status, tg_username, created_at, joined_at,
               updated_ts FROM x_subs ORDER BY created_at""").fetchall()
        grants = {}
        grants_synced = None
        for tvn, inds, granted, note, gu in con.execute(
                "SELECT tv, indicators, granted, note, updated_ts "
                "FROM tv_grants"):
            try:
                ilist = json.loads(inds or "[]")
            except ValueError:
                ilist = []
            grants[tvn] = (ilist, granted, note)
            grants_synced = max(grants_synced or 0, gu or 0) or None
        claims = {}
        for em, cts in con.execute(
                "SELECT email, ts FROM tv_claims WHERE matched=1"):
            claims[em] = max(claims.get(em, 0), cts or 0)
    finally:
        con.close()

    def dstr(ts, full=False):
        if not ts:
            return None
        d = datetime.fromtimestamp(ts, tz)
        s = f"{d.strftime('%b')} {d.day}"
        return s + f", {d.year}" if full else s

    def days_until(ts):
        if not ts:
            return None
        return (datetime.fromtimestamp(ts, tz).date() - today).days

    def money(x):
        return f"${x:,.0f}" if float(x) == int(x) else f"${x:,.2f}"

    def left_text(days):
        if days is None:
            return ""
        if days < 0:
            return " - ended"
        if days == 0:
            return " - today"
        if days == 1:
            return " - 1 day left"
        return f" - {days} days left"

    GOOD = ("active", "trialing", "past_due", "lifetime")
    counts = {}
    plan_counts = {}
    trials3 = trials7 = 0
    renewals = []
    conversions = []
    mrr = 0.0
    recent_cancels = []
    attention = []  # (priority, email, why-html)

    def sort_key(r):
        return (r[4] is None, r[4] or 0, (r[0] or ""))

    cards = []
    for r in sorted(rows, key=sort_key):
        (email, plan, status, invite, period_end, created_ts, tv,
         welcomed, trial_repeat, cust_id, sub_id, canceled_ts) = r
        st = (status or "unknown").lower()
        counts[st] = counts.get(st, 0) + 1
        plan_counts[plan or "-"] = plan_counts.get(plan or "-", 0) + 1
        label = _STATUS_LABELS.get(st, (status or "Unknown").title())
        price = _PLAN_PRICES.get(plan or "")
        plan_text = f"{plan or '-'} - {price}" if price else (plan or "-")
        amt = _PLAN_AMOUNTS.get(plan or "")
        trial_ts, refund_ts = flags.get(email, (None, None))
        du = days_until(period_end)

        # --- billing / ends line ---
        if plan == "Lifetime" or st == "lifetime":
            paid = f"Paid {money(amt)}" if amt else "Paid in full"
            if created_ts:
                paid += f" on {dstr(created_ts, full=True)}"
            billing = paid + " - no renewals"
        elif st == "trialing":
            billing = (f"Trial ends {dstr(period_end, full=True)}"
                       f"{left_text(du)}")
            if amt:
                billing += f" - then {money(amt)}"
            if du is not None and 0 <= du <= 7:
                conversions.append((email, period_end, amt))
            if du is not None and 0 <= du <= 3:
                trials3 += 1
            if du is not None and 0 <= du <= 7:
                trials7 += 1
        elif st in ("active", "past_due"):
            billing = f"Next charge {dstr(period_end, full=True)}" \
                      f"{left_text(du)}"
            if amt:
                billing += f" - {money(amt)}"
            if du is not None and 0 <= du <= 7:
                renewals.append((email, period_end, amt))
            if st == "active" or st == "past_due":
                mrr += _PLAN_MONTHLY_EQ.get(plan or "", 0)
        elif st == "canceled":
            if canceled_ts:
                billing = f"Canceled {dstr(canceled_ts, full=True)}"
            elif du is not None and du >= 0:
                billing = f"Access until {dstr(period_end, full=True)}"
            else:
                billing = "Canceled"
            if canceled_ts and now - canceled_ts <= 60 * 86400:
                recent_cancels.append((email, "Canceled", canceled_ts))
        elif st == "refunded":
            billing = "Refunded"
            ref_ts = refund_ts or canceled_ts
            if ref_ts and now - ref_ts <= 60 * 86400:
                recent_cancels.append((email, "Refunded", ref_ts))
        else:
            billing = (f"Period ends {dstr(period_end, full=True)}"
                       if period_end else "-")

        # --- signed up / membership length ---
        if created_ts:
            mdays = (today - datetime.fromtimestamp(
                created_ts, tz).date()).days
            if mdays <= 0:
                mlen = "joined today"
            elif mdays == 1:
                mlen = "1 day in"
            else:
                mlen = f"{mdays} days in"
            signup = f"{dstr(created_ts, full=True)} - {mlen}"
        else:
            signup = "-"

        # --- telegram ---
        if plan == IO_PLAN:
            tg_text = '<span class="mut">No Telegram (indicators only)</span>'
            tg_search = ""
        elif email in joins:
            jstatus, juser = joins[email]
            if jstatus == "active":
                tg_text = "Joined" + (f" - @{_esc(juser)}" if juser else "")
            elif jstatus == "removed":
                tg_text = "Removed"
            else:
                tg_text = "Invite sent"
            tg_search = juser or ""
        elif invite:
            tg_text = "Invite sent"
            tg_search = ""
        else:
            tg_text = '<span class="mut">No invite yet</span>'
            tg_search = ""

        # --- tradingview + grant state ---
        grant_rec = grants.get((tv or "").strip().lower()) if tv else None
        if not tv:
            tv_html = '<span class="mut">No username claimed</span>'
        elif grant_rec:
            inds = ", ".join(_esc(i) for i in grant_rec[0]) or "all"
            tv_html = (f"{_esc(tv)}"
                       f'<span class="s">Granted: {inds}</span>')
        else:
            tv_html = f"{_esc(tv)}" \
                      '<span class="s">Grant pending</span>'

        # --- welcome ---
        if welcomed:
            welcome_text = f"Sent - {dstr(welcomed, full=True)}"
        else:
            welcome_text = '<span class="mut">Not sent</span>'

        # --- card on file (best effort, cached) ---
        card_text = _stripe_card_display(cust_id) or "-"

        # --- flags ---
        chips = []
        if trial_ts:
            chips.append('<span class="chip">Trial used</span>')
        if refund_ts:
            chips.append('<span class="chip red">Refund used</span>')
        if trial_repeat:
            chips.append('<span class="chip red">Repeat trial</span>')
        flags_text = "".join(chips) if chips else '<span class="mut">-</span>'

        # --- needs-attention derivation ---
        if st in ("past_due", "unpaid"):
            attention.append((0, email,
                                "Payment failed - status is "
                                f"{label.lower()}"))
        if st in GOOD:
            if plan != IO_PLAN and joins:
                js = joins.get(email, ("", None))[0]
                if js != "active":
                    attention.append(
                        (2, email, "Has not joined Telegram yet"
                         + (" (invite sent)" if invite or js == "pending"
                            else "")))
            if not tv:
                attention.append(
                    (3, email, "No TradingView username claimed yet"))
            elif not grant_rec:
                basis = claims.get(email) or created_ts
                since = dstr(basis, full=True) if basis else "unknown"
                over = basis and (now - basis) > 86400
                attention.append(
                    (1 if over else 2, email,
                     f"Indicator grant pending - waiting since {since}"
                     + (" - over 24 hours" if over else "")))
            if not welcomed and created_ts and now - created_ts > 3600:
                attention.append(
                    (3, email, "Welcome email not sent yet"))

        det = [f"Signup: {dstr(created_ts, full=True) or '-'}"]
        if period_end:
            det.append(f"Period end: {dstr(period_end, full=True)}")
        if canceled_ts:
            det.append(f"Canceled: {dstr(canceled_ts, full=True)}")
        if grant_rec and grant_rec[2]:
            det.append(f"Grant note: {_esc(grant_rec[2])}")
        if grant_rec and grant_rec[1]:
            det.append(f"Granted on: {_esc(str(grant_rec[1]))}")
        if cust_id:
            det.append(f"Stripe customer: {_esc(cust_id)}")
        if sub_id:
            det.append(f"Stripe subscription: {_esc(sub_id)}")
        details = ("<details><summary>Details</summary>"
                   + "".join(f'<div class="line">{d}</div>' for d in det)
                   + "</details>")

        search_text = _esc(
            f"{email} {tv or ''} {tg_search}".lower())
        cards.append(
            f'<div class="card" data-scope="web" data-status="{_esc(st)}" '
            f'data-plan="{_esc(plan or "")}" data-search="{search_text}">'
            '<div class="top">'
            f'<div class="email">{_esc(email or "")}</div>'
            f'<span class="badge b-{_esc(st)}">{_esc(label)}</span></div>'
            '<div class="grid">'
            f'<div class="f"><div class="k">Plan</div>'
            f'<div class="v">{_esc(plan_text)}</div></div>'
            f'<div class="f"><div class="k">Billing</div>'
            f'<div class="v">{_esc(billing)}</div></div>'
            f'<div class="f"><div class="k">Signed up</div>'
            f'<div class="v">{_esc(signup)}</div></div>'
            f'<div class="f"><div class="k">TradingView</div>'
            f'<div class="v">{tv_html}</div></div>'
            f'<div class="f"><div class="k">Telegram</div>'
            f'<div class="v">{tg_text}</div></div>'
            f'<div class="f"><div class="k">Welcome email</div>'
            f'<div class="v">{welcome_text}</div></div>'
            f'<div class="f"><div class="k">Card</div>'
            f'<div class="v">{_esc(card_text)}</div></div>'
            f'<div class="f"><div class="k">Flags</div>'
            f'<div class="v">{flags_text}</div></div>'
            "</div>"
            f"{details}</div>")

    paid_active = counts.get("active", 0) + counts.get("lifetime", 0)
    tiles = [
        (str(len(rows)), "Subscribers"),
        (str(paid_active), "Active paid"),
        (str(counts.get("trialing", 0)), "Trialing"),
        (str(trials3), "Trials ending in 3 days"),
        (str(counts.get("past_due", 0) + counts.get("unpaid", 0)),
         "Past due"),
        (str(counts.get("canceled", 0) + counts.get("refunded", 0)),
         "Canceled / refunded"),
    ]
    strip = '<div class="strip">' + "".join(
        f'<div class="tile{" warn" if k.startswith("Trials ending") and n != "0" else ""}">'
        f'<div class="n">{_esc(n)}</div><div class="k">{_esc(k)}</div></div>'
        for n, k in tiles) + "</div>"

    # --- summary level 2: by plan, 7-day money, MRR, cancellations ---
    s2 = []
    if plan_counts:
        by_plan = " · ".join(
            f"{_esc(p)} {c}" for p, c in sorted(plan_counts.items()))
        s2.append(f'<div class="line">By plan: {by_plan}</div>')
    tiles2 = [
        (str(trials7), "Trials ending in 7 days"),
        (str(len(renewals)), "Renewals due in 7 days"),
        (str(len(conversions)), "Trial conversions in 7 days"),
        (money(mrr), "Est. monthly recurring"),
    ]
    s2.append('<div class="strip">' + "".join(
        f'<div class="tile"><div class="n">{_esc(n)}</div>'
        f'<div class="k">{_esc(k)}</div></div>'
        for n, k in tiles2) + "</div>")
    s2.append('<div class="line mut" style="margin-top:-6px">Monthly '
              "recurring is an estimate from plan list prices of "
              "active plans (Lifetime excluded).</div>")
    if renewals:
        tot = sum(a or 0 for _, _, a in renewals)
        items = " · ".join(
            f"{_esc(e)} - {dstr(pe)}"
            + (f" - {money(a)}" if a else "")
            for e, pe, a in sorted(renewals, key=lambda x: x[1]))
        s2.append(f'<div class="line">Renewals due: {items} '
                  f"(total {money(tot)})</div>")
    if conversions:
        tot = sum(a or 0 for _, _, a in conversions)
        items = " · ".join(
            f"{_esc(e)} - {dstr(pe)}"
            + (f" - {money(a)}" if a else "")
            for e, pe, a in sorted(conversions, key=lambda x: x[1]))
        s2.append(f'<div class="line">Trials converting: {items} '
                  f"(total {money(tot)})</div>")
    if recent_cancels:
        items = " · ".join(
            f"{_esc(e)} - {w.lower()} {dstr(ts, full=True)}"
            for e, w, ts in sorted(recent_cancels, key=lambda x: -x[2]))
        s2.append(f'<div class="line">Recent cancellations '
                  f"(60 days): {items}</div>")
    else:
        s2.append('<div class="line mut">Recent cancellations: none '
                  "in the last 60 days.</div>")
    summary2 = "".join(s2)

    if not cards:
        cards.append('<div class="card">No subscribers yet.</div>')

    # --- needs-attention strip ---
    if attention:
        items_html = "".join(
            f'<div class="aitem"><span class="why">{_esc(why)}</span>'
            f' - {_esc(em)}</div>'
            for _p, em, why in sorted(attention,
                                      key=lambda x: (x[0], x[1])))
        attention_html = ('<h2>Needs attention</h2>'
                          f'<div class="attn">{items_html}</div>')
    else:
        attention_html = ('<h2>Needs attention</h2>'
                          '<div class="attn"><div class="aitem">Nothing '
                          "needs attention.</div></div>")

    if grants_synced:
        gs = datetime.fromtimestamp(grants_synced, tz)
        grantsync = ('<div class="foot" style="margin-top:0">TradingView '
                     f"grant list synced {gs.strftime('%b')} {gs.day}, "
                     f"{gs.strftime('%I:%M %p')} Winnipeg.</div>")
    else:
        grantsync = ""

    status_opts = "".join(
        f'<option value="{_esc(s)}">{_esc(_STATUS_LABELS.get(s, s.title()))}</option>'
        for s in sorted(counts))
    plan_opts = "".join(
        f'<option value="{_esc(p)}">{_esc(p)}</option>'
        for p in sorted(plan_counts))

    # --- X subscribers section (separate plan, roster-fed) ---
    def fmt_iso(s):
        if not s:
            return None
        try:
            d = datetime.fromisoformat(s.replace("Z", "+00:00"))
        except ValueError:
            return None
        if d.tzinfo is None:
            d = d.replace(tzinfo=timezone.utc)
        d = d.astimezone(tz)
        return f"{d.strftime('%b')} {d.day}, {d.year}"

    if not xrows:
        xsection = ('<div class="card"><span class="mut">No X subscriber '
                    "data synced yet - the roster sync pushes it every "
                    "15 minutes.</span></div>")
    else:
        x_counts = {}
        for xr in xrows:
            x_counts[xr[1] or "unknown"] = \
                x_counts.get(xr[1] or "unknown", 0) + 1
        x_tiles = [
            (str(x_counts.get("active", 0)), "In"),
            (str(x_counts.get("pending", 0)), "Invite sent"),
            (str(x_counts.get("removed", 0)), "Out"),
        ]
        xsection = '<div class="strip">' + "".join(
            f'<div class="tile"><div class="n">{_esc(n)}</div>'
            f'<div class="k">{_esc(k)}</div></div>'
            for n, k in x_tiles) + "</div>"
        x_badges = {"active": ("In", "b-active"),
                    "pending": ("Invite sent", "b-trialing"),
                    "removed": ("Out", "b-canceled")}
        for handle, xstatus, xtg, xcreated, xjoined, _xu in xrows:
            blabel, bclass = x_badges.get(
                xstatus or "", ((xstatus or "Unknown").title(), "b-other"))
            added = fmt_iso(xcreated)
            joined = fmt_iso(xjoined)
            if xstatus == "active":
                since = f"In since {joined or added or '-'}"
            elif xstatus == "removed":
                since = f"Added {added or '-'}"
                if joined:
                    since += f" - joined {joined}"
            else:
                since = f"Added {added or '-'}"
            tg_line = f" - Telegram @{_esc(xtg)}" if xtg else ""
            xsection += (
                f'<div class="card" data-scope="x" '
                f'data-search="{_esc(((handle or "") + " " + (xtg or "")).lower())}">'
                '<div class="top">'
                f'<div class="email">{_esc(handle or "")}</div>'
                f'<span class="badge {bclass}">{_esc(blabel)}</span></div>'
                f'<div class="sub" style="margin:8px 0 0">'
                f"{_esc(since)}{tg_line}</div></div>")
        maxu = max((xr[5] or 0) for xr in xrows)
        if maxu:
            mu = datetime.fromtimestamp(maxu, tz)
            xsection += (
                '<div class="foot">Roster snapshot pushed '
                f"{mu.strftime('%b')} {mu.day}, "
                f"{mu.strftime('%I:%M %p')} Winnipeg.</div>")

    upd = datetime.fromtimestamp(now, tz)
    updated = f"{upd.strftime('%b')} {upd.day}, {upd.strftime('%I:%M %p')}"
    if LAST_HEAL.get("ts"):
        hd = datetime.fromtimestamp(LAST_HEAL["ts"], tz)
        heal_str = (f"{hd.strftime('%b')} {hd.day}, "
                    f"{hd.strftime('%I:%M %p')} Winnipeg")
        asof = (f"Data as of: registry refreshed from Stripe {heal_str} "
                f"(on app start, {LAST_HEAL.get('subs', 0)} subscribers) "
                f"- page generated {updated} Winnipeg")
    else:
        asof = ("Data as of: registry has not refreshed from Stripe "
                f"since this app start - page generated {updated} "
                "Winnipeg")
    page = (DASHBOARD_PAGE.replace("__KEY__", key)
            .replace("__ASOF__", _esc(asof))
            .replace("__ATTENTION__", attention_html)
            .replace("__STATUSOPTS__", status_opts)
            .replace("__PLANOPTS__", plan_opts)
            .replace("__STRIP__", strip)
            .replace("__SUMMARY2__", summary2)
            .replace("__CARDS__", "".join(cards))
            .replace("__GRANTSYNC__", grantsync)
            .replace("__XSECTION__", xsection))
    return HTMLResponse(page, headers={
        "X-Robots-Tag": "noindex, nofollow",
        "Cache-Control": "no-store"})



@app.post("/stripe/footer-backfill")
def stripe_footer_backfill(key: str = ""):
    """Keyed one-pass backfill: set + verify the personal Telegram
    link invoice footer on every member's Stripe customer record
    (see _footer_backfill). Idempotent - safe to re-run. Same key
    guard as /stripe/subs."""
    if not SITE_SUBS_READ_KEY or not hmac.compare_digest(
            key, SITE_SUBS_READ_KEY):
        return JSONResponse({"detail": "not found"}, status_code=404)
    if not STRIPE_SECRET_KEY or SBYB_TEST_MODE:
        return {"results": [], "error": "stripe not configured"}
    return {"results": _footer_backfill()}


# ------------------------------------------------------------------
# Free SPY Gamma Levels email list (Nov 23 2026). A free tier that
# drives traffic to the marketing site: a visitor signs up with an
# email and every trading day gets TODAY'S SPY gamma levels only -
# reference price, call wall, put wall, gamma flip. NEVER the read,
# NEVER QQQ - those stay members-only in the full premarket brief
# (Justin's hard line). Rows live in usage.db, which wipes on every
# redeploy, so the VM mirrors them (site_sync free-levels pass) and
# restores missing rows through /free-levels/restore, the same
# pattern as Lifetime subs. Unsubscribes ride the mirror too: the
# active flag is part of the row, so active=0 survives a restore.

FREE_LEVELS_COLS = ("email", "ts", "source", "unsub_token", "active")


def _fl_db():
    con = _db()
    con.execute("""CREATE TABLE IF NOT EXISTS free_levels(
        email TEXT PRIMARY KEY,
        ts REAL, source TEXT, unsub_token TEXT,
        active INTEGER DEFAULT 1)""")
    con.execute("""CREATE TABLE IF NOT EXISTS free_levels_cache(
        id INTEGER PRIMARY KEY,
        date TEXT, spy_price TEXT, call_wall TEXT, put_wall TEXT,
        gamma_flip TEXT, chart_png_base64 TEXT)""")
    return con


def _fl_email_ok(email: str) -> bool:
    if not email or len(email) > 254 or " " in email:
        return False
    if email.count("@") != 1:
        return False
    local, domain = email.split("@")
    return bool(local) and "." in domain and not domain.startswith(".") \
        and not domain.endswith(".")


def _fl_unsub_link(email: str, token: str) -> str:
    from urllib.parse import quote
    return (f"{GATE_BASE}/free-levels/unsubscribe"
            f"?e={quote(email)}&t={quote(token or '')}")


# Latest-levels cache (Nov 23 2026): the most recent daily send's
# payload, kept so a brand-new signup can be emailed the levels
# instantly instead of waiting for the next 9:30 AM CT send. Single
# row (id=1). Mirrored by the VM like the list itself.
FL_CACHE_COLS = ("date", "spy_price", "call_wall", "put_wall",
                 "gamma_flip", "chart_png_base64")


def _fl_cache_get(con):
    row = con.execute(
        f"SELECT {','.join(FL_CACHE_COLS)} FROM free_levels_cache"
        " WHERE id=1").fetchone()
    return dict(zip(FL_CACHE_COLS, row)) if row else None


def _fl_cache_set(con, cache):
    con.execute(
        f"""INSERT INTO free_levels_cache(id,{','.join(FL_CACHE_COLS)})
            VALUES(1,{','.join('?' * len(FL_CACHE_COLS))})
            ON CONFLICT(id) DO UPDATE SET
            {','.join(c + '=excluded.' + c for c in FL_CACHE_COLS)}""",
        [cache.get(c) for c in FL_CACHE_COLS])


def _fl_chart_validate(raw):
    """Return the base64 string only when it decodes to a genuine
    PNG of sane size; otherwise None (text-only fallback)."""
    if not isinstance(raw, str) or not raw.strip():
        return None
    import base64 as _b64mod
    try:
        decoded = _b64mod.b64decode(raw.strip(), validate=True)
    except Exception:
        return None
    if decoded.startswith(b"\x89PNG\r\n\x1a\n") \
            and len(decoded) <= 5_000_000:
        return raw.strip()
    return None


def _winnipeg_today():
    """Today's date in America/Winnipeg, computed arithmetically
    from UTC - this host's zoneinfo cannot be trusted for
    Winnipeg. CDT (UTC-5) from the 2nd Sunday of March 07:00 UTC
    to the 1st Sunday of November 06:00 UTC, CST (UTC-6) else."""
    from datetime import datetime as _dt, timezone as _tz
    from datetime import timedelta as _td
    now = _dt.now(_tz.utc)

    def nth_sunday(y, m, n):
        d = _dt(y, m, 1, tzinfo=_tz.utc)
        return d + _td(days=(6 - d.weekday()) % 7 + 7 * (n - 1))

    dst_start = nth_sunday(now.year, 3, 2) + _td(hours=7)
    dst_end = nth_sunday(now.year, 11, 1) + _td(hours=6)
    offset = -5 if dst_start <= now < dst_end else -6
    return (now + _td(hours=offset)).date()


def _fl_welcome_send(email: str, token: str) -> bool:
    """Short welcome email for a new free-levels signup. No
    levels, no chart - the levels arrive with the daily email at
    9:30 AM CT, one hour after the open (send time moved from
    9:00 AM CT on Dec 7, 2026 on Justin's order; the original
    welcome-only shape is Justin's call, Nov 23, 2026,
    replacing the instant levels email built earlier that
    night)."""
    unsub = _fl_unsub_link(email, token)
    body = (
        "Welcome to the free SPY gamma levels list.\n\n"
        "Every trading day at about 9:30 AM CT - one hour "
        "after the open - you will get an email with that "
        "day's SPY gamma levels: the reference price, the "
        "call wall, the put wall and the gamma flip, with "
        "the SPY gamma chart.\n\n"
        "Members get the full brief before the open, with "
        "my read on the levels and QQQ included. If you "
        "want in on that, your first look is free: start a "
        "3-day free trial at "
        "https://spybeforeyoubuytrading.com\n\n"
        "SpyBeforeYouBuy\n\n"
        "You are getting this because you signed up for free "
        "SPY gamma levels at spybeforeyoubuytrading.com. "
        f"Unsubscribe: {unsub}")
    return _resend_send(
        email, "You're in - free SPY gamma levels", body)


@app.post("/free-levels/signup")
def free_levels_signup(payload: dict):
    """Public: join the free SPY gamma levels email list. Body
    {email, source}. A duplicate signup is a success with no
    duplicate row; a fresh signup on an unsubscribed address
    reactivates it (the newest explicit opt-in wins). When the
    row becomes newly active (brand-new or reactivated - never a
    duplicate on an already-active row) a short welcome email
    goes to that address; the response reports it as
    welcome_sent. No levels at signup - they arrive with the
    daily 9:30 AM CT email."""
    email = (payload.get("email") or "").strip().lower()
    if not _fl_email_ok(email):
        return JSONResponse({"ok": False, "detail": "invalid email"},
                            status_code=400)
    source = (payload.get("source") or "").strip()[:64] or None
    con = _fl_db()
    try:
        row = con.execute(
            "SELECT unsub_token, active FROM free_levels"
            " WHERE email=?", (email,)).fetchone()
        became_active = False
        if row is None:
            token = hashlib.sha256(
                (email + ":" + os.urandom(16).hex()).encode()
            ).hexdigest()[:32]
            con.execute(
                "INSERT INTO free_levels(email, ts, source,"
                " unsub_token, active) VALUES(?,?,?,?,1)",
                (email, time.time(), source, token))
            became_active = True
        else:
            token = row[0]
            if not row[1]:
                con.execute(
                    "UPDATE free_levels SET active=1 WHERE email=?",
                    (email,))
                became_active = True
        con.commit()
    finally:
        con.close()
    welcome_sent = False
    if became_active:
        try:
            welcome_sent = bool(_fl_welcome_send(email, token))
        except Exception as e:
            print(f"[free-levels] welcome send failed for "
                  f"{email}: {e}", flush=True)
    return {"ok": True, "welcome_sent": welcome_sent}


@app.get("/free-levels/unsubscribe", response_class=HTMLResponse)
def free_levels_unsubscribe(e: str = "", t: str = ""):
    """Public: one-click unsubscribe from the free levels email.
    The token must match the row's stored token; anything else
    gets the same neutral page and changes nothing."""
    email = (e or "").strip().lower()
    done = False
    if email and t:
        con = _fl_db()
        try:
            row = con.execute(
                "SELECT unsub_token FROM free_levels WHERE email=?",
                (email,)).fetchone()
            if row and row[0] and hmac.compare_digest(t, row[0]):
                con.execute(
                    "UPDATE free_levels SET active=0 WHERE email=?",
                    (email,))
                con.commit()
                done = True
        finally:
            con.close()
    msg = ("You are unsubscribed. You will not get the free SPY "
           "gamma levels email anymore." if done else
           "That unsubscribe link does not look right. If you keep "
           "getting the email, reply to it and I will take you off.")
    return HTMLResponse(
        "<!DOCTYPE html><html><head><meta charset='utf-8'>"
        "<title>SpyBeforeYouBuy</title></head>"
        "<body style='font-family:sans-serif;background:#04090a;"
        "color:#e8f0f0;text-align:center;padding:60px 20px'>"
        f"<p style='font-size:18px'>{msg}</p>"
        "<p><a style='color:#2dd4bf' "
        "href='https://spybeforeyoubuytrading.com'>"
        "spybeforeyoubuytrading.com</a></p></body></html>")


@app.get("/free-levels/list")
def free_levels_list(key: str = ""):
    """Keyed: every free-levels row (email, ts, source, active,
    unsub_token) so the VM can mirror the list. Same key guard as
    /stripe/subs."""
    if not _key_ok(key):
        return JSONResponse({"detail": "not found"}, status_code=404)
    con = _fl_db()
    try:
        rows = con.execute(
            f"SELECT {','.join(FREE_LEVELS_COLS)} FROM free_levels"
            " ORDER BY ts").fetchall()
        cache = _fl_cache_get(con)
    finally:
        con.close()
    return {"rows": [dict(zip(FREE_LEVELS_COLS, r)) for r in rows],
            "cache": cache}


@app.post("/free-levels/restore")
def free_levels_restore(payload: dict, key: str = ""):
    """Keyed recovery: put back free-levels rows the VM mirror
    holds that this (freshly wiped) database is missing. Missing
    rows only - an existing row is never overwritten, so a live
    unsubscribe or re-signup always wins over the snapshot."""
    if not _key_ok(key):
        return JSONResponse({"detail": "not found"}, status_code=404)
    restored = 0
    cache_restored = False
    con = _fl_db()
    try:
        for row in payload.get("rows") or []:
            email = (row.get("email") or "").strip().lower()
            if not _fl_email_ok(email):
                continue
            cur = con.execute(
                """INSERT OR IGNORE INTO free_levels(
                    email, ts, source, unsub_token, active)
                    VALUES(?,?,?,?,?)""",
                (email, row.get("ts"), row.get("source"),
                 row.get("unsub_token"),
                 0 if row.get("active") in (0, False) else 1))
            restored += cur.rowcount or 0
        cache_in = payload.get("cache")
        if cache_in and _fl_cache_get(con) is None:
            _fl_cache_set(con, cache_in)
            cache_restored = True
        con.commit()
    finally:
        con.close()
    return {"restored": restored, "cache_restored": cache_restored}


def _fl_levels_from_payload(payload: dict):
    """(vals, date_str) from a send/prime payload, or None when a
    level is missing. vals are the display strings exactly as the
    emails print them."""
    vals = {}
    for f in ("spy_price", "call_wall", "put_wall", "gamma_flip"):
        v = payload.get(f)
        if v is None or (isinstance(v, str) and not v.strip()):
            return None
        vals[f] = (f"{float(v):.2f}" if isinstance(v, (int, float))
                   else str(v).strip())
    from datetime import datetime as _dt, timezone as _tz
    try:
        d = _dt.strptime((payload.get("date") or "").strip(),
                         "%Y-%m-%d")
    except (ValueError, TypeError):
        d = _dt.now(_tz.utc)
    return vals, d.strftime("%Y-%m-%d")


@app.post("/free-levels/prime")
def free_levels_prime(payload: dict, key: str = ""):
    """Keyed: set the latest-levels cache WITHOUT emailing the
    list (same payload shape as /free-levels/send). Seeds the
    cache ahead of the first daily send so instant signup emails
    have levels to carry."""
    if not _key_ok(key):
        return JSONResponse({"detail": "not found"}, status_code=404)
    parsed = _fl_levels_from_payload(payload)
    if parsed is None:
        return JSONResponse({"detail": "levels required"},
                            status_code=400)
    vals, date_str = parsed
    con = _fl_db()
    try:
        _fl_cache_set(con, {
            "date": date_str, **vals,
            "chart_png_base64": _fl_chart_validate(
                payload.get("chart_png_base64"))})
        con.commit()
    finally:
        con.close()
    return {"primed": True, "date": date_str}


@app.post("/free-levels/delete")
def free_levels_delete(payload: dict, key: str = ""):
    """Keyed teardown: delete one free-levels row by email (test
    cleanup; the VM mirror copy must be scrubbed separately, same
    discipline as subscriber test rows)."""
    if not _key_ok(key):
        return JSONResponse({"detail": "not found"}, status_code=404)
    email = (payload.get("email") or "").strip().lower()
    if not email:
        return JSONResponse({"detail": "email required"},
                            status_code=400)
    con = _fl_db()
    try:
        cur = con.execute("DELETE FROM free_levels WHERE email=?",
                          (email,))
        con.commit()
        deleted = bool(cur.rowcount)
    finally:
        con.close()
    return {"email": email, "deleted": deleted}


def _resend_send_rich(to_email: str, subject: str, text: str,
                      html_body: str, png_b64: str) -> bool:
    """Send one email through Resend with a plain-text part, an
    HTML part and the chart PNG inline (CID attachment, so Gmail
    shows it without a click). Same identity and failure contract
    as _resend_send."""
    if SBYB_TEST_MODE:
        print(f"[email] TEST MODE rich send to {to_email}: "
              f"{subject}", flush=True)
        return True
    if not RESEND_API_KEY:
        print(f"[email] no RESEND_API_KEY - cannot send to "
              f"{to_email}", flush=True)
        return False
    try:
        payload = {"from": WELCOME_FROM, "to": [to_email],
                   "subject": subject, "text": text,
                   "html": html_body,
                   "attachments": [{
                       "filename": "spy-gamma-terminal.png",
                       "content": png_b64,
                       "content_type": "image/png",
                       "content_id": "sbyb-chart"}]}
        body = json.dumps(payload).encode()
        req = urllib.request.Request(
            "https://api.resend.com/emails", data=body, method="POST")
        req.add_header("Authorization", f"Bearer {RESEND_API_KEY}")
        req.add_header("Content-Type", "application/json")
        # Same Cloudflare 1010 lesson as _resend_send: normal UA.
        req.add_header("User-Agent",
                       "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                       "AppleWebKit/537.36 (KHTML, like Gecko) "
                       "Chrome/130.0 Safari/537.36")
        req.add_header("Accept", "application/json")
        urllib.request.urlopen(req, timeout=30).read()
        return True
    except Exception as e:
        print(f"[email] Resend rich send failed for {to_email}: "
              f"{e}", flush=True)
        return False


def _fl_html_body(vals: dict, unsub_link: str,
                  first_line: str = "Here are today's SPY gamma "
                  "levels, from this morning's brief:",
                  extra_line: str | None = None) -> str:
    """HTML twin of the locked free-levels text: identical wording,
    the chart image on top, links clickable."""
    from html import escape as _esc
    trial = "https://spybeforeyoubuytrading.com"
    return (
        "<!DOCTYPE html><html><body style='font-family:sans-serif;"
        "color:#111111'>"
        "<img src='cid:sbyb-chart' alt='SPY Gamma Terminal' "
        "style='max-width:100%;height:auto;display:block'>"
        f"<p>{_esc(first_line)}</p>"
        f"<p>SPY reference: ${_esc(vals['spy_price'])}<br>"
        f"Call wall (ceiling): ${_esc(vals['call_wall'])}<br>"
        f"Put wall (floor): ${_esc(vals['put_wall'])}<br>"
        f"Gamma flip: ${_esc(vals['gamma_flip'])}</p>"
        + (f"<p>{_esc(extra_line)}</p>" if extra_line else "")
        + "<p>Members got the full brief before the open - the "
        "read on what these levels mean, the QQQ levels, and "
        "the day's plan. Your first look is free: start a "
        "3-day free trial at "
        f"<a href='{trial}'>{trial}</a></p>"
        "<p>SpyBeforeYouBuy</p>"
        "<p style='font-size:12px;color:#666666'>You are getting "
        "this because you signed up for free SPY gamma levels at "
        "spybeforeyoubuytrading.com. Unsubscribe: "
        f"<a href='{_esc(unsub_link)}'>{_esc(unsub_link)}</a></p>"
        "</body></html>")


@app.get("/usage/builds")
def usage_builds(key: str = ""):
    """Keyed: every heatmap build still in the app DB (the quota
    writer prunes rows older than the quota window and the DB
    wipes on redeploys, so this is a rolling recent window -
    site_sync merges each read into the VM's permanent usage
    mirror for reporting), plus a per-user summary: builds in
    the last 7 days and the distinct tickers they ran."""
    if not _key_ok(key):
        return JSONResponse({"detail": "not found"}, status_code=404)
    con = _db()
    try:
        rows = con.execute(
            "SELECT tg_id, username, ticker, ts FROM builds"
            " ORDER BY ts").fetchall()
    finally:
        con.close()
    builds = [{"tg_id": t, "username": u, "ticker": tk, "ts": ts}
              for t, u, tk, ts in rows]
    cutoff = time.time() - 7 * 86400
    per = {}
    for b in builds:
        e = per.setdefault(b["tg_id"], {
            "tg_id": b["tg_id"], "username": b["username"],
            "builds_7d": 0, "tickers_7d": set(), "total_builds": 0})
        e["total_builds"] += 1
        if b["username"]:
            e["username"] = b["username"]
        if b["ts"] and b["ts"] >= cutoff:
            e["builds_7d"] += 1
            if b["ticker"]:
                e["tickers_7d"].add(b["ticker"])
    summary = []
    for e in per.values():
        e = dict(e)
        e["tickers_7d"] = sorted(e["tickers_7d"])
        summary.append(e)
    summary.sort(key=lambda x: -x["builds_7d"])
    return {"builds": builds, "summary": summary}


@app.post("/free-levels/send")
def free_levels_send(payload: dict, key: str = ""):
    """Keyed: send today's free SPY gamma levels email to every
    ACTIVE free-levels row, one send per recipient so each email
    carries its own unsubscribe link. Body {date, spy_price,
    call_wall, put_wall, gamma_flip} plus an optional
    chart_png_base64 (the SPY-only Gamma Terminal panel): when it
    decodes to a real PNG the email goes out as HTML with the
    chart inline at the top and the same locked text as the
    plain-text part; when it is absent or invalid the send falls
    back to the plain text version - the chart never fails the
    send. Levels only - the locked template has no read and no
    QQQ data, ever."""
    if not _key_ok(key):
        return JSONResponse({"detail": "not found"}, status_code=404)
    vals = {}
    for f in ("spy_price", "call_wall", "put_wall", "gamma_flip"):
        v = payload.get(f)
        if v is None or (isinstance(v, str) and not v.strip()):
            return JSONResponse({"detail": f"{f} required"},
                                status_code=400)
        vals[f] = (f"{float(v):.2f}" if isinstance(v, (int, float))
                   else str(v).strip())
    from datetime import datetime as _dt, timezone as _tz
    date_txt = (payload.get("date") or "").strip()
    try:
        d = _dt.strptime(date_txt, "%Y-%m-%d")
    except (ValueError, TypeError):
        d = _dt.now(_tz.utc)
    subject = (f"Today's SPY gamma levels - "
               f"{d.strftime('%b')} {d.day}")
    con = _fl_db()
    try:
        rows = con.execute(
            "SELECT email, unsub_token FROM free_levels"
            " WHERE active=1 ORDER BY ts").fetchall()
    finally:
        con.close()
    # Optional chart: accept only a genuine PNG of sane size;
    # anything else quietly falls back to the text-only send.
    png_b64 = _fl_chart_validate(payload.get("chart_png_base64"))
    sent = skipped = 0
    for email, token in rows:
        unsub = _fl_unsub_link(email, token)
        body = (
            "Here are today's SPY gamma levels, from this "
            "morning's brief:\n\n"
            f"SPY reference: ${vals['spy_price']}\n"
            f"Call wall (ceiling): ${vals['call_wall']}\n"
            f"Put wall (floor): ${vals['put_wall']}\n"
            f"Gamma flip: ${vals['gamma_flip']}\n\n"
            "Members got the full brief before the open - the "
            "read on what these levels mean, the QQQ levels, and "
            "the day's plan. Your first look is free: start a "
        "3-day free trial at "
            "https://spybeforeyoubuytrading.com\n\n"
            "SpyBeforeYouBuy\n\n"
            "You are getting this because you signed up for free "
            "SPY gamma levels at spybeforeyoubuytrading.com. "
            f"Unsubscribe: {unsub}")
        if png_b64:
            ok = _resend_send_rich(email, subject, body,
                                   _fl_html_body(vals, unsub),
                                   png_b64)
        else:
            ok = _resend_send(email, subject, body)
        if ok:
            sent += 1
        else:
            skipped += 1
    # Every completed send refreshes the latest-levels cache that
    # instant signup emails draw from.
    con = _fl_db()
    try:
        _fl_cache_set(con, {
            "date": d.strftime("%Y-%m-%d"), **vals,
            "chart_png_base64": png_b64})
        con.commit()
    finally:
        con.close()
    return {"sent": sent, "skipped": skipped,
            "chart": bool(png_b64)}


@app.post("/stripe/repair-invite")
def stripe_repair_invite(payload: dict, key: str = ""):
    """Keyed repair: mint and store a missing Telegram invite for one
    subscriber (by email) and return the full row. Same key guard as
    /stripe/subs - 404 on mismatch, reveals nothing."""
    if not SITE_SUBS_READ_KEY or not hmac.compare_digest(
            key, SITE_SUBS_READ_KEY):
        return JSONResponse({"detail": "not found"}, status_code=404)
    email = (payload.get("email") or "").strip().lower()
    con = _subs_db()
    try:
        invite = _ensure_invite(con, email)
        # Also backfill a missing period end from the Stripe API.
        cur = con.execute(
            "SELECT stripe_subscription_id, current_period_end "
            "FROM site_subs WHERE email=?", (email,)).fetchone()
        if cur and cur[0] and not cur[1]:
            period_end = _stripe_sub_period_end(cur[0])
            if period_end:
                con.execute(
                    "UPDATE site_subs SET current_period_end=? "
                    "WHERE email=?", (period_end, email))
        con.commit()
        row = con.execute(
            """SELECT email, plan, status, stripe_customer_id,
               stripe_subscription_id, checkout_session_id, invite_link,
               current_period_end, created_ts, updated_ts, tv_username
               FROM site_subs WHERE email=?""", (email,)).fetchone()
    finally:
        con.close()
    if not row:
        return JSONResponse({"detail": "no such subscriber"},
                            status_code=404)
    cols = ("email", "plan", "status", "stripe_customer_id",
            "stripe_subscription_id", "checkout_session_id", "invite_link",
            "current_period_end", "created_ts", "updated_ts", "tv_username")
    return dict(zip(cols, row))


RESEND_API_KEY = os.environ.get("RESEND_API_KEY", "")
WELCOME_FROM = "SpyBeforeYouBuy <support@spybeforeyoubuytrading.com>"
WELCOME_SUBJECT = "Your SpyBeforeYouBuy access is ready"


def _resend_send(to_email: str, subject: str, text: str,
                 headers: dict | None = None) -> bool:
    """Send one email through Resend from the support@ identity
    (domain-authenticated, so it does not land in spam like the old
    personal-Gmail sends). True on success; failures are logged."""
    if SBYB_TEST_MODE:
        print(f"[email] TEST MODE send to {to_email}: {subject}",
              flush=True)
        return True
    if not RESEND_API_KEY:
        print(f"[email] no RESEND_API_KEY - cannot send to {to_email}",
              flush=True)
        return False
    try:
        payload = {"from": WELCOME_FROM, "to": [to_email],
                   "subject": subject, "text": text}
        if headers:
            payload["headers"] = headers
        body = json.dumps(payload).encode()
        req = urllib.request.Request(
            "https://api.resend.com/emails", data=body, method="POST")
        req.add_header("Authorization", f"Bearer {RESEND_API_KEY}")
        req.add_header("Content-Type", "application/json")
        # api.resend.com sits behind Cloudflare, which 403s the
        # default Python-urllib signature (error code 1010) before
        # the request ever reaches Resend - send a normal UA.
        req.add_header("User-Agent",
                       "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                       "AppleWebKit/537.36 (KHTML, like Gecko) "
                       "Chrome/130.0 Safari/537.36")
        req.add_header("Accept", "application/json")
        urllib.request.urlopen(req, timeout=20).read()
        return True
    except urllib.error.HTTPError as e:
        detail = ""
        try:
            detail = e.read().decode("utf-8", "replace")[:300]
        except Exception:
            pass
        print(f"[email] Resend send failed for {to_email}: {e} | {detail}",
              flush=True)
        return False
    except Exception as e:
        print(f"[email] Resend send failed for {to_email}: {e}",
              flush=True)
        return False


def _welcome_compose(sub: dict) -> tuple[str, str]:
    """The welcome email copy - single source of truth (moved here
    from welcome_email.py, wording unchanged)."""
    plan = sub.get("plan") or "Membership"
    status = sub.get("status") or ""
    trial = ("\nYour 3-day free trial has started. Your card is only "
             "charged if you stay past the trial. The free trial is "
             "one per person, ever."
             if status == "trialing" else "")
    if plan == IO_PLAN:
        body = f"""Hi - thanks for joining SpyBeforeYouBuy. Your Indicators Only plan is active.{trial}

If this landed in your spam or junk folder, move it to your inbox first - the links below will not work properly from spam.

Did you enter your TradingView username when you paid? Then you are done - your indicators are being switched on.
If not, tap this link and enter it now: {GATE_BASE}/tradingview
No TradingView account yet? Make a free one at tradingview.com first, then enter your username at the same link.

They show up in TradingView under Indicators, then Invite-only scripts. I switch them on by hand, so they can take up to 24 hours to appear. If they are not there after 24 hours, reply to this email and I will sort it.

Questions? Reply to this email or write to {SUPPORT_EMAIL} and I will get you sorted.

SpyBeforeYouBuy"""
        return WELCOME_SUBJECT, body
    code = (sub.get("invite_link") or "").split("https://t.me/+", 1)[-1]
    invite = sub.get("invite_link") or ""
    tg = (f"\nStep 5 - Telegram\nThe channel keeps running while everyone "
          f"moves to Discord - this is your personal join link for it:\n"
          f"{invite}\n" if invite else "")
    body = f"""Hi - thanks for joining SpyBeforeYouBuy. Your {plan} plan is active and your access is ready.{trial}

If this landed in your spam or junk folder, move it to your inbox first - the links below will not work properly from spam.

Step 1 - Join the Discord server
Tap this link, read the terms and tap agree:
{GATE_BASE}/agree-discord/Ybz5mGVXpE
You land on the free side of the server first - Step 2 turns on the rest.

Step 2 - Turn on your paid channels
Tap your personal claim link:
{GATE_BASE}/discord-claim/{code}
Read the terms, tap agree, and enter your Discord username - the name you joined the server with. Your paid channels switch on within about 15 minutes. The link is only for you - do not share it.

Step 3 - Turn on your TradingView indicators
Did you enter your TradingView username when you paid? Then you are done - your indicators are being switched on.
If not, tap this link and enter it now: {GATE_BASE}/tradingview
No TradingView account yet? Make a free one at tradingview.com first, then enter your username at the same link.

They show up in TradingView under Indicators, then Invite-only scripts. I switch them on by hand, so they can take up to 24 hours to appear. If they are not there after 24 hours, reply to this email and I will sort it.

Step 4 - Put the GEX app on your phone
Sign in with your subscription email - this email address. Then follow the iPhone / Samsung steps here: https://spybeforeyoubuytrading.com/gex-heatmap/#gex-app-install
{tg}
Questions? Reply to this email or write to {SUPPORT_EMAIL} and I will get you sorted.

SpyBeforeYouBuy"""
    return WELCOME_SUBJECT, body


def _key_ok(key: str) -> bool:
    return bool(SITE_SUBS_READ_KEY) and hmac.compare_digest(
        key, SITE_SUBS_READ_KEY)


@app.post("/email/welcome-run")
def email_welcome_run(key: str = ""):
    """Keyed: send the welcome email to every subscriber whose record
    is complete and who has not been welcomed yet. The VM cron hits
    this every 15 minutes via welcome_email.py."""
    if not _key_ok(key):
        return JSONResponse({"detail": "not found"}, status_code=404)
    con = _subs_db()
    sent, skipped = [], []
    try:
        rows = con.execute(
            """SELECT email, plan, status, invite_link, welcome_sent_ts,
                      stripe_subscription_id
               FROM site_subs""").fetchall()
        for email, plan, status, invite, sent_ts, sub_id in rows:
            if status not in TV_GOOD_STATUSES or sent_ts:
                continue
            if sub_id:
                # The local flag dies with every database wipe; the
                # Stripe subscription metadata does not. A welcomed
                # subscription is never emailed again.
                durable = _stripe_welcomed_ts(sub_id)
                if durable:
                    con.execute(
                        "UPDATE site_subs SET welcome_sent_ts=? "
                        "WHERE email=?", (durable, email))
                    con.commit()
                    skipped.append(
                        {"email": email,
                         "reason": "already welcomed (Stripe record)"})
                    continue
            if plan != IO_PLAN and not invite:
                skipped.append({"email": email,
                                "reason": "invite link not on file yet"})
                continue
            subject, body = _welcome_compose(
                {"plan": plan, "status": status, "invite_link": invite})
            if _resend_send(email, subject, body):
                now = time.time()
                con.execute(
                    "UPDATE site_subs SET welcome_sent_ts=? "
                    "WHERE email=?", (now, email))
                con.commit()
                if sub_id:
                    _stripe_mark_welcomed(sub_id, now)
                sent.append({"email": email, "plan": plan})
            else:
                skipped.append({"email": email,
                                "reason": "send failed - see app logs"})
    finally:
        con.close()
    return {"sent": sent, "skipped": skipped}


REFERRAL_EMAIL_SUBJECT = "Your referral link"
# Monthly reminder rule (Justin's order, Dec 1 2026, supersedes the
# Nov 18 2026 once-ever / refund-window timing): the referral email
# goes to current subscribers only (status active - a trialing
# member is not eligible until their trial has expired and the
# first charge has landed), at most once per member per 30 days.
REF_EMAIL_STATUSES = ("active",)
REF_EMAIL_TEST_SKIP = {"jgwwinnipeg@yahoo.com"}
REF_EMAIL_MIN_GAP_SECS = 30 * 86400
# Kept for the record: the old Nov 18 2026 rule sent the email once
# per member ever, only after a 3-day window from the first charge.
REFUND_WINDOW_SECS = 3 * 86400


def _referral_email_compose(sub: dict) -> tuple[str, str]:
    """The referral email (Justin's order, Nov 13 2026): carries the
    member's personal /ref/<code> link and the plain program
    explanation. Since Dec 1 2026 it is a monthly reminder to
    current subscribers past their trial (see email_referral_run)."""
    code = sub.get("ref_code") or ""
    body = f"""Hi - here is your personal referral link:
{GATE_BASE}/ref/{code}

Share it with anyone who trades. A friend who joins Monthly through your link gets their first month for $10 instead of $20.

Once their first payment is 3 days old, a free month is added to your account. It comes off your next renewal automatically - you do not need to do anything.

You can bank up to 12 free months.

SpyBeforeYouBuy"""
    return REFERRAL_EMAIL_SUBJECT, body


def _stripe_ref_email_ts(sub_id):
    """Durable last-sent marker on the Stripe subscription
    (metadata.ref_email_sent_ts) - same pattern as welcome_sent_ts,
    so a database wipe can never cause an early resend."""
    if not STRIPE_SECRET_KEY or not sub_id or SBYB_TEST_MODE:
        return None
    try:
        sub = _stripe_get(f"subscriptions/{sub_id}")
        raw = (sub.get("metadata") or {}).get("ref_email_sent_ts")
        return float(raw) if raw else None
    except Exception as e:
        print(f"[email] ref-email check failed for {sub_id}: {e}",
              flush=True)
        return None


def _stripe_mark_ref_email(sub_id, ts) -> bool:
    if not STRIPE_SECRET_KEY or not sub_id or SBYB_TEST_MODE:
        return False
    try:
        data = urllib.parse.urlencode(
            {"metadata[ref_email_sent_ts]": str(int(ts))}).encode()
        req = urllib.request.Request(
            f"https://api.stripe.com/v1/subscriptions/{sub_id}",
            data=data, method="POST")
        req.add_header("Authorization", f"Bearer {STRIPE_SECRET_KEY}")
        urllib.request.urlopen(req, timeout=20).read()
        return True
    except Exception as e:
        print(f"[email] ref-email mark failed for {sub_id}: {e}",
              flush=True)
        return False


def _refund_window_end(sub_id, created_ts):
    """Epoch when the member's refund window expires: 3 days after
    the first charge. Paid upfront, the charge lands at signup.
    Still trialing, there is no charge yet, so None. Converted from
    a trial, the charge lands at trial_end. No subscription on file
    (Lifetime), the one payment is at signup. None also when Stripe
    cannot be read - fail closed, never send early."""
    if not sub_id:
        return (float(created_ts) + REFUND_WINDOW_SECS) \
            if created_ts else None
    try:
        sub = _stripe_get(f"subscriptions/{sub_id}")
    except Exception as e:
        print(f"[email] refund-window check failed for {sub_id}: "
              f"{e}", flush=True)
        return None
    if (sub.get("status") or "") == "trialing":
        return None
    charge_ts = sub.get("trial_end") or sub.get("created") \
        or created_ts
    if not charge_ts:
        return None
    return float(charge_ts) + REFUND_WINDOW_SECS


def _first_charge_ts(sub_id, created_ts):
    """Epoch of the member's first charge, or None. Paid upfront,
    the charge lands at signup. Still trialing, there is no charge
    yet, so None. Converted from a trial, the charge lands at
    trial_end. No subscription on file, the row's created_ts is the
    purchase moment. None also when Stripe cannot be read - fail
    closed, never send early."""
    if not sub_id:
        return float(created_ts) if created_ts else None
    try:
        sub = _stripe_get(f"subscriptions/{sub_id}")
    except Exception as e:
        print(f"[email] first-charge check failed for {sub_id}: "
              f"{e}", flush=True)
        return None
    if (sub.get("status") or "") == "trialing":
        return None
    charge_ts = sub.get("trial_end") or sub.get("created") \
        or created_ts
    return float(charge_ts) if charge_ts else None


@app.post("/email/referral-run")
def email_referral_run(key: str = ""):
    """Keyed: send the referral-link email as a MONTHLY reminder
    (Justin's order Dec 1, 2026). Eligible: current subscribers
    (status active) whose trial has expired - the first charge has
    landed - and who have not been sent it in the last 30 days.
    The last-sent marker is the Stripe subscription metadata,
    mirrored in the app record, so a database wipe can never cause
    an early resend. Lifetime members never get this email
    (Justin's order Nov 24, 2026)."""
    if not _key_ok(key):
        return JSONResponse({"detail": "not found"}, status_code=404)
    con = _subs_db()
    sent, skipped = [], []
    preview = None
    try:
        rows = con.execute(
            """SELECT email, plan, status, created_ts,
                      ref_email_sent_ts, stripe_subscription_id
               FROM site_subs""").fetchall()
        now = time.time()
        for email, plan, status, created_ts, sent_ts, sub_id in rows:
            if status == "lifetime" or \
                    (plan or "").strip().lower() == "lifetime":
                skipped.append(
                    {"email": email,
                     "reason": "lifetime - no referral email"})
                continue
            if status == "trialing":
                skipped.append({"email": email,
                                "reason": "still on trial"})
                continue
            if status not in REF_EMAIL_STATUSES:
                continue
            if (email or "").strip().lower() in REF_EMAIL_TEST_SKIP:
                skipped.append({"email": email, "reason": "tester row"})
                continue
            last_sent = sent_ts or 0
            if sub_id:
                durable = _stripe_ref_email_ts(sub_id)
                if durable and durable > last_sent:
                    last_sent = durable
                    con.execute(
                        "UPDATE site_subs SET ref_email_sent_ts=? "
                        "WHERE email=?", (durable, email))
                    con.commit()
            if last_sent and \
                    now - last_sent < REF_EMAIL_MIN_GAP_SECS:
                skipped.append(
                    {"email": email,
                     "reason": "already sent this month"})
                continue
            if _first_charge_ts(sub_id, created_ts) is None:
                skipped.append(
                    {"email": email,
                     "reason": "first charge not confirmed"})
                continue
            code = _ref_code(email)
            if not code or len(code) != 8:
                skipped.append(
                    {"email": email,
                     "reason": "referral code could not be derived"})
                print(f"[email] referral code not derivable for "
                      f"{email}", flush=True)
                continue
            subject, body = _referral_email_compose(
                {"ref_code": code})
            if _resend_send(email, subject, body):
                con.execute(
                    "UPDATE site_subs SET ref_email_sent_ts=? "
                    "WHERE email=?", (now, email))
                con.commit()
                if sub_id:
                    _stripe_mark_ref_email(sub_id, now)
                sent.append({"email": email, "plan": plan,
                             "code": code})
                if preview is None:
                    preview = {"to": email, "subject": subject,
                               "body": body}
            else:
                skipped.append({"email": email,
                                "reason": "send failed - see app logs"})
    finally:
        con.close()
    return {"sent": sent, "skipped": skipped, "preview": preview}


@app.post("/email/test-referral")
def email_test_referral(payload: dict, key: str = ""):
    """Keyed: one-off [TEST] referral email to any address - derives
    the code from the address, ignores and does not set any marker,
    and needs no subscriber row. For eyeballing the real render."""
    if not _key_ok(key):
        return JSONResponse({"detail": "not found"}, status_code=404)
    email = (payload.get("email") or "").strip().lower()
    if not email:
        return JSONResponse({"detail": "email required"},
                            status_code=400)
    code = _ref_code(email)
    subject, body = _referral_email_compose({"ref_code": code})
    ok = _resend_send(email, "[TEST] " + subject, body)
    return {"sent": ok, "to": email, "code": code}


@app.post("/email/mark-welcomed")
def email_mark_welcomed(payload: dict, key: str = ""):
    """Keyed backfill: record that a subscriber has already been
    welcomed - sets the local flag AND the durable marker on the
    Stripe subscription, so no future database wipe can trigger a
    re-send. Used for subscribers welcomed before the Stripe-side
    marker existed."""
    if not _key_ok(key):
        return JSONResponse({"detail": "not found"}, status_code=404)
    email = (payload.get("email") or "").strip().lower()
    con = _subs_db()
    try:
        row = con.execute(
            "SELECT stripe_subscription_id, welcome_sent_ts "
            "FROM site_subs WHERE email=?", (email,)).fetchone()
        if not row:
            return JSONResponse({"detail": "no such subscriber"},
                                status_code=404)
        ts = row[1] or time.time()
        con.execute("UPDATE site_subs SET welcome_sent_ts=? "
                    "WHERE email=?", (ts, email))
        con.commit()
    finally:
        con.close()
    marked = _stripe_mark_welcomed(row[0], ts) if row[0] else False
    return {"email": email, "welcome_sent_ts": ts,
            "stripe_marked": marked}


@app.post("/stripe/cancel-sub")
def stripe_cancel_sub(payload: dict, key: str = ""):
    """Keyed: cancel a subscriber's Stripe subscription at period
    end (cancel_at_period_end) - the act happens now, no further
    charge is ever taken, and access runs to the end of the current
    period (for a trialing subscription, the trial end - it never
    converts). Backs the support reply Justin approved Nov 4 2026:
    cancellations get that reply sent AND the cancellation carried
    out. Same key guard as /stripe/subs."""
    if not _key_ok(key):
        return JSONResponse({"detail": "not found"}, status_code=404)
    email = (payload.get("email") or "").strip().lower()
    if not email:
        return JSONResponse({"detail": "email required"}, status_code=400)
    if not STRIPE_SECRET_KEY:
        return JSONResponse({"detail": "stripe key not configured"},
                            status_code=500)
    con = _subs_db()
    try:
        row = con.execute(
            "SELECT stripe_subscription_id FROM site_subs "
            "WHERE email=?", (email,)).fetchone()
    finally:
        con.close()
    if not row or not row[0]:
        return JSONResponse({"detail": "no subscription on file"},
                            status_code=404)
    sub_id = row[0]
    immediate = bool(payload.get("immediate"))
    try:
        if immediate:
            # DELETE cancels right now - used for test-account
            # teardowns where the record must stop existing today,
            # not at period end.
            req = urllib.request.Request(
                f"https://api.stripe.com/v1/subscriptions/{sub_id}",
                method="DELETE")
        else:
            data = urllib.parse.urlencode(
                {"cancel_at_period_end": "true"}).encode()
            req = urllib.request.Request(
                f"https://api.stripe.com/v1/subscriptions/{sub_id}",
                data=data, method="POST")
        req.add_header("Authorization", f"Bearer {STRIPE_SECRET_KEY}")
        sub = json.loads(urllib.request.urlopen(req, timeout=20).read())
    except Exception as e:
        print(f"[stripe] cancel failed for {email} ({sub_id}): {e}",
              flush=True)
        return JSONResponse({"detail": "stripe cancel failed"},
                            status_code=502)
    items = (sub.get("items") or {}).get("data") or []
    period_end = sub.get("current_period_end") or (
        items[0].get("current_period_end") if items else None)
    print(f"[stripe] cancel {'IMMEDIATE' if immediate else 'at period end'}"
          f": {email} sub={sub_id} status={sub.get('status')} "
          f"period_end={period_end}", flush=True)
    if not immediate and sub.get("cancel_at_period_end"):
        # Stamp the row now so the subs feed tells the truth even
        # before the subscription.updated webhook lands.
        try:
            con = _subs_db()
            try:
                con.execute(
                    """UPDATE site_subs SET cancel_at_period_end=1,
                       canceled_ts=COALESCE(canceled_ts, ?),
                       updated_ts=? WHERE email=?""",
                    (time.time(), time.time(), email))
                con.commit()
            finally:
                con.close()
        except Exception as e:
            print(f"[stripe] cancel stamp failed for {email}: {e}",
                  flush=True)
    return {"email": email, "subscription": sub_id,
            "status": sub.get("status"),
            "cancel_at_period_end": sub.get("cancel_at_period_end"),
            "current_period_end": period_end,
            "ended_at": sub.get("ended_at")}


# ---------- switch offer (Justin's spec, Dec 3 2026) ----------
# A current subscriber switches to a LONGER term with a special
# code Justin offers only to subscribers (posted in Telegram, never
# on the site). The subscription changes IN PLACE: the price on the
# existing subscription is swapped with create_prorations, so
# unused days on the current plan credit the first invoice of the
# new term and there is one subscription throughout.
#
# The offer itself is a bare Stripe coupon tagged sbyb=switch-offer
# whose metadata carries the code word, the window end and an armed
# flag. Stripe is the store, so Justin arms/disarms with the keyed
# endpoints below - no redeploy, and a redeploy cannot lose an
# armed offer. There is NO promotion code for a switch offer: the
# coupon is applied by the app directly to the subscription, so
# the discount can never be typed at a Payment Link checkout, and
# the /switch page only honours it for a live subscriber whose
# identity has not already used a switch offer (sbyb_switch_used_ts,
# the same identity machinery as the cancel-save one-time lock).
SWITCH_OFFER_TAG = "switch-offer"
SWITCH_PLAN_ORDER = {"monthly": 1, "quarterly": 2, "yearly": 3,
                     "lifetime": 4}
SWITCH_PLAN_CENTS = {"monthly": 2000, "quarterly": 4500,
                     "yearly": 15000, "lifetime": 50000}
SWITCH_PLAN_BLURB = {"monthly": "$20.00/month",
                     "quarterly": "$45.00 every 3 months",
                     "yearly": "$150.00/year",
                     "lifetime": "$500.00 one time"}
_SWITCH_OFFER_CACHE = {"data": None, "ts": 0.0}
_SWITCH_INPUT = ('style="padding:12px 16px;border-radius:8px;'
                 'border:1px solid #3a4542;background:#111;'
                 'color:#fff;width:320px;max-width:84vw"')


def _switch_offer(force=False):
    """The live switch offer from Stripe, or None. Cached 60s."""
    now = time.time()
    if (not force and _SWITCH_OFFER_CACHE["data"] is not None
            and now - _SWITCH_OFFER_CACHE["ts"] < 60):
        return _SWITCH_OFFER_CACHE["data"] or None
    offer = None
    try:
        coupons = _stripe_get("coupons?limit=100").get("data") or []
        for c in coupons:
            meta = c.get("metadata") or {}
            if (meta.get("sbyb") != SWITCH_OFFER_TAG
                    or str(meta.get("armed")) != "1"
                    or not c.get("valid")):
                continue
            try:
                ends = float(meta.get("ends_at") or 0)
            except (TypeError, ValueError):
                ends = 0
            if ends > now and meta.get("code"):
                pct = c.get("percent_off")
                if isinstance(pct, float) and pct.is_integer():
                    pct = int(pct)
                offer = {"code": str(meta["code"]).upper(),
                         "percent": pct,
                         "ends_at": ends,
                         "coupon_id": c.get("id")}
                break
    except Exception as e:
        print(f"[switch] offer read failed: {e}", flush=True)
    _SWITCH_OFFER_CACHE.update(
        {"data": offer if offer is not None else False, "ts": now})
    return offer


def _switch_disarm_all():
    """Mark every armed switch-offer coupon disarmed. Returns how
    many were live. Best effort per coupon."""
    n = 0
    try:
        coupons = _stripe_get("coupons?limit=100").get("data") or []
    except Exception:
        return 0
    for c in coupons:
        meta = c.get("metadata") or {}
        if (meta.get("sbyb") == SWITCH_OFFER_TAG
                and str(meta.get("armed")) == "1"):
            try:
                _stripe_post(f"coupons/{c['id']}",
                             {"metadata[armed]": "0"})
                n += 1
            except Exception as e:
                print(f"[switch] disarm failed for {c.get('id')}: "
                      f"{e}", flush=True)
    return n


@app.post("/stripe/switch-offer")
def switch_offer_arm(payload: dict, key: str = ""):
    """Keyed: arm a switch offer {code, percent, ends_at}. One
    live at a time - arming disarms any previous offer first."""
    if not _key_ok(key):
        return JSONResponse({"detail": "not found"}, status_code=404)
    if not STRIPE_SECRET_KEY:
        return JSONResponse({"detail": "stripe key not configured"},
                            status_code=500)
    code = (payload.get("code") or "").strip().upper()
    try:
        percent = int(payload.get("percent"))
        ends_at = float(payload.get("ends_at"))
    except (TypeError, ValueError):
        percent, ends_at = 0, 0
    if not code or len(code) > 24 or not code.replace("-", "").replace("_", "").isalnum():
        return {"ok": False,
                "reason": "code must be 1-24 letters, numbers, - or _"}
    if not (1 <= percent <= 90):
        return {"ok": False, "reason": "percent must be 1 to 90"}
    if ends_at <= time.time():
        return {"ok": False, "reason": "ends_at must be in the future"}
    try:
        products = []
        for p in PROMO_PLANS.values():
            prod = _stripe_get(f"prices/{p['price_id']}").get("product")
            if prod and prod not in products:
                products.append(prod)
        _switch_disarm_all()
        fields = {"percent_off": str(percent), "duration": "once",
                  "name": f"Switch offer - {percent}% off ({code})",
                  "metadata[sbyb]": SWITCH_OFFER_TAG,
                  "metadata[code]": code,
                  "metadata[ends_at]": str(int(ends_at)),
                  "metadata[armed]": "1"}
        for i, prod in enumerate(products):
            fields[f"applies_to[products][{i}"] = prod
        coupon = _stripe_post("coupons", fields)
    except Exception as e:
        return {"ok": False, "reason": f"arm failed: {e}"}
    _SWITCH_OFFER_CACHE.update({"data": None, "ts": 0.0})
    print(f"[switch] offer armed: code={code} percent={percent} "
          f"ends_at={int(ends_at)} coupon={coupon.get('id')}",
          flush=True)
    return {"ok": True, "code": code, "percent": percent,
            "ends_at": int(ends_at), "coupon_id": coupon.get("id")}


@app.post("/stripe/switch-offer-off")
def switch_offer_off(key: str = ""):
    """Keyed: disarm the live switch offer, if any."""
    if not _key_ok(key):
        return JSONResponse({"detail": "not found"}, status_code=404)
    if not STRIPE_SECRET_KEY:
        return JSONResponse({"detail": "stripe key not configured"},
                            status_code=500)
    n = _switch_disarm_all()
    _SWITCH_OFFER_CACHE.update({"data": None, "ts": 0.0})
    print(f"[switch] offer disarmed ({n} live)", flush=True)
    return {"ok": True, "disarmed": n > 0}


def _identity_switch_used(con, email, tv=None, card=None):
    for kind, key in _identity_keys(email=email, tv=tv, card=card):
        row = con.execute(
            "SELECT switch_used_ts FROM identity_flags "
            "WHERE kind=? AND key=?", (kind, key)).fetchone()
        if row and row[0]:
            return True
    return False


def _stamp_switch_used(con, email):
    """Mark an identity switch-used on every known key, locally
    and on Stripe - the one-time lock for switch offers."""
    customer_id, sub_id, tv = _sub_ids(con, email)
    card = _stripe_card_fingerprint(customer_id)
    keys = _identity_keys(email=email, tv=tv, card=card)
    ts = time.time()
    for kind, key in keys:
        _flag_stamp(con, kind, key, "switch", ts, sub_id)
    _stripe_stamp_identity(sub_id=sub_id, customer_id=customer_id,
                           switch_ts=ts, tv=tv, card=card)
    print(f"[switch] switch stamped for {email}: "
          f"keys={[k for k, _ in keys]} sub={sub_id}", flush=True)


def _switch_line_proration(line):
    """Basil-shape proration flag: parent.subscription_item_details
    .proration (the old top-level line.proration is gone)."""
    return bool((((line.get("parent") or {})
                  .get("subscription_item_details") or {})
                 .get("proration")))


def _switch_quote_fields(inv, target_price, plain_inv=None):
    """Report fields from a preview or the real first invoice.

    An interval-changing switch preview mixes two invoices: the
    proration lines (unused-time credit + the new plan's stub
    period, charged at the switch) and the first full period of
    the new plan (charged when the stub ends). So: first charge =
    the proration lines summed; new term end = the stub's end;
    the full-period line is the NEXT regular charge. The coupon
    discount is baked into the stub line's amount on this API
    version (total_discount_amounts stays empty), so the exact
    discount is the stub difference against the same preview run
    without the coupon (plain_inv)."""
    credit = 0
    pror_net = 0
    pror_pos = 0
    stub_end = None
    next_amount = 0
    next_start = None
    last_end = None
    for line in (inv.get("lines") or {}).get("data") or []:
        amt = line.get("amount") or 0
        period = line.get("period") or {}
        if _switch_line_proration(line):
            pror_net += amt
            if amt < 0:
                credit += -amt
            else:
                pror_pos += amt
            if period.get("end"):
                stub_end = max(stub_end or 0, period["end"])
        else:
            next_amount += amt
            if period.get("start"):
                next_start = min(next_start or period["start"],
                                 period["start"])
            if period.get("end"):
                last_end = max(last_end or 0, period["end"])
    discount = None
    if plain_inv is not None:
        plain_pos = sum(
            (l.get("amount") or 0)
            for l in (plain_inv.get("lines") or {}).get("data") or []
            if _switch_line_proration(l) and (l.get("amount") or 0) > 0)
        discount = plain_pos - pror_pos
    return {"proration_credit_cents": credit,
            "discount_cents": discount,
            "first_charge_cents": max(pror_net, 0),
            "credit_balance_cents": max(-pror_net, 0),
            "next_amount_cents": next_amount or None,
            "next_charge_ts": next_start,
            "new_period_end": stub_end or last_end}


def _switch_check(con, email, code, to_plan):
    """Every gate for a switch, in order. Returns (problem, ctx) -
    problem is the plain member-facing reason, or None with ctx
    holding the row, offer, live subscription and item."""
    offer = _switch_offer()
    if not offer:
        return ("No switch offer is running right now. Switch "
                "offers are announced in the Telegram channel when "
                "they open.", None)
    if not code or code.strip().upper() != offer["code"]:
        return ("That code does not match the current switch "
                "offer. Check the code from the Telegram post and "
                "try again.", None)
    if to_plan not in SWITCH_PLAN_ORDER:
        return ("Pick a longer plan to switch to.", None)
    d = _save_row(con, email)
    if not d:
        return ("No subscription found for that email. Make sure "
                "it is the email you subscribed with.", None)
    if d["plan"] == "Lifetime" or d["status"] == "lifetime":
        return ("Lifetime is a one-time payment - there is no "
                "longer term to switch to.", None)
    if d["plan"] == IO_PLAN:
        return ("Indicators Only cannot be switched with this "
                "offer.", None)
    if not d["stripe_subscription_id"]:
        return ("No live subscription on file for that email.", None)
    if d["status"] not in ("active", "trialing"):
        return (f"Your subscription is {d['status']} right now, so "
                "it cannot switch. Email "
                f"{SUPPORT_EMAIL} and I will sort it out.", None)
    try:
        sub = _stripe_get(f"subscriptions/{d['stripe_subscription_id']}")
    except Exception:
        return ("I could not read your subscription just now - "
                "try again in a minute.", None)
    if sub.get("status") not in ("active", "trialing"):
        return ("Your subscription is not active right now, so it "
                "cannot switch.", None)
    items = (sub.get("items") or {}).get("data") or []
    if not items:
        return ("Your subscription has nothing to switch.", None)
    cur_price = ((items[0].get("price") or {}).get("id")) or ""
    cur_key = next((k for k, p in PROMO_PLANS.items()
                    if p["price_id"] == cur_price), None) or (
                        (d["plan"] or "").strip().lower())
    if SWITCH_PLAN_ORDER.get(to_plan, 0) <= SWITCH_PLAN_ORDER.get(
            cur_key, 0):
        if cur_key == "yearly":
            return ("You are already on Yearly - the longest "
                    "plan there is.", None)
        return (f"You are on {cur_key.capitalize()} already - "
                "pick a longer plan.", None)
    card = _stripe_card_fingerprint(d["stripe_customer_id"])
    if _identity_switch_used(con, email, tv=d["tv_username"],
                             card=card):
        return ("This switch offer has already been used on your "
                "subscription - it is one per member.", None)
    return (None, {"row": d, "offer": offer, "sub": sub,
                   "item": items[0], "cur_key": cur_key})


def _switch_preview(ctx, to_plan, proration_date, with_coupon=True):
    """Stripe's invoice preview for the proposed swap. This
    account's API version has no GET /invoices/upcoming (404 on
    the first live quote, Dec 3 2026) - previews are
    POST /invoices/create_preview with subscription_details."""
    offer, sub, item = ctx["offer"], ctx["sub"], ctx["item"]
    target = PROMO_PLANS[to_plan]
    f = {"subscription": sub["id"],
         "subscription_details[items][0][id]": item["id"],
         "subscription_details[items][0][price]": target["price_id"],
         "subscription_details[proration_date]": str(proration_date),
         "subscription_details[proration_behavior]":
             "create_prorations"}
    if with_coupon:
        f["discounts[0][coupon]"] = offer["coupon_id"]
    if sub.get("status") == "trialing" and sub.get("trial_end"):
        f["subscription_details[trial_end]"] = str(
            int(sub["trial_end"]))
    return _stripe_post("invoices/create_preview", f)


def _fmt_cents(c):
    if c is None:
        return "-"
    return f"${c / 100:,.2f}"


def _lifetime_quote(ctx):
    """Lifetime switch math: the $500 one-time price, minus the
    offer percent, minus the unused-days value of the current
    plan (its price prorated over the paid period still left -
    the same proration idea as the recurring path, computed from
    the subscription's paid period). Trialing members have paid
    nothing yet, so their credit is 0."""
    sub, offer = ctx["sub"], ctx["offer"]
    price = SWITCH_PLAN_CENTS["lifetime"]
    pct_off = int(round(price * (offer["percent"] or 0) / 100))
    credit = 0
    if sub.get("status") != "trialing":
        item = ctx["item"]
        start = (item.get("current_period_start")
                 or sub.get("current_period_start"))
        end = (item.get("current_period_end")
               or sub.get("current_period_end"))
        cur_price = SWITCH_PLAN_CENTS.get(ctx["cur_key"])
        if start and end and cur_price and end > start:
            frac = (float(end) - time.time()) / (float(end)
                                                  - float(start))
            credit = int(round(cur_price
                               * max(0.0, min(1.0, frac))))
    return {"price_cents": price, "percent_off_cents": pct_off,
            "credit_cents": credit,
            "charge_cents": max(0, price - pct_off - credit)}


def _switch_charge_lifetime(ctx, lq):
    """Charge the exact quoted Lifetime amount to the member's
    card on file (off-session PaymentIntent - no checkout, so the
    member can never be charged a cent more than the quote).
    Returns (payment_intent, problem). A zero charge skips the
    charge entirely."""
    if lq["charge_cents"] <= 0:
        return ({"id": "free", "status": "succeeded"}, None)
    customer = ctx["row"]["stripe_customer_id"]
    pm = None
    try:
        pms = _stripe_get(
            f"payment_methods?customer={customer}&type=card&limit=1"
        ).get("data") or []
        if pms:
            pm = pms[0].get("id")
    except Exception:
        pm = None
    if not pm:
        return (None, "I could not find a card on file for your "
                      f"subscription. Email {SUPPORT_EMAIL} and I "
                      "will switch you by hand.")
    try:
        pi = _stripe_post("payment_intents", {
            "amount": str(lq["charge_cents"]), "currency": "usd",
            "customer": customer, "payment_method": pm,
            "off_session": "true", "confirm": "true",
            "description": "SpyBeforeYouBuy Lifetime - plan switch",
            "metadata[sbyb_switch]": "lifetime",
            "metadata[sbyb_from]": ctx["cur_key"]})
    except Exception as e:
        print(f"[switch] lifetime charge failed for "
              f"{ctx['row']['email']}: {e}", flush=True)
        return (None, "Your card did not accept the charge, so "
                      "nothing was changed - your current plan is "
                      f"untouched. Email {SUPPORT_EMAIL} and I "
                      "will sort it out.")
    if pi.get("status") != "succeeded":
        print(f"[switch] lifetime charge not completed for "
              f"{ctx['row']['email']}: status={pi.get('status')}",
              flush=True)
        return (None, "Your card needs a quick confirmation I "
                      "cannot do here, so nothing was changed - "
                      "your current plan is untouched. Email "
                      f"{SUPPORT_EMAIL} and I will switch you by "
                      "hand.")
    return (pi, None)


_SWITCH_FORM = """<p>Switch to a longer plan with a switch code
from the Telegram offer. Enter the email you subscribed with, the
switch code, and the plan you want.</p>
<form method="post" action="/switch/quote">
<p><input name="email" type="email" required placeholder="Email you subscribed with"
__STYLE__></p>
<p><input name="code" type="text" required placeholder="Switch code"
__STYLE__></p>
<p><select name="to_plan" __STYLE__>
<option value="quarterly">Quarterly - $45.00 every 3 months</option>
<option value="yearly">Yearly - $150.00/year</option>
<option value="lifetime">Lifetime - $500.00 one time</option>
</select></p>
<p><button class="btn" type="submit" style="border:0;cursor:pointer">SEE MY SWITCH PRICE</button></p>
</form>""".replace("__STYLE__", _SWITCH_INPUT)


def _switch_page(body):
    return HTMLResponse(ACCESS_PAGE.replace("__BODY__", body))


@app.get("/switch", response_class=HTMLResponse)
def switch_page():
    return _switch_page(
        '<div class="big">Switch to a longer plan.</div>'
        + _SWITCH_FORM)


@app.post("/switch/quote")
async def switch_quote(request: Request):
    from urllib.parse import parse_qs
    form = parse_qs((await request.body()).decode("utf-8", "replace"))
    email = (form.get("email", [""])[0] or "").strip().lower()[:254]
    code = (form.get("code", [""])[0] or "").strip()
    to_plan = (form.get("to_plan", [""])[0] or "").strip().lower()
    con = _subs_db()
    try:
        problem, ctx = _switch_check(con, email, code, to_plan)
        if problem:
            return _switch_page(
                f'<div class="big">Not this time.</div><p>{problem}'
                "</p>" + _SWITCH_FORM)
        offer = ctx["offer"]
        if to_plan == "lifetime":
            lq = _lifetime_quote(ctx)
            token = signer.dumps(
                {"e": email, "t": "lifetime",
                 "c": offer["coupon_id"], "exp": time.time() + 900})
            trial_line = (
                "<p>You are on a free trial, so there is no paid "
                "time to credit. Paying for Lifetime ends the "
                "trial - you keep full access as a Lifetime "
                "member.</p>"
                if ctx["sub"].get("status") == "trialing" else "")
            body = (
                '<div class="big">Your Lifetime price.</div>'
                f"<p>From {ctx['cur_key'].capitalize()} "
                f"({SWITCH_PLAN_BLURB[ctx['cur_key']]}) to "
                "Lifetime - one payment, no renewals, ever.</p>"
                f"<p>Lifetime price: "
                f"{_fmt_cents(lq['price_cents'])}<br>"
                f"{offer['percent']}% off: "
                f"-{_fmt_cents(lq['percent_off_cents'])}<br>"
                f"Credit for your unused time: "
                f"-{_fmt_cents(lq['credit_cents'])}</p>"
                f'<p><b>One-time charge: '
                f"{_fmt_cents(lq['charge_cents'])}</b>, charged to "
                "the card on your subscription when you confirm. "
                "The moment it goes through, your "
                f"{ctx['cur_key'].capitalize()} subscription is "
                "cancelled - you will never be billed for it "
                "again.</p>"
                f"{trial_line}"
                "<p>Nothing changes until you confirm, and if "
                "the charge does not go through, nothing changes "
                "at all.</p>"
                '<form method="post" action="/switch/confirm">'
                f'<input type="hidden" name="token" value="{token}">'
                '<p><button class="btn" type="submit" '
                'style="border:0;cursor:pointer">CONFIRM SWITCH'
                "</button></p></form>"
                f'<div class="small">Questions? Email '
                f"{SUPPORT_EMAIL}</div>")
            return _switch_page(body)
        pdate = int(time.time())
        try:
            preview = _switch_preview(ctx, to_plan, pdate)
        except Exception as e:
            print(f"[switch] preview failed for {email}: {e}",
                  flush=True)
            return _switch_page(
                '<div class="big">One moment.</div><p>I could not '
                "price that switch just now - try again in a "
                "minute.</p>" + _SWITCH_FORM)
        try:
            plain = _switch_preview(ctx, to_plan, pdate,
                                    with_coupon=False)
        except Exception:
            plain = None
        qf = _switch_quote_fields(preview, PROMO_PLANS[to_plan]
                                  ["price_id"], plain)
        token = signer.dumps(
            {"e": email, "t": to_plan, "c": offer["coupon_id"],
             "exp": time.time() + 900})
        trialing = ctx["sub"].get("status") == "trialing"
        charge_when = (
            "when your free trial ends on "
            + (_fmt_day(ctx["sub"].get("trial_end")) or "trial end")
            if trialing else "today")
        disc_line = (
            f"{offer['percent']}% off: "
            f"-{_fmt_cents(qf['discount_cents'])}<br>"
            if qf["discount_cents"] is not None else "")
        next_line = (
            f" After that it renews at "
            f"{_fmt_cents(qf['next_amount_cents'])} on "
            f"{_fmt_day(qf['next_charge_ts'])}."
            if qf["next_amount_cents"] else "")
        body = (
            '<div class="big">Your switch price.</div>'
            f"<p>From {ctx['cur_key'].capitalize()} "
            f"({SWITCH_PLAN_BLURB[ctx['cur_key']]}) to "
            f"{to_plan.capitalize()} "
            f"({SWITCH_PLAN_BLURB[to_plan]}).</p>"
            f"<p>New plan price: "
            f"{_fmt_cents(SWITCH_PLAN_CENTS[to_plan])}<br>"
            f"Credit for your unused time: "
            f"-{_fmt_cents(qf['proration_credit_cents'])}<br>"
            f"{disc_line}</p>"
            f'<p><b>First charge: '
            f"{_fmt_cents(qf['first_charge_cents'])}</b>, charged "
            f"{charge_when} - it covers {to_plan.capitalize()} "
            f"from now to {_fmt_day(qf['new_period_end'])}."
            f"{next_line}</p>"
            "<p>Nothing changes until you confirm. Your "
            "subscription stays the same one - no new checkout, "
            "no double billing.</p>"
            '<form method="post" action="/switch/confirm">'
            f'<input type="hidden" name="token" value="{token}">'
            '<p><button class="btn" type="submit" '
            'style="border:0;cursor:pointer">CONFIRM SWITCH'
            "</button></p></form>"
            f'<div class="small">Questions? Email {SUPPORT_EMAIL}'
            "</div>")
        return _switch_page(body)
    finally:
        con.close()


@app.post("/switch/confirm")
async def switch_confirm(request: Request):
    from urllib.parse import parse_qs
    from itsdangerous import BadSignature
    form = parse_qs((await request.body()).decode("utf-8", "replace"))
    token = (form.get("token", [""])[0] or "")
    try:
        data = signer.loads(token)
    except BadSignature:
        data = None
    if (not data or not data.get("e")
            or float(data.get("exp") or 0) < time.time()):
        return _switch_page(
            '<div class="big">That quote expired.</div><p>Quotes '
            "last 15 minutes. Start again and I will price it "
            "fresh.</p>" + _SWITCH_FORM)
    email, to_plan = data["e"], data["t"]
    con = _subs_db()
    try:
        offer = _switch_offer()
        if not offer or offer["coupon_id"] != data.get("c"):
            return _switch_page(
                '<div class="big">That offer has ended.</div>'
                "<p>The switch offer behind that quote is no "
                "longer live, so nothing was changed.</p>")
        problem, ctx = _switch_check(con, email, offer["code"],
                                     to_plan)
        if problem:
            return _switch_page(
                f'<div class="big">Not this time.</div><p>{problem}'
                "</p>" + _SWITCH_FORM)
        if to_plan == "lifetime":
            # Payment FIRST, and only on a confirmed payment:
            # stamp, cancel the recurring subscription, flip the
            # record to Lifetime. A failed or abandoned charge
            # leaves the recurring subscription untouched.
            lq = _lifetime_quote(ctx)
            pi, charge_problem = _switch_charge_lifetime(ctx, lq)
            if charge_problem:
                return _switch_page(
                    '<div class="big">Not this time.</div><p>'
                    f"{charge_problem}</p>" + _SWITCH_FORM)
            old_sub_id = ctx["sub"]["id"]
            _stamp_switch_used(con, email)
            try:
                _stripe_post(
                    f"subscriptions/{old_sub_id}",
                    {"metadata[sbyb_lifetime_switch]": "1",
                     "metadata[sbyb_switch_pi]": str(pi.get("id"))})
            except Exception as e:
                print(f"[switch] lifetime stamp failed for "
                      f"{email}: {e}", flush=True)
            cancel_ok = False
            for _attempt in range(2):
                try:
                    _stripe_post(
                        f"subscriptions/{old_sub_id}/cancel", {})
                    cancel_ok = True
                    break
                except Exception as e:
                    print(f"[switch] lifetime cancel failed for "
                          f"{email} (attempt {_attempt}): {e}",
                          flush=True)
            note = (f"Switched to Lifetime via switch offer "
                    f"{offer['code']} - one-time charge "
                    f"{lq['charge_cents']}c, PI {pi.get('id')}, "
                    f"from {ctx['cur_key']}"
                    + ("" if cancel_ok else
                       " - WARNING: recurring cancel FAILED, "
                       "cancel sub " + old_sub_id + " by hand"))
            con.execute(
                """UPDATE site_subs SET plan='Lifetime',
                   status='lifetime', stripe_subscription_id=NULL,
                   current_period_end=NULL,
                   cancel_at_period_end=0, ref_note=?,
                   updated_ts=? WHERE email=?""",
                (note, time.time(), email))
            con.commit()
            print(f"[switch] switched {email} {ctx['cur_key']} -> "
                  f"lifetime ({offer['percent']}% off) pi="
                  f"{pi.get('id')} charged={lq['charge_cents']} "
                  f"cancel_ok={cancel_ok}", flush=True)
            body = (
                '<div class="big">You are Lifetime now.</div>'
                f"<p>One payment of "
                f"<b>{_fmt_cents(lq['charge_cents'])}</b> is done "
                f"(Lifetime {_fmt_cents(lq['price_cents'])} - "
                f"{offer['percent']}% off "
                f"{_fmt_cents(lq['percent_off_cents'])} - unused "
                f"time credit {_fmt_cents(lq['credit_cents'])}). "
                f"Your {ctx['cur_key'].capitalize()} subscription "
                "is cancelled - no renewals, no more charges, "
                "ever.</p>"
                "<p>Your access does not change: same Telegram, "
                "same indicators, same everything - now for "
                "life.</p>"
                f'<div class="small">Questions? Email '
                f"{SUPPORT_EMAIL}</div>")
            return _switch_page(body)
        sub = ctx["sub"]
        trialing = sub.get("status") == "trialing"
        trial_end = sub.get("trial_end")
        if trialing and not trial_end:
            return _switch_page(
                '<div class="big">Not this time.</div><p>Your '
                "trial is live but Stripe shows no trial end to "
                "preserve, so I will not switch you mid-trial. "
                "Switch once your first payment lands.</p>")
        target = PROMO_PLANS[to_plan]
        proration_date = int(time.time())
        try:
            plain_inv = _switch_preview(ctx, to_plan, proration_date,
                                        with_coupon=False)
        except Exception:
            plain_inv = None
        fields = {"items[0][id]": ctx["item"]["id"],
                  "items[0][price]": target["price_id"],
                  "proration_behavior": "create_prorations",
                  "proration_date": str(proration_date),
                  "discounts[0][coupon]": offer["coupon_id"]}
        if sub.get("cancel_at_period_end"):
            fields["cancel_at_period_end"] = "false"
        if trialing:
            # Keep the trial exactly as it is; if Stripe refuses
            # that, the update fails and nothing changes.
            fields["trial_end"] = str(int(trial_end))
        try:
            updated = _stripe_post(f"subscriptions/{sub['id']}",
                                   fields)
        except Exception as e:
            print(f"[switch] swap refused for {email}: {e}",
                  flush=True)
            return _switch_page(
                '<div class="big">Stripe said no.</div><p>That '
                "switch could not be made - nothing was changed "
                f"and nothing was charged. Email {SUPPORT_EMAIL} "
                "and I will sort it out.</p>")
        u_items = (updated.get("items") or {}).get("data") or []
        new_end = updated.get("current_period_end") or (
            u_items[0].get("current_period_end") if u_items else None)
        actual = None
        try:
            invs = _stripe_get(
                f"invoices?subscription={sub['id']}&limit=1"
            ).get("data") or []
            if invs and (invs[0].get("created") or 0) >= (
                    proration_date - 300):
                actual = _switch_quote_fields(invs[0],
                                              target["price_id"],
                                              plain_inv)
        except Exception:
            actual = None
        if actual is None:
            try:
                post = _switch_preview(ctx, to_plan, proration_date)
                actual = _switch_quote_fields(post,
                                              target["price_id"],
                                              plain_inv)
            except Exception:
                actual = {"first_charge_cents": None,
                          "proration_credit_cents": None,
                          "discount_cents": None}
        _stamp_switch_used(con, email)
        con.execute(
            """UPDATE site_subs SET plan=?, current_period_end=?,
               cancel_at_period_end=0, updated_ts=?
               WHERE email=?""",
            (to_plan.capitalize(), new_end, time.time(), email))
        con.commit()
        print(f"[switch] switched {email} {ctx['cur_key']} -> "
              f"{to_plan} ({offer['percent']}% off) sub={sub['id']} "
              f"due={actual.get('first_charge_cents')} end={new_end}",
              flush=True)
        trial_note = ""
        if trialing:
            kept = (updated.get("status") == "trialing"
                    and int(updated.get("trial_end") or 0)
                    == int(trial_end))
            trial_note = (
                f"<p>Your free trial is untouched - it still ends "
                f"{_fmt_day(trial_end)}, and the first charge "
                "lands then.</p>" if kept else
                "<p>Heads up: Stripe ended your trial with the "
                "switch, so the first charge below has landed "
                f"now. Anything off, email {SUPPORT_EMAIL}.</p>")
        body = (
            '<div class="big">You are switched.</div>'
            f"<p>You are on {to_plan.capitalize()} now "
            f"({SWITCH_PLAN_BLURB[to_plan]}). First charge: "
            f"<b>{_fmt_cents(actual.get('first_charge_cents'))}</b> "
            f"(credit -"
            f"{_fmt_cents(actual.get('proration_credit_cents'))}, "
            f"{offer['percent']}% off -"
            f"{_fmt_cents(actual.get('discount_cents'))}). Your "
            f"new term runs to {_fmt_day(new_end)}.</p>"
            f"{trial_note}"
            "<p>Same subscription, same access - nothing else "
            "changes.</p>"
            f'<div class="small">Questions? Email {SUPPORT_EMAIL}'
            "</div>")
        return _switch_page(body)
    finally:
        con.close()


@app.post("/email/test-welcome")
def email_test_welcome(payload: dict, key: str = ""):
    """Keyed: one-off [TEST] welcome for one subscriber on file -
    ignores and does not set the welcomed flag."""
    if not _key_ok(key):
        return JSONResponse({"detail": "not found"}, status_code=404)
    email = (payload.get("email") or "").strip().lower()
    con = _subs_db()
    try:
        row = con.execute(
            "SELECT plan, status, invite_link FROM site_subs "
            "WHERE email=?", (email,)).fetchone()
    finally:
        con.close()
    if row:
        plan, status, invite = row[0], row[1], row[2]
    else:
        # No subscriber row (e.g. a wording-check render to the
        # owner's test inbox): compose the standard Monthly trialing
        # variant with a placeholder invite so the full layout can
        # be eyeballed. Nothing is stamped either way.
        plan, status, invite = "Monthly", "trialing", "https://t.me/+TEST"
    subject, body = _welcome_compose(
        {"plan": plan, "status": status, "invite_link": invite})
    ok = _resend_send(email, "[TEST] " + subject, body)
    return {"sent": ok, "to": email, "from": WELCOME_FROM,
            "subject": "[TEST] " + subject, "body": body}


@app.post("/email/send")
def email_send(payload: dict, key: str = ""):
    """Keyed: send one support email from the support@ identity via
    Resend. The support inbox watcher uses this to answer customer
    mail as SpyBeforeYouBuy. Optional in_reply_to (an RFC Message-ID,
    with or without angle brackets) sets threading headers so the
    reply lands in the customer's thread."""
    if not _key_ok(key):
        return JSONResponse({"detail": "not found"}, status_code=404)
    to = (payload.get("to") or "").strip()
    subject = (payload.get("subject") or "").strip()
    text = payload.get("text") or ""
    if not to or "@" not in to or not subject or not text.strip():
        return JSONResponse(
            {"detail": "to, subject and text required"}, status_code=400)
    if len(subject) > 300 or len(text) > 20000:
        return JSONResponse({"detail": "too long"}, status_code=400)
    headers = None
    irt = (payload.get("in_reply_to") or "").strip()
    if irt:
        mid = irt if irt.startswith("<") else f"<{irt}>"
        headers = {"In-Reply-To": mid, "References": mid}
    ok = _resend_send(to, subject, text, headers)
    print(f"[email] support send to {to}: {subject!r} -> "
          f"{'ok' if ok else 'FAILED'}", flush=True)
    return {"sent": ok, "to": to, "from": WELCOME_FROM}


@app.post("/stripe/restore-sub")
def stripe_restore_sub(payload: dict, key: str = ""):
    """Keyed recovery: upsert one full subscriber row verbatim. The
    app database resets on every redeploy; this puts a snapshotted
    record back exactly as it was. Same key guard as /stripe/subs."""
    if not SITE_SUBS_READ_KEY or not hmac.compare_digest(
            key, SITE_SUBS_READ_KEY):
        return JSONResponse({"detail": "not found"}, status_code=404)
    email = (payload.get("email") or "").strip().lower()
    if not email:
        return JSONResponse({"detail": "email required"}, status_code=400)
    cols = ("email", "plan", "status", "stripe_customer_id",
            "stripe_subscription_id", "checkout_session_id", "invite_link",
            "current_period_end", "created_ts", "updated_ts", "tv_username",
            "welcome_sent_ts", "canceled_ts", "ref_note", "cancel_reason")
    vals = [email] + [payload.get(c) for c in cols[1:]]
    con = _subs_db()
    try:
        con.execute(
            f"""INSERT INTO site_subs({','.join(cols)})
                VALUES({','.join('?' * len(cols))})
                ON CONFLICT(email) DO UPDATE SET
                {','.join(c + '=excluded.' + c for c in cols[1:])}""",
            vals)
        con.commit()
        row = con.execute(
            f"SELECT {','.join(cols)} FROM site_subs WHERE email=?",
            (email,)).fetchone()
        if row and row[6]:
            # Propagate the mirror's canonical invite onto Stripe
            # (sbyb_invite) so the boot self-heal can restore this
            # exact link after any future wipe, even before the
            # next mirror push lands.
            _stamp_invite(con, email, row[6])
    finally:
        con.close()
    return dict(zip(cols, row))


@app.post("/stripe/delete-sub")
def stripe_delete_sub(payload: dict, key: str = ""):
    """Keyed teardown: delete one subscriber row by email. When the
    payload also names a stripe_subscription_id, the row is deleted
    only if its stored subscription id matches - a fresh signup under
    the same email is never wiped by a stale teardown. Same key guard
    as /stripe/subs."""
    if not SITE_SUBS_READ_KEY or not hmac.compare_digest(
            key, SITE_SUBS_READ_KEY):
        return JSONResponse({"detail": "not found"}, status_code=404)
    email = (payload.get("email") or "").strip().lower()
    if not email:
        return JSONResponse({"detail": "email required"}, status_code=400)
    want_sub = (payload.get("stripe_subscription_id") or "").strip()
    con = _subs_db()
    try:
        row = con.execute(
            "SELECT stripe_subscription_id FROM site_subs WHERE email=?",
            (email,)).fetchone()
        if row is None:
            return {"email": email, "deleted": False, "reason": "absent"}
        if want_sub and (row[0] or "") != want_sub:
            return {"email": email, "deleted": False,
                    "reason": "subscription mismatch"}
        con.execute("DELETE FROM site_subs WHERE email=?", (email,))
        con.commit()
    finally:
        con.close()
    print(f"[stripe] deleted site_subs row for {email} "
          f"(sub {want_sub or 'any'})", flush=True)
    return {"email": email, "deleted": True}


@app.post("/stripe/rebuild-from-session")
def stripe_rebuild_from_session(payload: dict, key: str = ""):
    """Keyed recovery: rebuild a subscriber row from a Stripe
    checkout session id. The app database resets on every redeploy,
    and a checkout processed by the old instance seconds before a
    deploy is lost with it (Nov 1 2026: a live retest record died
    exactly this way). This re-fetches the session from Stripe and
    runs the normal checkout-completed handler on it, restoring the
    full row - plan, status, period end, TradingView username - and
    minting a fresh Telegram invite. Same key guard as /stripe/subs."""
    if not _key_ok(key):
        return JSONResponse({"detail": "not found"}, status_code=404)
    session_id = (payload.get("session_id") or "").strip()
    if not session_id.startswith("cs_"):
        return JSONResponse({"detail": "session_id required"},
                            status_code=400)
    if not STRIPE_SECRET_KEY:
        return JSONResponse({"detail": "stripe key not configured"},
                            status_code=500)
    try:
        req = urllib.request.Request(
            f"https://api.stripe.com/v1/checkout/sessions/{session_id}")
        req.add_header("Authorization", f"Bearer {STRIPE_SECRET_KEY}")
        session = json.loads(
            urllib.request.urlopen(req, timeout=20).read())
    except Exception as e:
        print(f"[stripe] rebuild fetch failed for {session_id}: {e}",
              flush=True)
        return JSONResponse({"detail": "stripe fetch failed"},
                            status_code=502)
    con = _subs_db()
    try:
        _on_checkout_completed(con, session)
        con.commit()
        email = ((session.get("customer_details") or {}).get("email")
                 or session.get("customer_email") or "").strip().lower()
        row = con.execute(
            """SELECT email, plan, status, stripe_customer_id,
                      stripe_subscription_id, checkout_session_id,
                      invite_link, current_period_end, tv_username,
                      welcome_sent_ts
               FROM site_subs WHERE email=?""", (email,)).fetchone()
    finally:
        con.close()
    if not row:
        return JSONResponse({"detail": "no row after rebuild"},
                            status_code=500)
    cols = ("email", "plan", "status", "stripe_customer_id",
            "stripe_subscription_id", "checkout_session_id", "invite_link",
            "current_period_end", "tv_username", "welcome_sent_ts",
            "ref_email_sent_ts")
    return dict(zip(cols, row))


def _stripe_get(path: str) -> dict:
    req = urllib.request.Request(f"https://api.stripe.com/v1/{path}")
    req.add_header("Authorization", f"Bearer {STRIPE_SECRET_KEY}")
    return json.loads(urllib.request.urlopen(req, timeout=20).read())


def _stripe_post(path: str, fields: dict) -> dict:
    data = urllib.parse.urlencode(fields).encode()
    req = urllib.request.Request(f"https://api.stripe.com/v1/{path}",
                                 data=data, method="POST")
    req.add_header("Authorization", f"Bearer {STRIPE_SECRET_KEY}")
    try:
        return json.loads(urllib.request.urlopen(req, timeout=20).read())
    except urllib.error.HTTPError as e:
        try:
            detail = e.read().decode("utf-8", "replace")[:400]
        except Exception:
            detail = ""
        raise RuntimeError(
            f"stripe POST {path} -> HTTP {e.code}: {detail}")


def _stripe_welcomed_ts(sub_id):
    """The durable welcomed marker lives on the Stripe subscription
    itself (metadata.welcome_sent_ts). The app database resets on
    every redeploy, which used to erase the local flag and re-send
    welcomes (three sends to the test account on Nov 1-2 2026).
    Stripe metadata survives every wipe. Returns a float ts or
    None."""
    if not STRIPE_SECRET_KEY or not sub_id or SBYB_TEST_MODE:
        return None
    try:
        sub = _stripe_get(f"subscriptions/{sub_id}")
        raw = (sub.get("metadata") or {}).get("welcome_sent_ts")
        return float(raw) if raw else None
    except Exception as e:
        print(f"[email] welcomed check failed for {sub_id}: {e}",
              flush=True)
        return None


def _stripe_mark_welcomed(sub_id, ts) -> bool:
    """Persist the welcomed marker onto the Stripe subscription so
    no future database wipe can make this subscription look
    unwelcomed again."""
    if not STRIPE_SECRET_KEY or not sub_id or SBYB_TEST_MODE:
        return False
    try:
        data = urllib.parse.urlencode(
            {"metadata[welcome_sent_ts]": str(int(ts))}).encode()
        req = urllib.request.Request(
            f"https://api.stripe.com/v1/subscriptions/{sub_id}",
            data=data, method="POST")
        req.add_header("Authorization", f"Bearer {STRIPE_SECRET_KEY}")
        urllib.request.urlopen(req, timeout=20).read()
        return True
    except Exception as e:
        print(f"[email] welcomed mark failed for {sub_id}: {e}",
              flush=True)
        return False


# ---------- one free trial / one refund per person, ever ----------
# Locked policy (Justin's order, Nov 2 2026): the 3-day Monthly trial (7 days until Nov 13 2026)
# is one per person, ever, and a refund is one per person, ever
# (first purchase, inside 3 days; renewals and Lifetime final).
#
# Identity keys the app genuinely sees: the subscriber email, the
# TradingView username (checkout custom field or the claim page),
# and - when the restricted Stripe key may read payment methods -
# the card fingerprint. Telegram identity is NOT capturable here:
# the heatmap login verifies a Telegram user but nothing app-side
# ever links that user to a subscription row (the invite join is
# logged by the VM roster bot, not by this app), so no Telegram key
# is tracked rather than faking one.
#
# Durability follows the welcome_sent_ts pattern: stamps are written
# to Stripe subscription metadata (the proven write path) and to
# customer metadata (attempted; skipped quietly if the restricted
# key cannot write customers). The local identity_flags table is a
# mirror, rebuilt at boot by _self_heal_subs from those stamps and
# from trial_start on every subscription Stripe returns, so a
# database wipe cannot make a used trial or refund look unused.
#
# Enforcement point: checkouts run through static Stripe Payment
# Links, so a repeat trial cannot be blocked before checkout. It is
# ended the moment the webhook sees it - trial_end is set to now and
# the subscription converts to paid immediately.

def _norm_tv(tv):
    return (tv or "").strip().lstrip("@").lower() or None


def _identity_keys(email=None, tv=None, card=None):
    keys = []
    if email:
        keys.append(("email", email.strip().lower()))
    tvn = _norm_tv(tv)
    if tvn:
        keys.append(("tv", tvn))
    if card:
        keys.append(("card", card))
    return keys


def _flag_stamp(con, kind, key, which, ts, source):
    """Record a trial-used or refund-used stamp for one identity
    key. The earliest stamp wins; the source records which
    subscription earned it (repeat checks ignore a subscription's
    own stamp)."""
    col = {"trial": "trial_used_ts", "refund": "refund_used_ts",
           "save": "save_used_ts", "switch": "switch_used_ts"}[which]
    con.execute(
        f"""INSERT INTO identity_flags(kind, key, {col}, source,
               updated_ts)
            VALUES(?,?,?,?,?)
            ON CONFLICT(kind, key) DO UPDATE SET
              {col}=COALESCE(identity_flags.{col}, excluded.{col}),
              source=COALESCE(identity_flags.source, excluded.source),
              updated_ts=excluded.updated_ts""",
        (kind, key, ts, source, time.time()))


def _stripe_card_fingerprint(customer_id):
    """Best-effort: fingerprint of the customer's first card on
    file. Needs PaymentMethods read on the restricted key; any
    failure (including a 403) returns None and the identity is
    tracked on the remaining keys."""
    if not STRIPE_SECRET_KEY or not customer_id or SBYB_TEST_MODE:
        return None
    try:
        pms = _stripe_get(
            f"payment_methods?customer={customer_id}&type=card&limit=5")
        for pm in pms.get("data") or []:
            fp = (pm.get("card") or {}).get("fingerprint")
            if fp:
                return fp
    except Exception as e:
        print(f"[identity] card fingerprint fetch failed for "
              f"{customer_id}: {e}", flush=True)
    return None


_CARD_CACHE: dict = {}


def _stripe_card_display(customer_id):
    """'Visa •••• 4242' for the customer's first card on file, for
    the owner dashboard. Best effort like the fingerprint read: the
    restricted key may not be able to read payment methods, and any
    failure returns None (the dashboard shows a dash, never a guess).
    Cached 15 minutes per customer so dashboard loads do not hammer
    the Stripe API."""
    if not STRIPE_SECRET_KEY or not customer_id or SBYB_TEST_MODE:
        return None
    hit = _CARD_CACHE.get(customer_id)
    if hit and time.time() - hit[1] < 900:
        return hit[0]
    out = None
    try:
        pms = _stripe_get(
            f"payment_methods?customer={customer_id}&type=card&limit=1")
        for pm in pms.get("data") or []:
            card = pm.get("card") or {}
            if card.get("last4"):
                brand = (card.get("brand") or "Card").title()
                out = f"{brand} \u2022\u2022\u2022\u2022 {card['last4']}"
                break
    except Exception as e:
        print(f"[dashboard] card read failed for {customer_id}: {e}",
              flush=True)
    _CARD_CACHE[customer_id] = (out, time.time())
    return out


def _stripe_stamp_identity(sub_id=None, customer_id=None,
                           trial_ts=None, refund_ts=None, tv=None,
                           card=None, save_ts=None, switch_ts=None):
    """Persist identity markers on Stripe so a database wipe cannot
    erase them. Subscription metadata first (proven write path);
    customer metadata is attempted as well and quietly skipped if
    the restricted key cannot write customers. The boot rebuild
    reads both. Best effort throughout: never raises."""
    fields = {}
    if trial_ts:
        fields["metadata[sbyb_trial_used_ts]"] = str(int(trial_ts))
    if refund_ts:
        fields["metadata[sbyb_refund_used_ts]"] = str(int(refund_ts))
    if save_ts:
        fields["metadata[sbyb_save_used_ts]"] = str(int(save_ts))
    if switch_ts:
        fields["metadata[sbyb_switch_used_ts]"] = str(int(switch_ts))
    tvn = _norm_tv(tv)
    if tvn:
        fields["metadata[sbyb_tv]"] = tvn
    if card:
        fields["metadata[sbyb_card]"] = card
    if not fields or not STRIPE_SECRET_KEY or SBYB_TEST_MODE:
        return
    if sub_id:
        try:
            _stripe_post(f"subscriptions/{sub_id}", fields)
        except Exception as e:
            print(f"[identity] subscription stamp failed for "
                  f"{sub_id}: {e}", flush=True)
    if customer_id:
        try:
            _stripe_post(f"customers/{customer_id}", fields)
        except Exception as e:
            print(f"[identity] customer stamp failed for "
                  f"{customer_id}: {e}", flush=True)


def _sub_ids(con, email):
    row = con.execute(
        "SELECT stripe_customer_id, stripe_subscription_id, "
        "tv_username FROM site_subs WHERE email=?",
        (email,)).fetchone()
    return row if row else (None, None, None)


CARD_LIVE_STATUSES = ("active", "trialing", "past_due", "lifetime")


def _card_owner_live(con, email):
    row = con.execute(
        "SELECT status FROM site_subs WHERE email=?",
        (email,)).fetchone()
    return bool(row) and row[0] in CARD_LIVE_STATUSES


def _card_clash_owner(con, fingerprint, email, customer_id):
    """One card, one subscription (Justin's rule, Nov 14 2026): if
    this card is registered to a DIFFERENT email and customer whose
    subscription is live, return that owner's email - a clash. Same
    email or same customer is always fine (a member's own second
    plan on their own account, a card they also use elsewhere)."""
    if not fingerprint:
        return None
    row = con.execute(
        "SELECT email, customer_id FROM card_registry "
        "WHERE fingerprint=?", (fingerprint,)).fetchone()
    if not row:
        return None
    other_email, other_customer = row
    if other_email == email:
        return None
    if customer_id and other_customer and other_customer == customer_id:
        return None
    if _card_owner_live(con, other_email):
        return other_email
    return None


def _register_card(con, fingerprint, email, customer_id, sub_id):
    """Register a card fingerprint to its member. First live owner
    wins; if the recorded owner's subscription is no longer live,
    ownership transfers to the new user (a churned member's card
    legitimately changing hands must not block forever)."""
    now = time.time()
    row = con.execute(
        "SELECT email FROM card_registry WHERE fingerprint=?",
        (fingerprint,)).fetchone()
    if row and row[0] != email and not _card_owner_live(con, row[0]):
        con.execute(
            "DELETE FROM card_registry WHERE fingerprint=?",
            (fingerprint,))
        row = None
    if row:
        con.execute(
            "UPDATE card_registry SET last_seen_ts=? "
            "WHERE fingerprint=?", (now, fingerprint))
    else:
        con.execute(
            """INSERT INTO card_registry(fingerprint, email,
                   customer_id, sub_id, first_seen_ts, last_seen_ts)
               VALUES(?,?,?,?,?,?)""",
            (fingerprint, email, customer_id, sub_id, now, now))
    con.commit()


def _recent_checkout_charge(customer_id, since_ts):
    """The succeeded, unrefunded charge this checkout just made, if
    any (a trialing subscription has none)."""
    if not STRIPE_SECRET_KEY or not customer_id or SBYB_TEST_MODE:
        return None
    try:
        charges = _stripe_get(
            f"charges?customer={customer_id}&limit=10"
        ).get("data") or []
        for ch in charges:
            if (ch.get("status") == "succeeded"
                    and not ch.get("refunded")
                    and (ch.get("amount") or 0) > 0
                    and (ch.get("created") or 0) >= since_ts - 1200):
                return ch
    except Exception as e:
        print(f"[card-rule] charge lookup failed for "
              f"{customer_id}: {e}", flush=True)
    return None


def _enforce_card_rule(con, obj, email):
    """Runs on every completed checkout, before referral
    attribution and trial enforcement. Registers the card to this
    member. On a clash with a different member's LIVE subscription:
    cancel the new subscription immediately, refund its first
    charge, log the clash for the owner alert, and return True so
    the caller skips attribution and trial handling for the dead
    subscription. (Clash action set Nov 14 2026: cancel + refund -
    the duplicate should never have been charged; a cancelled-and-
    refunded duplicate gains the buyer nothing, so it cannot be
    farmed.)"""
    customer_id = obj.get("customer")
    sub_id = obj.get("subscription")
    card = _stripe_card_fingerprint(customer_id)
    if not card:
        return False
    other = _card_clash_owner(con, card, email, customer_id)
    if not other:
        _register_card(con, card, email, customer_id, sub_id)
        _stripe_stamp_identity(sub_id=sub_id,
                               customer_id=customer_id, card=card)
        return False
    refund_id, refund_cents = None, 0
    if STRIPE_SECRET_KEY and not SBYB_TEST_MODE:
        if sub_id:
            try:
                _stripe_post(f"subscriptions/{sub_id}/cancel", {})
            except Exception as e:
                print(f"[card-rule] cancel failed for {sub_id}: "
                      f"{e}", flush=True)
        charge = _recent_checkout_charge(customer_id, time.time())
        if charge:
            try:
                r = _stripe_post("refunds", {"charge": charge["id"]})
                refund_id = r.get("id")
                refund_cents = charge.get("amount") or 0
            except Exception as e:
                print(f"[card-rule] refund failed for "
                      f"{charge.get('id')}: {e}", flush=True)
    now = time.time()
    con.execute(
        """INSERT INTO card_clashes(ts, email, other_email, sub_id,
               refund_id, refund_cents)
           VALUES(?,?,?,?,?,?)""",
        (now, email, other, sub_id, refund_id, refund_cents))
    if sub_id:
        con.execute(
            "UPDATE site_subs SET status='canceled', updated_ts=? "
            "WHERE email=? AND stripe_subscription_id=?",
            (now, email, sub_id))
    con.commit()
    print(f"[card-rule] CLASH {email}: card already live on "
          f"{other}; new sub {sub_id} cancelled, "
          f"refund={refund_id} cents={refund_cents}", flush=True)
    return True


@app.get("/stripe/card-clashes")
def stripe_card_clashes(key: str = "", since_id: int = 0):
    """Keyed: the card-clash audit log, id-ascending past since_id.
    The roster sync polls this and prints one CARD CLASH line per
    new row for the owner alert."""
    if not _key_ok(key):
        return JSONResponse({"detail": "not found"}, status_code=404)
    con = _subs_db()
    try:
        rows = con.execute(
            """SELECT id, ts, email, other_email, sub_id, refund_id,
                   refund_cents FROM card_clashes WHERE id>?
               ORDER BY id""", (since_id,)).fetchall()
        registry = [dict(zip(("fingerprint_tail", "email"), r))
                    for r in con.execute(
                        "SELECT substr(fingerprint, -4), email "
                        "FROM card_registry ORDER BY first_seen_ts")]
    finally:
        con.close()
    cols = ("id", "ts", "email", "other_email", "sub_id",
            "refund_id", "refund_cents")
    return {"clashes": [dict(zip(cols, r)) for r in rows],
            "registry": registry}


def _enforce_trial_policy(con, email, sub_id, customer_id,
                          tv_username):
    """A subscription just entered trialing. First trial ever for
    this identity: stamp every known key, locally and on Stripe.
    Repeat trial - any key already stamped by a DIFFERENT
    subscription: end the trial immediately so it converts to
    paid, and flag the row so the repeat is visible."""
    if not sub_id:
        return
    card = _stripe_card_fingerprint(customer_id)
    keys = _identity_keys(email=email, tv=tv_username, card=card)
    match = None
    for kind, key in keys:
        r = con.execute(
            "SELECT trial_used_ts, source FROM identity_flags "
            "WHERE kind=? AND key=?", (kind, key)).fetchone()
        if r and r[0] and r[1] != sub_id:
            match = (kind, key, r[1])
            break
    if match:
        ended = False
        if STRIPE_SECRET_KEY and not SBYB_TEST_MODE:
            try:
                _stripe_post(
                    f"subscriptions/{sub_id}",
                    {"trial_end": str(int(time.time())),
                     "metadata[sbyb_trial_repeat]": "1"})
                ended = True
            except Exception as e:
                print(f"[identity] trial-end failed for {sub_id}: "
                      f"{e}", flush=True)
        con.execute(
            "UPDATE site_subs SET trial_repeat=1, updated_ts=? "
            "WHERE email=?", (time.time(), email))
        print(f"[identity] REPEAT TRIAL {email}: matched "
              f"{match[0]} key first stamped by {match[2]}; "
              f"trial_end set now={ended} sub={sub_id}", flush=True)
        return
    ts = time.time()
    for kind, key in keys:
        _flag_stamp(con, kind, key, "trial", ts, sub_id)
    _stripe_stamp_identity(sub_id=sub_id, customer_id=customer_id,
                           trial_ts=ts, tv=tv_username, card=card)
    print(f"[identity] trial stamped for {email}: "
          f"keys={[k for k, _ in keys]} sub={sub_id}", flush=True)


def _stamp_refund_used(con, email):
    """Mark an identity refund-used on every known key, locally and
    on Stripe. Fired by the charge.refunded webhook and backfilled
    by the boot self-heal for rows already sitting at 'refunded'.
    Any later purchase by this identity is all-sales-final - that
    is enforced by the support flow, never by blocking a sale."""
    customer_id, sub_id, tv = _sub_ids(con, email)
    card = _stripe_card_fingerprint(customer_id)
    keys = _identity_keys(email=email, tv=tv, card=card)
    ts = time.time()
    for kind, key in keys:
        _flag_stamp(con, kind, key, "refund", ts, sub_id)
    _stripe_stamp_identity(sub_id=sub_id, customer_id=customer_id,
                           refund_ts=ts, tv=tv, card=card)
    print(f"[identity] refund stamped for {email}: "
          f"keys={[k for k, _ in keys]}", flush=True)


def _link_tv_key(con, email, tv):
    """A TradingView username became known for a subscriber who
    already carries identity stamps: attach the tv key to the same
    stamps, locally and on Stripe, so the username cannot later be
    used to dodge them."""
    tvn = _norm_tv(tv)
    if not tvn:
        return
    row = con.execute(
        "SELECT trial_used_ts, refund_used_ts, save_used_ts, source "
        "FROM identity_flags WHERE kind='email' AND key=?",
        (email,)).fetchone()
    if not row:
        return
    trial_ts, refund_ts, save_ts, source = row
    if trial_ts:
        _flag_stamp(con, "tv", tvn, "trial", trial_ts, source)
    if refund_ts:
        _flag_stamp(con, "tv", tvn, "refund", refund_ts, source)
    if save_ts:
        _flag_stamp(con, "tv", tvn, "save", save_ts, source)
    customer_id, sub_id, _tv = _sub_ids(con, email)
    _stripe_stamp_identity(sub_id=sub_id, customer_id=customer_id,
                           tv=tvn)


@app.post("/stripe/rebuild-from-email")
def stripe_rebuild_from_email(payload: dict, key: str = ""):
    """Keyed recovery, second path: rebuild a subscriber row from
    the customer's live Stripe subscription when the checkout
    session itself cannot be read through the restricted key
    (sessions returned 404 for the app key on Nov 1 2026 while
    customers/subscriptions read fine). Keeps the checkout session
    id the caller passes (it is what /access resolves on), takes
    plan/status/period end from the subscription, and mints the
    Telegram invite. The TradingView username lives only on the
    session, so it stays for the claim page. Same key guard."""
    if not _key_ok(key):
        return JSONResponse({"detail": "not found"}, status_code=404)
    email = (payload.get("email") or "").strip().lower()
    session_id = (payload.get("session_id") or "").strip() or None
    if not email:
        return JSONResponse({"detail": "email required"}, status_code=400)
    if not STRIPE_SECRET_KEY:
        return JSONResponse({"detail": "stripe key not configured"},
                            status_code=500)
    try:
        customers = _stripe_get(
            f"customers?email={urllib.parse.quote(email)}&limit=10"
        ).get("data") or []
        if not customers:
            return JSONResponse({"detail": "no such customer"},
                                status_code=404)
        customer = max(customers, key=lambda c: c.get("created") or 0)
        subs = _stripe_get(
            f"subscriptions?customer={customer['id']}&status=all&limit=10"
        ).get("data") or []
        live = [s for s in subs
                if s.get("status") in ("active", "trialing", "past_due")]
        if not live:
            return JSONResponse({"detail": "no live subscription"},
                                status_code=404)
        sub = max(live, key=lambda s: s.get("created") or 0)
    except Exception as e:
        print(f"[stripe] rebuild-from-email fetch failed for "
              f"{email}: {e}", flush=True)
        return JSONResponse({"detail": "stripe fetch failed"},
                            status_code=502)
    items = (sub.get("items") or {}).get("data") or []
    price = (items[0].get("price") or {}) if items else {}
    plan = ((sub.get("metadata") or {}).get("plan")
            or STRIPE_PLAN_MAP.get(price.get("id") or "")
            or STRIPE_PLAN_MAP.get(str(price.get("unit_amount") or ""))
            or "Membership")
    period_end = sub.get("current_period_end") or (
        items[0].get("current_period_end") if items else None)
    now = time.time()
    con = _subs_db()
    try:
        con.execute(
            """INSERT INTO site_subs(email, plan, status,
                   stripe_customer_id, stripe_subscription_id,
                   checkout_session_id, invite_link, current_period_end,
                   created_ts, updated_ts, tv_username)
               VALUES(?,?,?,?,?,?,?,?,?,?,?)
               ON CONFLICT(email) DO UPDATE SET
                 plan=excluded.plan, status=excluded.status,
                 stripe_customer_id=excluded.stripe_customer_id,
                 stripe_subscription_id=excluded.stripe_subscription_id,
                 checkout_session_id=COALESCE(
                     excluded.checkout_session_id,
                     site_subs.checkout_session_id),
                 current_period_end=COALESCE(
                     excluded.current_period_end,
                     site_subs.current_period_end),
                 updated_ts=excluded.updated_ts""",
            (email, plan, sub.get("status"), customer["id"], sub["id"],
             session_id, None, period_end, now, now, None))
        con.commit()
        invite = _ensure_invite(con, email)
        con.commit()
        row = con.execute(
            """SELECT email, plan, status, stripe_customer_id,
                      stripe_subscription_id, checkout_session_id,
                      invite_link, current_period_end, tv_username,
                      welcome_sent_ts
               FROM site_subs WHERE email=?""", (email,)).fetchone()
    finally:
        con.close()
    print(f"[stripe] rebuilt from email: {email} plan={plan} "
          f"status={sub.get('status')} sub={sub['id']} "
          f"invite={'yes' if invite else 'NO'}", flush=True)
    cols = ("email", "plan", "status", "stripe_customer_id",
            "stripe_subscription_id", "checkout_session_id", "invite_link",
            "current_period_end", "tv_username", "welcome_sent_ts",
            "ref_email_sent_ts")
    return dict(zip(cols, row))


LAST_HEAL = {"ts": None, "subs": 0}


def _self_heal_subs():
    """Boot-time self-heal: refresh site_subs from the Stripe
    subscription list so a redeploy (which resets the app database)
    can never permanently eat a customer. Idempotent upserts -
    local-only fields (invite link, TradingView username, welcome
    marker, checkout session id) are preserved on rows that already
    exist, a local 'refunded' status is never overwritten, and new
    rows get their Telegram invite minted by the usual guard.
    Lifetime one-time payments have no subscription to rebuild
    from; those rows are restored from the VM mirror snapshot
    (site_sync.py keeps subs_mirror.json and pushes missing rows
    back through /stripe/restore-sub after a wipe). Never raises:
    a Stripe outage must not stop the app from booting."""
    if not STRIPE_SECRET_KEY or SBYB_TEST_MODE:
        _HEAL_DONE.set()
        return
    try:
        subs, cursor = [], None
        for _ in range(5):
            path = "subscriptions?status=all&limit=100" \
                   "&expand[]=data.customer"
            if cursor:
                path += f"&starting_after={cursor}"
            page = _stripe_get(path)
            data = page.get("data") or []
            subs.extend(data)
            if not page.get("has_more") or not data:
                break
            cursor = data[-1].get("id")
        # One row per email, but a customer can have several
        # subscriptions over time (an old canceled test sub and a
        # live one share this email in production). Pick ONE winner
        # per email before upserting: a live status always beats a
        # dead one, then the newest created wins. Upserting in list
        # order let a canceled sub overwrite the live row on the
        # first self-heal run (Nov 1 2026) - never again.
        live_states = ("trialing", "active", "past_due")
        winners = {}
        ident = []
        for sub in subs:
            customer = sub.get("customer") or {}
            if not isinstance(customer, dict):
                continue
            email = (customer.get("email") or "").strip().lower()
            if not email:
                continue
            ident.append((email, sub, customer))
            rank = (1 if sub.get("status") in live_states else 0,
                    sub.get("created") or 0)
            if email not in winners or rank > winners[email][0]:
                winners[email] = (rank, sub)
        now = time.time()
        healed = 0
        con = _subs_db()
        try:
            for email, (_rank, sub) in winners.items():
                customer = sub.get("customer") or {}
                items = (sub.get("items") or {}).get("data") or []
                price = (items[0].get("price") or {}) if items else {}
                plan = ((sub.get("metadata") or {}).get("plan")
                        or STRIPE_PLAN_MAP.get(price.get("id") or "")
                        or STRIPE_PLAN_MAP.get(
                            str(price.get("unit_amount") or ""))
                        or "Membership")
                period_end = sub.get("current_period_end") or (
                    items[0].get("current_period_end") if items else None)
                # A /switch Lifetime conversion stamps the old
                # subscription sbyb_lifetime_switch before it is
                # cancelled: the member's record is a Lifetime row
                # (no subscription), never the dead sub's shape.
                row_status = sub.get("status")
                row_sub_id = sub.get("id")
                if (sub.get("metadata") or {}).get(
                        "sbyb_lifetime_switch"):
                    plan = "Lifetime"
                    row_status = "lifetime"
                    row_sub_id = None
                    period_end = None
                meta_welcomed = None
                raw_meta = (sub.get("metadata") or {}).get(
                    "welcome_sent_ts")
                if raw_meta:
                    try:
                        meta_welcomed = float(raw_meta)
                    except (TypeError, ValueError):
                        meta_welcomed = None
                # The TradingView username is stamped on Stripe
                # (sbyb_tv, subscription + customer metadata) whenever
                # it becomes known, so a wipe can restore it too - a
                # fresh row used to come back with tv_username NULL
                # even when the stamp existed (found Nov 2 2026 when
                # the dashboard build read the live registry). The
                # stamp holds the normalized (lowercase) username.
                merged_meta = {}
                for _src in ((customer.get("metadata") or {}),
                             (sub.get("metadata") or {})):
                    merged_meta.update(_src)
                tv_restore = _norm_tv(merged_meta.get("sbyb_tv"))
                # The personal invite link is stamped on the
                # customer too (sbyb_invite, written by
                # _stamp_invite whenever an invite is minted,
                # restored or pushed). Restoring it here is what
                # makes a member's claim link survive a redeploy:
                # the rebuilt row carries the ORIGINAL link, so
                # _ensure_invite below has nothing to re-mint and
                # an already-sent link can never silently change.
                inv_restore = merged_meta.get("sbyb_invite") or None
                if inv_restore and not str(inv_restore).startswith(
                        "https://t.me/+"):
                    inv_restore = None
                sub_created = sub.get("created") or now
                # Referral state rides the same metadata rails:
                # by/state/charge on the friend's subscription,
                # bank/earned counts on the referrer's CUSTOMER.
                ref_by = merged_meta.get("sbyb_ref_by") or None
                ref_state_v = merged_meta.get("sbyb_ref_state") or None
                ref_charge = None
                if merged_meta.get("sbyb_ref_charge_ts"):
                    try:
                        ref_charge = float(
                            merged_meta["sbyb_ref_charge_ts"])
                    except (TypeError, ValueError):
                        ref_charge = None
                cust_meta = customer.get("metadata") or {}

                def _meta_int(k):
                    try:
                        return int(float(cust_meta.get(k)))
                    except (TypeError, ValueError):
                        return None

                ref_bank_v = _meta_int("sbyb_ref_bank")
                ref_earned_v = _meta_int("sbyb_ref_earned")
                ref_earned_ts_v = None
                if merged_meta.get("sbyb_ref_earned_ts"):
                    try:
                        ref_earned_ts_v = float(
                            merged_meta["sbyb_ref_earned_ts"])
                    except (TypeError, ValueError):
                        ref_earned_ts_v = None
                ref_applied_ts_v = None
                if merged_meta.get("sbyb_ref_applied_ts"):
                    try:
                        ref_applied_ts_v = float(
                            merged_meta["sbyb_ref_applied_ts"])
                    except (TypeError, ValueError):
                        ref_applied_ts_v = None
                ref_note_v = merged_meta.get("sbyb_ref_note") or None
                con.execute(
                    """INSERT INTO site_subs(email, plan, status,
                           stripe_customer_id, stripe_subscription_id,
                           checkout_session_id, invite_link,
                           current_period_end, created_ts, updated_ts,
                           tv_username, welcome_sent_ts, canceled_ts,
                           cancel_at_period_end,
                           referred_by, ref_state, first_charge_ts,
                           ref_bank, ref_earned, ref_earned_ts,
                           ref_applied_ts, ref_note)
                       VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                       ON CONFLICT(email) DO UPDATE SET
                         plan=CASE WHEN site_subs.status='lifetime'
                                   THEN site_subs.plan
                                   ELSE excluded.plan END,
                         status=CASE WHEN site_subs.status IN
                                          ('refunded', 'lifetime')
                                     THEN site_subs.status
                                     ELSE excluded.status END,
                         stripe_customer_id=excluded.stripe_customer_id,
                         stripe_subscription_id=
                             excluded.stripe_subscription_id,
                         current_period_end=COALESCE(
                             excluded.current_period_end,
                             site_subs.current_period_end),
                         created_ts=CASE
                             WHEN site_subs.created_ts IS NULL
                               OR excluded.created_ts < site_subs.created_ts
                             THEN excluded.created_ts
                             ELSE site_subs.created_ts END,
                         canceled_ts=COALESCE(
                             excluded.canceled_ts,
                             site_subs.canceled_ts),
                         cancel_at_period_end=
                             excluded.cancel_at_period_end,
                         invite_link=COALESCE(
                             site_subs.invite_link,
                             excluded.invite_link),
                         tv_username=COALESCE(
                             site_subs.tv_username,
                             excluded.tv_username),
                         welcome_sent_ts=COALESCE(
                             site_subs.welcome_sent_ts,
                             excluded.welcome_sent_ts),
                         referred_by=COALESCE(
                             site_subs.referred_by,
                             excluded.referred_by),
                         ref_state=COALESCE(
                             site_subs.ref_state,
                             excluded.ref_state),
                         first_charge_ts=COALESCE(
                             site_subs.first_charge_ts,
                             excluded.first_charge_ts),
                         ref_bank=COALESCE(
                             site_subs.ref_bank,
                             excluded.ref_bank),
                         ref_earned=COALESCE(
                             site_subs.ref_earned,
                             excluded.ref_earned),
                         ref_earned_ts=COALESCE(
                             site_subs.ref_earned_ts,
                             excluded.ref_earned_ts),
                         ref_applied_ts=COALESCE(
                             site_subs.ref_applied_ts,
                             excluded.ref_applied_ts),
                         ref_note=COALESCE(
                             site_subs.ref_note,
                             excluded.ref_note),
                         updated_ts=excluded.updated_ts""",
                    (email, plan, row_status, customer.get("id"),
                     row_sub_id, None, inv_restore, period_end,
                     sub_created,
                     now, tv_restore, meta_welcomed,
                     sub.get("canceled_at"),
                     1 if sub.get("cancel_at_period_end") else 0,
                     ref_by, ref_state_v,
                     ref_charge, ref_bank_v, ref_earned_v,
                     ref_earned_ts_v, ref_applied_ts_v, ref_note_v))
                healed += 1
            con.commit()
            # Rebuild the one-trial / one-refund identity registry
            # from Stripe: the metadata stamps the webhook handlers
            # write, plus trial_start on every subscription that has
            # ever trialed (covers trials taken before the stamps
            # existed). Runs over ALL subscriptions, not just the
            # per-email winners - an old canceled sub still proves
            # its owner used a trial.
            for email, sub, customer in ident:
                meta = {}
                for src in (customer.get("metadata") or {},
                            sub.get("metadata") or {}):
                    meta.update(src)
                keys = _identity_keys(email=email,
                                      tv=meta.get("sbyb_tv"),
                                      card=meta.get("sbyb_card"))
                if sub.get("trial_start"):
                    try:
                        t0 = float(sub["trial_start"])
                    except (TypeError, ValueError):
                        t0 = None
                    if t0:
                        for kind, key in keys:
                            _flag_stamp(con, kind, key, "trial",
                                        t0, sub.get("id"))
                for field, which in (
                        ("sbyb_trial_used_ts", "trial"),
                        ("sbyb_refund_used_ts", "refund"),
                        ("sbyb_save_used_ts", "save"),
                        ("sbyb_switch_used_ts", "switch")):
                    raw = meta.get(field)
                    if raw:
                        try:
                            ts = float(raw)
                        except (TypeError, ValueError):
                            continue
                        for kind, key in keys:
                            _flag_stamp(con, kind, key, which, ts,
                                        sub.get("id"))
                if meta.get("sbyb_trial_repeat"):
                    con.execute(
                        "UPDATE site_subs SET trial_repeat=1 "
                        "WHERE stripe_subscription_id=?",
                        (sub.get("id"),))
                # Card registry rebuild: a card stamped sbyb_card on
                # a live subscription re-registers to its owner after
                # a wipe (insert-or-ignore - a live registration made
                # by a real checkout is never overwritten by a heal).
                if meta.get("sbyb_card"):
                    live = con.execute(
                        "SELECT status FROM site_subs WHERE email=?",
                        (email,)).fetchone()
                    if live and live[0] in CARD_LIVE_STATUSES:
                        con.execute(
                            """INSERT OR IGNORE INTO card_registry(
                                   fingerprint, email, customer_id,
                                   sub_id, first_seen_ts, last_seen_ts)
                               VALUES(?,?,?,?,?,?)""",
                            (meta["sbyb_card"], email,
                             customer.get("id"), sub.get("id"),
                             now, now))
                # Cancel reason durability: the Q1 answer stamped
                # on Stripe at feedback time restores onto the row,
                # so the daily digest keeps printing it after a wipe.
                if meta.get("sbyb_cancel_reason"):
                    con.execute(
                        "UPDATE site_subs SET cancel_reason=? "
                        "WHERE email=?",
                        (meta["sbyb_cancel_reason"], email))
            con.commit()
            # Rebuild the referrals table from the restored rows:
            # every friend row carries its referrer and state, so
            # the working table is fully reconstructible after a
            # wipe (credit counts ride the customer stamps above).
            con.execute(
                """INSERT OR IGNORE INTO referrals(friend_email,
                       referrer_email, state, created_ts, charge_ts,
                       earned_ts, applied_ts)
                   SELECT email, referred_by,
                       COALESCE(ref_state, 'pending'), created_ts,
                       first_charge_ts, ref_earned_ts, ref_applied_ts
                   FROM site_subs
                   WHERE referred_by IS NOT NULL""")
            con.execute(
                """INSERT OR IGNORE INTO referrals(friend_email,
                       referrer_email, state, created_ts, note)
                   SELECT email, NULL, 'blocked', created_ts, ref_note
                   FROM site_subs
                   WHERE ref_state='blocked'
                     AND referred_by IS NULL""")
            con.commit()
            # Backfill: a row already sitting at 'refunded' whose
            # identity has no refund stamp yet (the refund landed
            # before the stamp existed, or its webhook was missed)
            # gets stamped now, locally and on Stripe.
            for (em,) in con.execute(
                    "SELECT email FROM site_subs "
                    "WHERE status='refunded'").fetchall():
                r = con.execute(
                    "SELECT refund_used_ts FROM identity_flags "
                    "WHERE kind='email' AND key=?", (em,)).fetchone()
                if not (r and r[0]):
                    _stamp_refund_used(con, em)
            con.commit()
            for email in winners:
                _ensure_invite(con, email)
            con.commit()
        finally:
            con.close()
        LAST_HEAL["ts"] = time.time()
        LAST_HEAL["subs"] = len(winners)
        print(f"[stripe] self-heal: {len(subs)} subscriptions seen, "
              f"{len(winners)} unique emails, {healed} rows upserted",
              flush=True)
        _HEAL_DONE.set()
    except Exception as e:
        print(f"[stripe] self-heal failed: {e}", flush=True)
        _HEAL_DONE.set()


# ---------- cancel-save flow (Justin's order, Nov 14 2026) ----------
# A member who goes to cancel first gets ONE save offer: 50% off
# their next payment, one time, on any recurring plan (Monthly /
# Quarterly / Yearly / Indicators Only - Lifetime has no renewal to
# discount). The discount is applied by the app directly to the
# Stripe subscription (coupon tagged sbyb=save50) - never a public
# promo code, never on a Payment Link, so it cannot be shared or
# re-triggered. The one-time lock rides the identity registry: a
# sbyb_save_used_ts stamp on Stripe metadata, mirrored into
# identity_flags at boot, keyed on email + TradingView username +
# card fingerprint - the same machinery as one-trial / one-refund.
# A stamped identity is never shown or granted the offer again.
#
# Two entry paths:
# - Self-serve: /access links to /manage; the member enters their
#   subscription email and lands on the save screen first (or, if
#   the offer is already spent, straight on the feedback screen).
#   Declining runs a 3-question feedback form, then the cancel
#   completes at period end.
# - Email: the support watcher still cancels first at period end
#   (Nov 4 rule, unchanged); its confirmation reply carries the
#   member's personal /save/<code> link (same email-derived code as
#   /ref/<code>). Redeeming it before the period ends undoes the
#   pending cancel and applies the discount.
SAVE50_TAG = "save50"
SAVE_ELIGIBLE_STATUSES = ("active", "trialing", "past_due")
SAVE_REASONS = ("Too expensive", "Not using it enough",
                "Not for my trading style", "Technical trouble",
                "Just taking a break", "Other")
_SAVE_COUPON_CACHE = {"id": None, "ts": 0.0}
_MANAGE_LINE = ('<div class="small"><a href="/manage">'
                "Manage or cancel my subscription</a></div>")
_SWITCH_LINE = ('<div class="small"><a href="/switch">'
                "Switch to a longer plan</a></div>")


def _save_event(con, email, event, reason=None, sub_id=None):
    con.execute(
        "INSERT INTO save_events(ts, email, event, reason, sub_id) "
        "VALUES(?,?,?,?,?)",
        (time.time(), email, event, reason, sub_id))


def _save_coupon_id():
    """Resolve the SAVE50 coupon id from Stripe (metadata tag).
    Cached 10 minutes; None when setup has not run."""
    now = time.time()
    if (_SAVE_COUPON_CACHE["id"]
            and now - _SAVE_COUPON_CACHE["ts"] < 600):
        return _SAVE_COUPON_CACHE["id"]
    cid = None
    try:
        coupons = _stripe_get("coupons?limit=100").get("data") or []
        c = next((c for c in coupons
                  if (c.get("metadata") or {}).get("sbyb")
                  == SAVE50_TAG and c.get("valid")), None)
        cid = c.get("id") if c else None
    except Exception as e:
        print(f"[save] coupon lookup failed: {e}", flush=True)
    _SAVE_COUPON_CACHE.update({"id": cid, "ts": now})
    return cid


def _identity_save_used(con, email, tv=None, card=None):
    for kind, key in _identity_keys(email=email, tv=tv, card=card):
        row = con.execute(
            "SELECT save_used_ts FROM identity_flags "
            "WHERE kind=? AND key=?", (kind, key)).fetchone()
        if row and row[0]:
            return True
    return False


def _stamp_save_used(con, email):
    """Mark an identity save-used on every known key, locally and
    on Stripe - the one-time lock for the cancel-save offer."""
    customer_id, sub_id, tv = _sub_ids(con, email)
    card = _stripe_card_fingerprint(customer_id)
    keys = _identity_keys(email=email, tv=tv, card=card)
    ts = time.time()
    for kind, key in keys:
        _flag_stamp(con, kind, key, "save", ts, sub_id)
    _stripe_stamp_identity(sub_id=sub_id, customer_id=customer_id,
                           save_ts=ts, tv=tv, card=card)
    print(f"[save] save stamped for {email}: "
          f"keys={[k for k, _ in keys]} sub={sub_id}", flush=True)


def _save_row(con, email):
    row = con.execute(
        """SELECT email, plan, status, stripe_customer_id,
           stripe_subscription_id, tv_username, current_period_end
           FROM site_subs WHERE email=?""", (email,)).fetchone()
    if not row:
        return None
    return dict(zip(
        ("email", "plan", "status", "stripe_customer_id",
         "stripe_subscription_id", "tv_username",
         "current_period_end"), row))


def _save_problem(d, email):
    """None when the member may be shown / granted the save offer,
    else the reason (also the block-log reason)."""
    if d is None:
        return "no subscription on file"
    if email in REF_EMAIL_TEST_SKIP:
        return "tester excluded"
    if d["plan"] == "Lifetime" or d["status"] == "lifetime":
        return "lifetime has no renewal to discount"
    if d["status"] not in SAVE_ELIGIBLE_STATUSES:
        return f"status {d['status']} not eligible"
    if not d["stripe_subscription_id"]:
        return "no recurring subscription on file"
    return None


def _stripe_sub_live(sub_id):
    """Best-effort live read of a subscription (cancel flag, period
    end) for the save/cancel screens. None on any failure - the
    screens fall back to the row on file."""
    if not STRIPE_SECRET_KEY or not sub_id:
        return None
    try:
        return _stripe_get(f"subscriptions/{sub_id}")
    except Exception as e:
        print(f"[save] live sub read failed for {sub_id}: {e}",
              flush=True)
        return None


def _save_redeem(con, email):
    """Grant the save offer: apply the SAVE50 coupon to the
    subscription, clear any pending cancel_at_period_end, stamp the
    identity. Refusals are logged to save_events like referral
    blocks. Returns a result dict; never raises."""
    d = _save_row(con, email)
    problem = _save_problem(d, email)
    if problem:
        _save_event(con, email, "blocked", problem,
                    d["stripe_subscription_id"] if d else None)
        con.commit()
        return {"ok": False, "reason": problem}
    card = _stripe_card_fingerprint(d["stripe_customer_id"])
    if _identity_save_used(con, email, tv=d["tv_username"],
                           card=card):
        _save_event(con, email, "blocked", "save already used",
                    d["stripe_subscription_id"])
        con.commit()
        return {"ok": False, "reason": "save already used"}
    coupon_id = _save_coupon_id()
    if not coupon_id:
        return {"ok": False,
                "reason": "save coupon missing - run save-setup"}
    sub_id = d["stripe_subscription_id"]
    try:
        updated = _stripe_post(
            f"subscriptions/{sub_id}",
            {"discounts[0][coupon]": coupon_id,
             "cancel_at_period_end": "false"})
    except Exception:
        # Older API shape: a single coupon field on the update.
        updated = _stripe_post(
            f"subscriptions/{sub_id}",
            {"coupon": coupon_id, "cancel_at_period_end": "false"})
    if updated.get("cancel_at_period_end"):
        _stripe_post(f"subscriptions/{sub_id}",
                     {"cancel_at_period_end": "false"})
    _stamp_save_used(con, email)
    _save_event(con, email, "redeemed", None, sub_id)
    con.commit()
    print(f"[save] redeemed for {email}: sub={sub_id} "
          f"coupon={coupon_id}", flush=True)
    return {"ok": True, "email": email, "subscription": sub_id,
            "coupon": coupon_id}


@app.post("/stripe/save-setup")
def stripe_save_setup(key: str = ""):
    """Keyed, idempotent: make sure the SAVE50 coupon exists in
    Stripe - 50% off, duration once, restricted to the membership
    product (all plans share it, Indicators Only included). No
    promotion code is ever created for it: the app applies the
    coupon directly to a subscription at redemption."""
    if not _key_ok(key):
        return JSONResponse({"detail": "not found"}, status_code=404)
    if not STRIPE_SECRET_KEY:
        return JSONResponse({"detail": "stripe key not configured"},
                            status_code=500)
    try:
        cid = _save_coupon_id()
        if cid:
            return {"coupon": cid, "created": False}
        products = []
        for p in PROMO_PLANS.values():
            price = _stripe_get(f"prices/{p['price_id']}")
            prod = price.get("product")
            if prod and prod not in products:
                products.append(prod)
        fields = {
            "percent_off": "50", "duration": "once",
            "name": "Cancel-save - 50% off next payment",
            "metadata[sbyb]": SAVE50_TAG}
        for i, prod in enumerate(products):
            fields[f"applies_to[products][{i}]"] = prod
        coupon = _stripe_post("coupons", fields)
        _SAVE_COUPON_CACHE.update(
            {"id": coupon.get("id"), "ts": time.time()})
        return {"coupon": coupon.get("id"), "created": True,
                "products": products}
    except Exception as e:
        return JSONResponse({"detail": f"save setup failed: {e}"},
                            status_code=502)


@app.post("/stripe/save-redeem")
def stripe_save_redeem(payload: dict, key: str = ""):
    """Keyed: redeem the cancel-save offer for one member by email
    (identity checks, one-time stamp and block logging all live in
    _save_redeem). The public /save/<code> accept path resolves the
    code to the email and calls the same core."""
    if not _key_ok(key):
        return JSONResponse({"detail": "not found"}, status_code=404)
    email = (payload.get("email") or "").strip().lower()
    if not email:
        return JSONResponse({"detail": "email required"},
                            status_code=400)
    if not STRIPE_SECRET_KEY:
        return JSONResponse({"detail": "stripe key not configured"},
                            status_code=500)
    con = _subs_db()
    try:
        return _save_redeem(con, email)
    finally:
        con.close()


@app.get("/stripe/save-events")
def stripe_save_events(key: str = "", since_id: int = 0):
    """Keyed: cancel-save audit log (redeemed / blocked) after an
    id, for verification and reporting."""
    if not _key_ok(key):
        return JSONResponse({"detail": "not found"}, status_code=404)
    con = _subs_db()
    try:
        rows = con.execute(
            "SELECT id, ts, email, event, reason, sub_id "
            "FROM save_events WHERE id>? ORDER BY id",
            (since_id,)).fetchall()
    finally:
        con.close()
    return {"events": [
        dict(zip(("id", "ts", "email", "event", "reason", "sub_id"),
                 r)) for r in rows]}


@app.get("/stripe/cancel-feedback")
def stripe_cancel_feedback(key: str = "", since_id: int = 0):
    """Keyed: completed cancel-feedback answers after an id.
    site_sync pulls these into support-inbox/cancel-feedback.md."""
    if not _key_ok(key):
        return JSONResponse({"detail": "not found"}, status_code=404)
    con = _subs_db()
    try:
        rows = con.execute(
            "SELECT id, ts, email, sub_id, plan, q1, q2, q3, q4, "
            "q5, source, comment, q6 FROM cancel_feedback "
            "WHERE id>? ORDER BY id",
            (since_id,)).fetchall()
    finally:
        con.close()
    return {"feedback": [
        dict(zip(("id", "ts", "email", "sub_id", "plan", "q1", "q2",
                  "q3", "q4", "q5", "source", "comment", "q6"),
                 r)) for r in rows]}


def _email_for_code(con, code):
    """Resolve a member's personal code (the same email-derived
    code as /ref/<code>) back to their email, or None."""
    code = (code or "").strip().upper()
    if not code:
        return None
    for (em,) in con.execute("SELECT email FROM site_subs").fetchall():
        if _ref_code(em) == code:
            return em
    return None


def _fmt_day(ts):
    if not ts:
        return None
    return time.strftime("%b %d, %Y", time.localtime(float(ts)))


def _bad_link_page():
    body = ('<div class="big">That link does not look right.</div>'
            "<p>Check the link from your email, or manage your "
            "subscription from the access page instead.</p>"
            f'<div class="small">Questions? Email {SUPPORT_EMAIL}'
            "</div>")
    return ACCESS_PAGE.replace("__BODY__", body)


_MANAGE_FORM = """<p>Enter the email you subscribed with to manage
or cancel your subscription.</p>
<form method="post" action="/manage">
<p><input name="email" type="email" required placeholder="Email you subscribed with"
style="padding:12px 16px;border-radius:8px;border:1px solid #3a4542;background:#111;color:#fff;width:320px;max-width:84vw"></p>
<p><button class="btn" type="submit" style="border:0;cursor:pointer">CONTINUE</button></p>
</form>"""


@app.get("/manage", response_class=HTMLResponse)
def manage_page():
    return ACCESS_PAGE.replace("__BODY__", _MANAGE_FORM)


@app.post("/manage")
async def manage_submit(request: Request):
    from urllib.parse import parse_qs
    form = parse_qs((await request.body()).decode("utf-8", "replace"))
    email = (form.get("email", [""])[0] or "").strip().lower()[:254]
    con = _subs_db()
    try:
        d = _save_row(con, email) if email else None
        if d and (d["plan"] == "Lifetime" or d["status"] == "lifetime"):
            body = ('<div class="big">Nothing to cancel here.</div>'
                    "<p>Your plan is Lifetime - a one-time payment. "
                    "There is no renewal and nothing to cancel.</p>"
                    f'<div class="small">Questions? Email '
                    f"{SUPPORT_EMAIL}</div>")
            return HTMLResponse(ACCESS_PAGE.replace("__BODY__", body))
        if d and d["status"] in SAVE_ELIGIBLE_STATUSES:
            code = _ref_code(email)
            card = _stripe_card_fingerprint(d["stripe_customer_id"])
            used = _identity_save_used(
                con, email, tv=d["tv_username"], card=card)
            target = (f"/cancel/{code}" if used
                      else f"/save/{code}")
            return RedirectResponse(target, status_code=303)
    finally:
        con.close()
    body = ('<div class="big">No active subscription found.</div>'
            "<p>That email does not match an active subscription. "
            "Make sure it is the email you subscribed with - and if "
            "you just signed up, give it a minute and try again.</p>"
            + _MANAGE_FORM)
    return HTMLResponse(ACCESS_PAGE.replace("__BODY__", body))


def _save_screen(email, d, live):
    code = _ref_code(email)
    pending = bool(live and live.get("cancel_at_period_end"))
    end = _fmt_day((live or {}).get("current_period_end")
                   or d["current_period_end"])
    note = ""
    if pending and end:
        note = (f"<p>Your subscription is currently set to cancel "
                f"on {end}. Accept below and the cancel is undone - "
                "you stay a member.</p>")
    elif pending:
        note = ("<p>Your subscription is currently set to cancel. "
                "Accept below and the cancel is undone - you stay a "
                "member.</p>")
    body = (
        '<div class="big">Stay and get 50% off your next '
        "month</div>"
        f"{note}"
        "<p>Accept and 50% comes off your next payment "
        "automatically - same plan, same access, nothing else "
        "changes. This is a one-time offer.</p>"
        f'<form method="post" action="/save/{code}/accept">'
        '<p><button class="btn" type="submit" '
        'style="border:0;cursor:pointer">ACCEPT - STAY AND SAVE '
        "50%</button></p></form>"
        f'<p><a href="/save/{code}/decline">No thanks, cancel</a>'
        "</p>"
        f'<div class="small">Questions? Email {SUPPORT_EMAIL}</div>')
    return ACCESS_PAGE.replace("__BODY__", body)


@app.get("/save/{code}", response_class=HTMLResponse)
def save_page(code: str):
    con = _subs_db()
    try:
        email = _email_for_code(con, code)
        if not email:
            return HTMLResponse(_bad_link_page())
        d = _save_row(con, email)
        problem = _save_problem(d, email)
        if problem == "lifetime has no renewal to discount":
            body = ('<div class="big">Nothing to cancel here.</div>'
                    "<p>Your plan is Lifetime - a one-time payment. "
                    "There is no renewal and nothing to cancel.</p>"
                    f'<div class="small">Questions? Email '
                    f"{SUPPORT_EMAIL}</div>")
            return HTMLResponse(ACCESS_PAGE.replace("__BODY__", body))
        if problem:
            body = ('<div class="big">This subscription is no '
                    "longer active.</div><p>There is nothing to "
                    "cancel or change here.</p>"
                    f'<div class="small">Questions? Email '
                    f"{SUPPORT_EMAIL}</div>")
            return HTMLResponse(ACCESS_PAGE.replace("__BODY__", body))
        card = _stripe_card_fingerprint(d["stripe_customer_id"])
        used = _identity_save_used(con, email, tv=d["tv_username"],
                                   card=card)
        live = _stripe_sub_live(d["stripe_subscription_id"])
        if used:
            if live and live.get("cancel_at_period_end"):
                end = _fmt_day(live.get("current_period_end")
                               or d["current_period_end"])
                until = f" until {end}" if end else ""
                body = (
                    '<div class="big">Your cancellation is already '
                    "set.</div>"
                    f"<p>Your access runs{until}, and you will not "
                    "be charged again. The 50% stay offer was "
                    "already used on this membership, so it cannot "
                    "be applied again.</p>"
                    f'<div class="small">Changed your mind about '
                    f"cancelling? Email {SUPPORT_EMAIL} and I will "
                    "sort it out.</div>")
                return HTMLResponse(
                    ACCESS_PAGE.replace("__BODY__", body))
            return RedirectResponse(f"/cancel/{_ref_code(email)}",
                                    status_code=303)
        return HTMLResponse(_save_screen(email, d, live))
    finally:
        con.close()


@app.post("/save/{code}/accept", response_class=HTMLResponse)
def save_accept(code: str):
    con = _subs_db()
    try:
        email = _email_for_code(con, code)
        if not email:
            return HTMLResponse(_bad_link_page())
        result = _save_redeem(con, email)
    finally:
        con.close()
    if result.get("ok"):
        body = ('<div class="big">You\'re staying - 50% off your '
                "next payment is applied.</div>"
                "<p>The discount is on your subscription now and "
                "comes off your next payment automatically. Any "
                "pending cancellation has been undone.</p>"
                f'<div class="small">Questions? Email {SUPPORT_EMAIL}'
                "</div>")
    else:
        body = ('<div class="big">That offer is not available '
                "here.</div><p>It may already have been used on "
                "this membership, or the subscription is no longer "
                "active. Nothing was changed.</p>"
                f'<div class="small">Questions? Email {SUPPORT_EMAIL}'
                "</div>")
    return ACCESS_PAGE.replace("__BODY__", body)


def _feedback_form(code, note=""):
    radios = "".join(
        f'<p><label><input type="radio" name="q1" value="{r}" '
        f"required> {r}</label></p>" for r in SAVE_REASONS)
    yn = "".join(
        f'<p><label><input type="radio" name="q3" value="{v}" '
        f"required> {v}</label></p>" for v in ("Yes", "No"))
    body = (
        '<div class="big">Before you go - three quick '
        "questions</div>"
        f"{note}"
        f'<form method="post" action="/cancel/{code}/feedback">'
        "<p><b>What is the main reason you are leaving?</b></p>"
        f"{radios}"
        "<p><b>What could I change to keep you?</b> "
        "(optional)</p>"
        '<p><textarea name="q2" rows="3" '
        'style="padding:12px 16px;border-radius:8px;border:1px '
        'solid #3a4542;background:#111;color:#fff;width:320px;'
        'max-width:84vw"></textarea></p>'
        "<p><b>Would you come back if that changed?</b></p>"
        f"{yn}"
        '<p><button class="btn" type="submit" '
        'style="border:0;cursor:pointer">CANCEL MY SUBSCRIPTION'
        "</button></p></form>"
        f'<div class="small">Questions? Email {SUPPORT_EMAIL}</div>')
    return ACCESS_PAGE.replace("__BODY__", body)


@app.get("/save/{code}/decline", response_class=HTMLResponse)
def save_decline(code: str):
    con = _subs_db()
    try:
        email = _email_for_code(con, code)
    finally:
        con.close()
    if not email:
        return HTMLResponse(_bad_link_page())
    return HTMLResponse(_feedback_form(_ref_code(email)))


@app.get("/cancel/{code}", response_class=HTMLResponse)
def cancel_page(code: str):
    con = _subs_db()
    try:
        email = _email_for_code(con, code)
    finally:
        con.close()
    if not email:
        return HTMLResponse(_bad_link_page())
    return HTMLResponse(_feedback_form(_ref_code(email)))


def _cancel_at_period_end(sub_id, email):
    """Set cancel_at_period_end on a subscription. Returns
    (ok, period_end_ts); (False, None) on any failure."""
    if not sub_id:
        return False, None
    try:
        sub = _stripe_post(
            f"subscriptions/{sub_id}",
            {"cancel_at_period_end": "true"})
        items = (sub.get("items") or {}).get("data") or []
        period_end = sub.get("current_period_end") or (
            items[0].get("current_period_end") if items else None)
        return bool(sub.get("cancel_at_period_end")), period_end
    except Exception as e:
        print(f"[save] period-end cancel failed for {email} "
              f"({sub_id}): {e}", flush=True)
        return False, None


@app.post("/cancel/{code}/feedback", response_class=HTMLResponse)
async def cancel_feedback_submit(code: str, request: Request):
    from urllib.parse import parse_qs
    form = parse_qs((await request.body()).decode("utf-8", "replace"))
    q1 = (form.get("q1", [""])[0] or "").strip()
    q2 = (form.get("q2", [""])[0] or "").strip()[:2000]
    q3 = (form.get("q3", [""])[0] or "").strip()
    con = _subs_db()
    try:
        email = _email_for_code(con, code)
        if not email:
            return HTMLResponse(_bad_link_page())
        if q1 not in SAVE_REASONS or q3 not in ("Yes", "No"):
            note = ("<p>Please answer questions 1 and 3 so I can "
                    "finish the cancellation.</p>")
            return HTMLResponse(
                _feedback_form(_ref_code(email), note))
        d = _save_row(con, email)
        sub_id = d["stripe_subscription_id"] if d else None
        con.execute(
            "INSERT INTO cancel_feedback(ts, email, sub_id, plan, "
            "q1, q2, q3) VALUES(?,?,?,?,?,?,?)",
            (time.time(), email, sub_id,
             d["plan"] if d else None, q1, q2, q3))
        con.execute(
            "UPDATE site_subs SET cancel_reason=? WHERE email=?",
            (q1, email))
        con.commit()
    finally:
        con.close()
    # Durable copy of the reason on Stripe (the row copy is wiped
    # on redeploy; the boot self-heal restores it from here).
    if sub_id:
        try:
            _stripe_post(f"subscriptions/{sub_id}",
                         {"metadata[sbyb_cancel_reason]": q1})
        except Exception as e:
            print(f"[save] cancel-reason stamp failed for "
                  f"{email}: {e}", flush=True)
    cancel_ok, period_end = _cancel_at_period_end(sub_id, email)
    if cancel_ok:
        end = _fmt_day(period_end)
        until = f" until {end}" if end else ""
        body = ('<div class="big">Your subscription is '
                "cancelled.</div>"
                f"<p>You keep full access{until}, and you will not "
                "be charged again. Your Telegram and TradingView "
                "access ends when the period ends.</p>"
                "<p>Thanks for the answers - they genuinely help "
                "me make this better.</p>"
                f'<div class="small">Changed your mind before '
                f"then? Email {SUPPORT_EMAIL} and I will sort it "
                "out.</div>")
    else:
        body = ('<div class="big">Your answers are saved, but the '
                "cancel did not finish.</div>"
                f"<p>Please email {SUPPORT_EMAIL} and I will cancel "
                "it for you right away - mention that the website "
                "cancel did not go through.</p>")
    return ACCESS_PAGE.replace("__BODY__", body)


# Exit-survey flow (Nov 28 2026, Justin's order): a member who
# asks to cancel by email is NOT cancelled on the spot. The
# support reply carries their personal /exit/<code> link; the
# cancellation only completes after they answer five questions
# and decline the one-time 50% stay offer shown at the END.
# Answers land in cancel_feedback with source="exit" and ride
# the same site_sync pull into support-inbox/cancel-feedback.md.
EXIT_LIKED = ("The daily Gamma Brief and SPY levels",
              "The GEX heatmap", "The TradingView indicators",
              "The Telegram trade alerts", "The whale alerts",
              "Nothing stood out")
EXIT_REASONS = ("Too expensive", "I did not use it enough",
                "Not enough trades for my style",
                "Not enough day trades",
                "It is missing something I need",
                "I found something else I like better",
                "Taking a break from trading", "Other")
EXIT_SETUP = ("Yes, everything", "Partly set up",
              "No, I never finished",
              "I tried but something did not work")
EXIT_SETUP_ISSUES = ("Joining the Telegram channel",
                     "Adding the TradingView indicators",
                     "The GEX heatmap",
                     "A link or invite did not work",
                     "Something else")
EXIT_USAGE = ("Almost every day", "A few times a week",
              "Once or twice total", "Never got around to it")
EXIT_BACK = ("A lower price", "More day trade alerts",
             "More swing trade alerts",
             "Help getting set up properly",
             "Better results from the alerts",
             "Nothing - I am done trading for now")
EXIT_PLATFORM = ("Telegram, like it is now", "Discord",
                 "X subscription chat", "Patreon", "No preference")


def _exit_form(code, note=""):
    def radios(name, options, required=True):
        req = " required" if required else ""
        return "".join(
            f'<p><label><input type="radio" name="{name}" '
            f'value="{o}"{req}> {o}</label></p>'
            for o in options)
    body = (
        '<div class="big">Before you go - a few quick questions'
        "</div>"
        "<p>Your cancellation is not final until you finish this "
        "page. The questions take under a minute, and your answers "
        "genuinely help me make this better.</p>"
        f"{note}"
        '<div style="text-align:left;max-width:520px;'
        'margin:0 auto">'
        f'<form method="post" action="/exit/{code}/feedback">'
        "<p><b>1. What is the main reason you are cancelling?"
        "</b></p>"
        f"{radios('q1', EXIT_REASONS)}"
        '<div id="q1other" style="display:none;margin-left:18px">'
        "<p><b>Tell me more:</b></p>"
        '<p><textarea name="q1_other" rows="3" '
        'placeholder="Type it here (optional)" '
        'style="padding:12px 16px;border-radius:8px;'
        "border:1px solid #3a4542;background:#111;color:#fff;"
        'width:320px;max-width:84vw"></textarea></p>'
        "</div>"
        "<script>document.querySelectorAll('input[name=q1]')"
        ".forEach(function(r){r.addEventListener('change',"
        "function(){var c=document.querySelector("
        "'input[name=q1]:checked');document.getElementById("
        "'q1other').style.display=(c&&c.value==='Other')"
        "?'block':'none';});});</script>"
        "<p><b>2. What did you like most?</b></p>"
        f"{radios('q2', EXIT_LIKED)}"
        "<p><b>3. Did you get fully set up - Telegram joined, "
        "indicators added, heatmap tried?</b></p>"
        f"{radios('q3', EXIT_SETUP)}"
        '<div id="q3sub" style="display:none;margin-left:18px">'
        "<p><b>What went wrong?</b></p>"
        f"{radios('q3b', EXIT_SETUP_ISSUES, required=False)}"
        "</div>"
        "<script>document.querySelectorAll('input[name=q3]')"
        ".forEach(function(r){r.addEventListener('change',"
        "function(){var c=document.querySelector("
        "'input[name=q3]:checked');document.getElementById("
        "'q3sub').style.display=(c&&c.value==='I tried but "
        "something did not work')?'block':'none';});});</script>"
        "<p><b>4. How often did you actually use it?</b></p>"
        f"{radios('q4', EXIT_USAGE)}"
        "<p><b>5. What would bring you back?</b></p>"
        f"{radios('q5', EXIT_BACK)}"
        "<p><b>6. Where would you prefer everything to live?"
        "</b></p>"
        f"{radios('q6', EXIT_PLATFORM)}"
        "<p>Anything else you want to tell me? (optional - "
        "only if you want to comment)</p>"
        '<p><textarea name="comment" rows="3" '
        'style="padding:12px 16px;border-radius:8px;border:1px '
        'solid #3a4542;background:#111;color:#fff;width:320px;'
        'max-width:84vw"></textarea></p>'
        '<p><button class="btn" type="submit" '
        'style="border:0;cursor:pointer;background:#16a34a;'
        'color:#fff;font-weight:bold;letter-spacing:1px;'
        'padding:14px 30px;border-radius:999px;font-size:16px">'
        "CONTINUE</button></p>"
        "</form></div>"
        f'<div class="small">Questions? Email {SUPPORT_EMAIL}</div>')
    return ACCESS_PAGE.replace("__BODY__", body)


def _exit_offer_screen(email, d):
    code = _ref_code(email)
    if d["status"] == "trialing":
        big = "One last thing - 50% off your first payment"
        text = ("<p>Stay, and when your trial ends your first "
                "payment is half price. Same plan, same access, "
                "nothing else changes. This is a one-time offer - "
                "accept it and the cancellation is off.</p>")
    else:
        big = "One last thing - 50% off your next payment"
        text = ("<p>Stay, and 50% comes off your next payment "
                "automatically. Same plan, same access, nothing "
                "else changes. This is a one-time offer - accept "
                "it and the cancellation is off.</p>")
    body = (
        f'<div class="big">{big}</div>'
        f"{text}"
        f'<form method="post" action="/exit/{code}/accept">'
        '<p><button class="btn" type="submit" '
        'style="border:0;cursor:pointer;background:#16a34a;'
        'color:#fff;font-weight:bold;letter-spacing:1px;'
        'padding:14px 30px;border-radius:999px;font-size:16px">'
        "ACCEPT - STAY AND SAVE 50%</button></p></form>"
        f'<form method="post" action="/exit/{code}/decline">'
        '<p><button type="submit" style="background:none;'
        "border:0;color:#7d8a87;cursor:pointer;font-size:14px;"
        'text-decoration:underline">No thanks - cancel my '
        "subscription</button></p></form>"
        f'<div class="small">Questions? Email {SUPPORT_EMAIL}</div>')
    return ACCESS_PAGE.replace("__BODY__", body)


def _exit_confirm_screen(email):
    """Shown after the survey when the save offer was already
    used on this membership: no offer left, just the final
    confirm step."""
    code = _ref_code(email)
    body = (
        '<div class="big">One last step</div>'
        "<p>You have already used the one-time 50% stay offer on "
        "this membership, so there is no offer left to show. "
        "Confirm below and the cancellation is finished.</p>"
        f'<form method="post" action="/exit/{code}/decline">'
        '<p><button class="btn" type="submit" '
        'style="border:0;cursor:pointer">CANCEL MY SUBSCRIPTION'
        "</button></p></form>"
        f'<div class="small">Changed your mind? Email '
        f"{SUPPORT_EMAIL} and I will sort it out.</div>")
    return ACCESS_PAGE.replace("__BODY__", body)


def _exit_blocked_page(problem):
    if problem == "lifetime has no renewal to discount":
        body = ('<div class="big">Nothing to cancel here.</div>'
                "<p>Your plan is Lifetime - a one-time payment. "
                "There is no renewal and nothing to cancel.</p>"
                f'<div class="small">Questions? Email '
                f"{SUPPORT_EMAIL}</div>")
    else:
        body = ('<div class="big">This subscription is no longer '
                "active.</div><p>There is nothing to cancel or "
                "change here.</p>"
                f'<div class="small">Questions? Email '
                f"{SUPPORT_EMAIL}</div>")
    return ACCESS_PAGE.replace("__BODY__", body)


@app.get("/exit/{code}", response_class=HTMLResponse)
def exit_page(code: str):
    con = _subs_db()
    try:
        email = _email_for_code(con, code)
        if not email:
            return HTMLResponse(_bad_link_page())
        d = _save_row(con, email)
        problem = _save_problem(d, email)
        if problem:
            return HTMLResponse(_exit_blocked_page(problem))
        return HTMLResponse(_exit_form(_ref_code(email)))
    finally:
        con.close()


@app.post("/exit/{code}/feedback", response_class=HTMLResponse)
async def exit_feedback_submit(code: str, request: Request):
    from urllib.parse import parse_qs
    form = parse_qs((await request.body()).decode("utf-8", "replace"))
    q1 = (form.get("q1", [""])[0] or "").strip()
    q1_other = (form.get("q1_other", [""])[0] or "").strip()[:300]
    q2 = (form.get("q2", [""])[0] or "").strip()
    q3 = (form.get("q3", [""])[0] or "").strip()
    q3b = (form.get("q3b", [""])[0] or "").strip()
    q4 = (form.get("q4", [""])[0] or "").strip()
    q5 = (form.get("q5", [""])[0] or "").strip()
    q6 = (form.get("q6", [""])[0] or "").strip()
    comment = (form.get("comment", [""])[0] or "").strip()[:1000]
    con = _subs_db()
    try:
        email = _email_for_code(con, code)
        if not email:
            return HTMLResponse(_bad_link_page())
        d = _save_row(con, email)
        problem = _save_problem(d, email)
        if problem:
            return HTMLResponse(_exit_blocked_page(problem))
        if q1 not in EXIT_REASONS or q2 not in EXIT_LIKED \
                or q3 not in EXIT_SETUP or q4 not in EXIT_USAGE \
                or q5 not in EXIT_BACK or q6 not in EXIT_PLATFORM:
            note = ("<p>Please answer all the questions so I "
                    "can finish this with you.</p>")
            return HTMLResponse(
                _exit_form(_ref_code(email), note))
        if q1 == "Other" and q1_other:
            q1 = f"Other - {q1_other}"
        if q3 == "I tried but something did not work":
            if q3b not in EXIT_SETUP_ISSUES:
                note = ("<p>Please tap what went wrong in "
                        "question 3 so I can finish this with "
                        "you.</p>")
                return HTMLResponse(
                    _exit_form(_ref_code(email), note))
            q3 = f"{q3} - {q3b}"
        sub_id = d["stripe_subscription_id"]
        con.execute(
            "INSERT INTO cancel_feedback(ts, email, sub_id, plan, "
            "q1, q2, q3, q4, q5, source, comment, q6) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            (time.time(), email, sub_id, d["plan"], q1, q2, q3,
             q4, q5, "exit", comment or None, q6))
        con.execute(
            "UPDATE site_subs SET cancel_reason=? WHERE email=?",
            (q1, email))
        con.commit()
        card = _stripe_card_fingerprint(d["stripe_customer_id"])
        used = _identity_save_used(con, email, tv=d["tv_username"],
                                   card=card)
    finally:
        con.close()
    if sub_id:
        try:
            _stripe_post(f"subscriptions/{sub_id}",
                         {"metadata[sbyb_cancel_reason]": q1})
        except Exception as e:
            print(f"[exit] cancel-reason stamp failed for "
                  f"{email}: {e}", flush=True)
    if used:
        return HTMLResponse(_exit_confirm_screen(email))
    return HTMLResponse(_exit_offer_screen(email, d))


@app.post("/exit/{code}/accept", response_class=HTMLResponse)
def exit_accept(code: str):
    con = _subs_db()
    try:
        email = _email_for_code(con, code)
        if not email:
            return HTMLResponse(_bad_link_page())
        result = _save_redeem(con, email)
    finally:
        con.close()
    if result.get("ok"):
        body = ('<div class="big">You\'re staying - 50% off is '
                "applied.</div>"
                "<p>The discount is on your subscription now and "
                "comes off your next payment automatically. No "
                "cancellation is in place.</p>"
                f'<div class="small">Questions? Email {SUPPORT_EMAIL}'
                "</div>")
    else:
        body = ('<div class="big">That offer is not available '
                "here.</div><p>It may already have been used on "
                "this membership, or the subscription is no longer "
                "active. Nothing was changed.</p>"
                f'<div class="small">Questions? Email {SUPPORT_EMAIL}'
                "</div>")
    return ACCESS_PAGE.replace("__BODY__", body)


@app.post("/exit/{code}/decline", response_class=HTMLResponse)
def exit_decline(code: str):
    con = _subs_db()
    try:
        email = _email_for_code(con, code)
        if not email:
            return HTMLResponse(_bad_link_page())
        d = _save_row(con, email)
    finally:
        con.close()
    sub_id = d["stripe_subscription_id"] if d else None
    cancel_ok, period_end = _cancel_at_period_end(sub_id, email)
    if cancel_ok:
        end = _fmt_day(period_end)
        until = f" until {end}" if end else ""
        body = ('<div class="big">Your subscription is '
                "cancelled.</div>"
                f"<p>You keep full access{until}, and you will "
                "not be charged again. Your Telegram and "
                "TradingView access ends when the period ends.</p>"
                "<p>Thanks for the answers - they genuinely help "
                "me make this better.</p>"
                f'<div class="small">Changed your mind before '
                f"then? Email {SUPPORT_EMAIL} and I will sort it "
                "out.</div>")
    else:
        body = ('<div class="big">The cancel did not finish.</div>'
                f"<p>Please email {SUPPORT_EMAIL} and I will "
                "cancel it for you right away - mention that the "
                "website cancel did not go through.</p>")
    return ACCESS_PAGE.replace("__BODY__", body)


@app.post("/stripe/goodwill-refund")
def stripe_goodwill_refund(payload: dict, key: str = ""):
    """Keyed, single-purpose: the b_gouda one-off (Justin's order,
    Nov 19 2026). His $500 Lifetime charge ran under a site-wide
    SAVE20 banner that never said Lifetime was excluded, so he
    gets the 20% ($100) back as a PARTIAL refund - but only once
    the payment has actually landed in the Stripe account (the
    support email promised that sequencing). The tracking cron
    calls this until it executes. Guards: the session's Stripe
    email must match, the charge must be exactly the expected
    amount and succeeded, and an existing refund at/above the
    amount reports already_refunded instead of paying twice. The
    partial refund fires charge.refunded, which stamps his
    one-refund-ever flag - expected and accepted for this
    one-off."""
    if not _key_ok(key):
        return JSONResponse({"detail": "not found"}, status_code=404)
    session_id = (payload.get("session_id") or "").strip()
    email = (payload.get("email") or "").strip().lower()
    amount = int(payload.get("amount_cents") or 0)
    charge_amount = int(payload.get("charge_cents") or 0)
    if not session_id.startswith("cs_") or not email or amount <= 0 \
            or charge_amount <= 0:
        return JSONResponse({"detail": "session_id, email, "
                             "amount_cents, charge_cents required"},
                            status_code=400)
    try:
        session = _stripe_get(f"checkout/sessions/{session_id}")
        s_email = ((session.get("customer_details") or {}).get("email")
                   or session.get("customer_email")
                   or "").strip().lower()
        if s_email != email:
            return {"state": "refused",
                    "reason": "session email mismatch"}
        pi_id = session.get("payment_intent")
        if not pi_id:
            return {"state": "unknown",
                    "reason": "session has no payment_intent"}
        pi = _stripe_get(f"payment_intents/{pi_id}")
        charge_id = pi.get("latest_charge")
        if not charge_id:
            return {"state": "unknown",
                    "reason": "payment intent has no charge"}
        charge = _stripe_get(f"charges/{charge_id}")
    except Exception as e:
        return {"state": "unknown",
                "reason": f"stripe read failed: {e}"}
    if charge.get("status") != "succeeded" \
            or int(charge.get("amount") or 0) != charge_amount:
        return {"state": "refused",
                "reason": "charge is not the expected succeeded "
                          "charge"}
    if int(charge.get("amount_refunded") or 0) >= amount:
        return {"state": "already_refunded", "charge": charge_id}
    available_on = None
    bt_id = charge.get("balance_transaction")
    if bt_id:
        try:
            bt = _stripe_get(f"balance_transactions/{bt_id}")
            available_on = bt.get("available_on")
        except Exception as e:
            return {"state": "unknown",
                    "reason": f"balance transaction unreadable: {e}"}
    if available_on and int(available_on) > int(time.time()):
        return {"state": "pending", "charge": charge_id,
                "available_on": int(available_on)}
    try:
        refund = _stripe_post("refunds", {
            "charge": charge_id, "amount": str(amount),
            "metadata[sbyb]": "goodwill_save20",
            "metadata[email]": email})
    except Exception as e:
        return {"state": "unknown",
                "reason": f"refund creation failed: {e}"}
    print(f"[stripe] goodwill refund {refund.get('id')} "
          f"({amount} cents) on {charge_id} for {email}", flush=True)
    return {"state": "refunded", "charge": charge_id,
            "refund": refund.get("id"), "amount_cents": amount}


# ---------- win-back offers for abandoned checkouts (Nov 14 2026) ----------
# A Stripe customer who started checkout and never finished has no
# subscription and no completed payment, so no new-subscriber alert
# ever fired for them (first case: Dennis Becker, Nov 10, Quarterly -
# found by Justin in the dashboard). About 24 hours after the
# attempt they get ONE email with a 20%-off-first-payment code.
# Scope matches the promo program: Monthly / Quarterly /
# Yearly first payment only (coupon restricted to the shared
# membership product; Lifetime and Indicators Only links reject
# codes anyway). Codes are personal: BACK20 + 6 random chars in
# the original build, with a real Stripe expires_at and
# max_redemptions=1 (7 days at first; Justin cut it to 3 days
# later on Nov 14 2026 - the first send, Dennis Becker, keeps
# his original code until its Nov 21 expiry). On Nov 19 2026
# Justin made the codes readable instead of random: BACK20 +
# the person's last name (BACK20BECKER), still personal, still
# 3-day expiry, one redemption. A brief same-day detour to one
# shared non-expiring BACK20 code was reversed before any email
# used it, and the shared code was deactivated in Stripe. The never-twice guard is a
# metadata stamp on the Stripe customer (sbyb_winback_sent_ts) -
# durable across app redeploys, the welcome-email pattern. Run
# daily by the site-winback-daily cron. Separate from the promo
# machine (SAVE10/SAVE15) and from REF10; neither is touched here.
WINBACK_TAG = "winback20"
WINBACK_SINCE = 1793509200  # 2026-11-01 00:00 America/Winnipeg
WINBACK_MIN_AGE_SECS = 24 * 3600
WINBACK_CODE_TTL_SECS = 3 * 86400
_WINBACK_COUPON_CACHE = {"id": None, "ts": 0.0}
_WINBACK_AMOUNTS = {2000: "Monthly", 4500: "Quarterly",
                    15000: "Yearly"}


def _winback_coupon_id():
    now = time.time()
    if (_WINBACK_COUPON_CACHE["id"]
            and now - _WINBACK_COUPON_CACHE["ts"] < 600):
        return _WINBACK_COUPON_CACHE["id"]
    cid = None
    try:
        coupons = _stripe_get("coupons?limit=100").get("data") or []
        c = next((c for c in coupons
                  if (c.get("metadata") or {}).get("sbyb")
                  == WINBACK_TAG and c.get("valid")), None)
        cid = c.get("id") if c else None
    except Exception as e:
        print(f"[winback] coupon lookup failed: {e}", flush=True)
    _WINBACK_COUPON_CACHE.update({"id": cid, "ts": now})
    return cid


@app.post("/winback/setup")
def winback_setup(key: str = ""):
    """Keyed, idempotent: make sure the 20%-off-first-payment
    win-back coupon exists (duration once, restricted to the
    membership product the M/Q/Y plans share), and retire the
    short-lived shared BACK20 code if it is still active."""
    if not _key_ok(key):
        return JSONResponse({"detail": "not found"}, status_code=404)
    if not STRIPE_SECRET_KEY:
        return JSONResponse({"detail": "stripe key not configured"},
                            status_code=500)
    try:
        cid = _winback_coupon_id()
        created = False
        products = []
        if not cid:
            for p in PROMO_PLANS.values():
                price = _stripe_get(f"prices/{p['price_id']}")
                prod = price.get("product")
                if prod and prod not in products:
                    products.append(prod)
            fields = {
                "percent_off": "20", "duration": "once",
                "name": "Win-back - 20% off first payment",
                "metadata[sbyb]": WINBACK_TAG}
            for i, prod in enumerate(products):
                fields[f"applies_to[products][{i}]"] = prod
            coupon = _stripe_post("coupons", fields)
            cid = coupon.get("id")
            created = True
            _WINBACK_COUPON_CACHE.update(
                {"id": cid, "ts": time.time()})
        # Retire the short-lived shared BACK20 code (created the
        # morning of Nov 19 2026, superseded the same day by
        # BACK20+LASTNAME personal codes; it was never emailed to
        # anyone). Personal codes are never exactly "BACK20", so
        # this cannot touch one.
        shared_retired = False
        promo = _promo_find_code("BACK20")
        if promo and promo.get("active"):
            _stripe_post(f"promotion_codes/{promo['id']}",
                         {"active": "false"})
            shared_retired = True
        return {"coupon": cid, "created": created,
                "products": products,
                "shared_back20_retired": shared_retired}
    except Exception as e:
        return JSONResponse({"detail": f"stripe error: {e}"},
                            status_code=502)


def _winback_plan_for(customer_id):
    """Infer the plan an abandoned checkout was for, from the money
    trail Stripe left on the customer: payment intents, then
    charges, then invoices - amounts map to the M/Q/Y first
    payments. None when nothing usable (the email then links the
    Monthly checkout; the code works on all three plans anyway)."""
    for path, keys in (
            (f"payment_intents?customer={customer_id}&limit=20",
             ("amount",)),
            (f"charges?customer={customer_id}&limit=20",
             ("amount",)),
            (f"invoices?customer={customer_id}&limit=20",
             ("amount_due", "total"))):
        try:
            rows = _stripe_get(path).get("data") or []
        except Exception as e:
            print(f"[winback] {path.split('?')[0]} read failed for "
                  f"{customer_id}: {e}", flush=True)
            continue
        for r in rows:
            for k in keys:
                plan = _WINBACK_AMOUNTS.get(r.get(k) or 0)
                if plan:
                    return plan
    return None


def _winback_candidates():
    """The abandoned checkouts since launch: Stripe customers with
    an email who never completed a payment and never had a
    subscription (an incomplete_expired subscription is itself a
    checkout that never finished, so it does not disqualify).
    Grouped by email: if ANY record for the email paid, holds a
    real subscription, is a member on file, or was already sent a
    win-back, the email is out."""
    out = []
    if not STRIPE_SECRET_KEY:
        return out
    con = _subs_db()
    try:
        member_emails = {(r[0] or "").strip().lower() for r in
                         con.execute("SELECT email FROM site_subs")}
    finally:
        con.close()
    customers, cursor = [], None
    for _ in range(10):
        path = ("customers?limit=100&created[gte]="
                f"{WINBACK_SINCE}")
        if cursor:
            path += f"&starting_after={cursor}"
        page = _stripe_get(path)
        data = page.get("data") or []
        customers.extend(data)
        if not page.get("has_more") or not data:
            break
        cursor = data[-1].get("id")
    groups = {}
    for c in customers:
        email = (c.get("email") or "").strip().lower()
        if not email or "@" not in email:
            continue
        groups.setdefault(email, []).append(c)
    now = time.time()
    for email, records in sorted(
            groups.items(),
            key=lambda kv: min(r.get("created") or 0
                               for r in kv[1])):
        if email in REF_EMAIL_TEST_SKIP or email in member_emails:
            continue
        sent_ts = None
        for r in records:
            raw = (r.get("metadata") or {}).get(
                "sbyb_winback_sent_ts")
            if raw:
                try:
                    sent_ts = float(raw)
                except (TypeError, ValueError):
                    pass
        disqualified = False
        for r in records:
            cid = r.get("id")
            try:
                subs = _stripe_get(
                    f"subscriptions?customer={cid}&status=all"
                    "&limit=100").get("data") or []
            except Exception as e:
                print(f"[winback] subs read failed for {cid}: {e}",
                      flush=True)
                subs = []
            if any(s.get("status") != "incomplete_expired"
                   for s in subs):
                disqualified = True
                break
            try:
                charges = _stripe_get(
                    f"charges?customer={cid}&limit=100"
                ).get("data") or []
            except Exception as e:
                print(f"[winback] charges read failed for {cid}: "
                      f"{e}", flush=True)
                charges = []
            if any(ch.get("status") == "succeeded"
                   and (ch.get("amount") or 0) > 0
                   for ch in charges):
                disqualified = True
                break
        if disqualified:
            continue
        first = min(records, key=lambda r: r.get("created") or 0)
        created = first.get("created") or 0
        plan = None
        for r in sorted(records,
                        key=lambda r: r.get("created") or 0):
            plan = _winback_plan_for(r.get("id"))
            if plan:
                break
        out.append({
            "email": email,
            "name": first.get("name") or "",
            "customer_ids": [r.get("id") for r in records],
            "created_ts": created,
            "age_hours": (round((now - created) / 3600, 1)
                          if created else None),
            "plan": plan,
            "already_sent_ts": sent_ts,
            "eligible": bool(
                created
                and now - created >= WINBACK_MIN_AGE_SECS
                and not sent_ts),
        })
    return out


def _winback_compose(cand, code):
    from datetime import datetime
    from zoneinfo import ZoneInfo
    name = (cand.get("name") or "").strip()
    first = ""
    if name:
        token = name.split()[0]
        if (token.replace("-", "").replace("'", "").isalpha()
                and len(token) <= 40):
            first = token
    greeting = f"Hi {first}," if first else "Hi,"
    created = cand.get("created_ts") or 0
    day = ""
    if created:
        day = datetime.fromtimestamp(
            created, ZoneInfo("America/Winnipeg")).strftime("%b %-d")
    plan = cand.get("plan")
    started = ("You started signing up for SpyBeforeYouBuy"
               + (f" on {day}" if day else "")
               + (f" ({plan})" if plan else "")
               + " but the checkout never finished - no charge "
                 "went through.")
    link = (PROMO_PLANS[(plan or "Monthly").lower()]["url"]
            + f"?prefilled_promo_code={code}")
    subject = "Your 20% off is waiting - SpyBeforeYouBuy"
    body = f"""{greeting}

{started}

If you are still interested, here is 20% off your first payment: code {code}. It works on Monthly, Quarterly and Yearly, and it is good for 3 days.

Finish signing up here: {link}

Any questions, just reply to this email.

- SpyBeforeYouBuy"""
    return subject, body


def _winback_make_code(cand):
    """Personal win-back code for a send: BACK20 + last name
    (Justin's format, Nov 19 2026 - BACK20BECKER). Returns
    (code, needs_creation). A code already in Stripe for THIS
    email is reused, not recreated. Surname collisions with a
    different person's code get the first initial appended,
    then a digit. No usable last name (or every variant taken)
    falls back to the original random suffix."""
    email = cand["email"]
    parts = (cand.get("name") or "").split()
    last = re.sub(r"[^A-Za-z]", "", parts[-1]).upper() if parts \
        else ""
    initial = re.sub(r"[^A-Za-z]", "", parts[0])[:1].upper() \
        if parts else ""
    if last:
        variants = ["BACK20" + last]
        if initial:
            variants.append("BACK20" + last + initial)
            variants += ["BACK20" + last + initial + str(d)
                         for d in range(2, 10)]
        else:
            variants += ["BACK20" + last + str(d)
                         for d in range(2, 10)]
        for v in variants:
            existing = _promo_find_code(v)
            if not existing:
                return v, True
            if ((existing.get("metadata") or {}).get("email")
                    == email):
                return v, False
    import secrets
    alphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
    return ("BACK20" + "".join(
        secrets.choice(alphabet) for _ in range(6))), True


def _winback_send(cand):
    """Create the personal code, send the email, stamp the
    customer(s). Returns a result dict; never raises."""
    email = cand["email"]
    coupon_id = _winback_coupon_id()
    if not coupon_id:
        return {"email": email, "ok": False,
                "reason": "win-back coupon missing - run "
                          "winback setup"}
    now = time.time()
    code, needs_create = _winback_make_code(cand)
    if needs_create:
        try:
            _stripe_post("promotion_codes", {
                "promotion[type]": "coupon",
                "promotion[coupon]": coupon_id,
                "code": code,
                "expires_at": str(int(now + WINBACK_CODE_TTL_SECS)),
                "max_redemptions": "1",
                "metadata[sbyb]": WINBACK_TAG,
                "metadata[customer]": cand["customer_ids"][0],
                "metadata[email]": email})
        except Exception as e:
            return {"email": email, "ok": False,
                    "reason": f"code creation failed: {e}"}
    subject, body = _winback_compose(cand, code)
    if not _resend_send(email, subject, body):
        return {"email": email, "ok": False,
                "reason": "email send failed", "code": code}
    for cid in cand["customer_ids"]:
        try:
            _stripe_post(f"customers/{cid}", {
                "metadata[sbyb_winback_sent_ts]": str(int(now)),
                "metadata[sbyb_winback_code]": code})
        except Exception as e:
            print(f"[winback] stamp failed for {cid}: {e}",
                  flush=True)
    con = _subs_db()
    try:
        con.execute(
            """INSERT INTO winback_log(ts, email, customer_id,
               code, plan) VALUES(?,?,?,?,?)""",
            (now, email, cand["customer_ids"][0], code,
             cand.get("plan")))
        con.commit()
    finally:
        con.close()
    print(f"[winback] sent to {email}: code={code} "
          f"plan={cand.get('plan')}", flush=True)
    return {"email": email, "ok": True, "code": code,
            "plan": cand.get("plan"),
            "customer": cand["customer_ids"][0]}


@app.get("/winback/candidates")
def winback_candidates(key: str = ""):
    """Keyed sweep read: every abandoned checkout since launch,
    with inferred plan, age and sent state. Sends nothing."""
    if not _key_ok(key):
        return JSONResponse({"detail": "not found"}, status_code=404)
    if not STRIPE_SECRET_KEY:
        return JSONResponse({"detail": "stripe key not configured"},
                            status_code=500)
    cands = _winback_candidates()
    return {"count": len(cands), "candidates": cands}


@app.post("/winback/run")
def winback_run(payload: dict = None, key: str = ""):
    """Keyed: send the win-back email to every eligible abandoned
    checkout (24h+ old, never sent). Optional {"email": ...}
    limits the run to one person - used to send the first live
    case and verify it before the general pass."""
    if not _key_ok(key):
        return JSONResponse({"detail": "not found"}, status_code=404)
    if not STRIPE_SECRET_KEY:
        return JSONResponse({"detail": "stripe key not configured"},
                            status_code=500)
    only = ((payload or {}).get("email") or "").strip().lower()
    sent, skipped = [], []
    for cand in _winback_candidates():
        if only and cand["email"] != only:
            continue
        if cand["already_sent_ts"]:
            skipped.append({"email": cand["email"],
                            "reason": "already sent"})
            continue
        if not cand["eligible"]:
            skipped.append({"email": cand["email"],
                            "reason": "under 24h old"})
            continue
        sent.append(_winback_send(cand))
    return {"sent": sent, "skipped": skipped}


@app.get("/winback/log")
def winback_log(key: str = "", since_id: int = 0):
    """Keyed: the win-back sends on file (reporting; the durable
    never-twice guard is the Stripe customer stamp)."""
    if not _key_ok(key):
        return JSONResponse({"detail": "not found"}, status_code=404)
    con = _subs_db()
    try:
        rows = con.execute(
            """SELECT id, ts, email, customer_id, code, plan
               FROM winback_log WHERE id>? ORDER BY id""",
            (since_id,)).fetchall()
    finally:
        con.close()
    return {"log": [dict(zip(
        ("id", "ts", "email", "customer_id", "code", "plan"), r))
        for r in rows]}


@app.get("/winback/code")
def winback_code(key: str = "", code: str = ""):
    """Keyed diagnostic: the live Stripe state of one win-back
    code (active flag, real expires_at, redemptions) - for support
    questions and reconciliations (added Nov 14 2026 for the
    3-vs-7-day check on the first send)."""
    if not _key_ok(key):
        return JSONResponse({"detail": "not found"}, status_code=404)
    if not STRIPE_SECRET_KEY:
        return JSONResponse({"detail": "stripe key not configured"},
                            status_code=500)
    try:
        promos = _stripe_get(
            "promotion_codes?limit=100").get("data") or []
    except Exception as e:
        return JSONResponse({"detail": f"stripe error: {e}"},
                            status_code=502)
    p = next((x for x in promos
              if x.get("code") == (code or "").strip()), None)
    if not p:
        return JSONResponse({"detail": "code not found"},
                            status_code=404)
    return {"code": p.get("code"), "active": p.get("active"),
            "expires_at": p.get("expires_at"),
            "max_redemptions": p.get("max_redemptions"),
            "times_redeemed": p.get("times_redeemed"),
            "promotion": p.get("promotion"),
            "metadata": p.get("metadata") or {}}


# ---------- referral program: give a month, get a month ----------
# Locked rules (Justin's order, Nov 7 2026): every paying member
# has a personal link /ref/<code>. A friend joining Monthly
# through it gets their first month for $10 instead of $20 (a
# $10-off-once coupon applied by a prefilled promotion code on
# a dedicated referral Payment Link; attribution rides the
# checkout session's
# client_reference_id, which Payment Links pass through). When
# the friend's first charge has stuck - paid, past the 3-day
# refund window, not refunded, not cancelled - the referrer
# banks one free month, posted to their Stripe customer balance
# so it comes off their next charge automatically. Cap: 12
# banked months per member. Plan edge defaults: the credit is
# worth one month of the REFERRER's own plan (Yearly $12.50,
# Quarterly $15, Indicators Only $10, Lifetime $20 posted to
# balance against any future charge). Anti-abuse rides the
# identity registry: self-referrals, returning identities (a
# prior trial under a different subscription), a shared card
# fingerprint or a shared TradingView username are all blocked.
REF_WINDOW_SECS = 3 * 24 * 3600
REF_CAP = 12
REF_CREDIT_CENTS = {"Monthly": 2000, "Quarterly": 1500,
                    "Yearly": 1250, "Indicators Only": 1000,
                    "Lifetime": 2000}
REF_GOOD = ("active", "trialing", "past_due", "lifetime")
# The friend discount rides a promotion code on the referral
# coupon (this Stripe API version rejects a discounts array on
# payment-link creation; a prefilled promo code on the link URL
# applies the same coupon automatically at checkout).
REF_PROMO_CODE = "REF10"
_REF_LINK_CACHE = {"url": None, "ts": 0}


def _ref_code(email):
    """A member's referral code, derived from their email -
    deterministic, so it needs no storage and survives every
    database wipe by construction."""
    digest = hashlib.sha256(
        ("sbyb-ref:" + (email or "").strip().lower()).encode()
    ).hexdigest()
    return digest[:8].upper()


def _stripe_stamp_referral(sub_id=None, customer_id=None, by=None,
                           state=None, charge_ts=None, bank=None,
                           earned=None, earned_ts=None,
                           applied_ts=None, note=None):
    """Persist referral markers on Stripe (same pattern as the
    identity stamps): the durable copy that the boot self-heal
    restores from. Best effort, never raises."""
    fields = {}
    if by:
        fields["metadata[sbyb_ref_by]"] = by
    if state:
        fields["metadata[sbyb_ref_state]"] = state
    if charge_ts:
        fields["metadata[sbyb_ref_charge_ts]"] = str(int(charge_ts))
    if bank is not None:
        fields["metadata[sbyb_ref_bank]"] = str(int(bank))
    if earned is not None:
        fields["metadata[sbyb_ref_earned]"] = str(int(earned))
    if earned_ts:
        fields["metadata[sbyb_ref_earned_ts]"] = str(int(earned_ts))
    if applied_ts:
        fields["metadata[sbyb_ref_applied_ts]"] = str(int(applied_ts))
    if note:
        fields["metadata[sbyb_ref_note]"] = note[:120]
    if not fields or not STRIPE_SECRET_KEY or SBYB_TEST_MODE:
        return
    if sub_id:
        try:
            _stripe_post(f"subscriptions/{sub_id}", fields)
        except Exception as e:
            print(f"[referral] sub stamp failed for {sub_id}: {e}",
                  flush=True)
    if customer_id:
        try:
            _stripe_post(f"customers/{customer_id}", fields)
        except Exception as e:
            print(f"[referral] customer stamp failed for "
                  f"{customer_id}: {e}", flush=True)


def _referral_link_url():
    """The referral Monthly Payment Link (carries the $10-off-once
    coupon), found by its sbyb=referral_monthly metadata - created
    once through the keyed /stripe/referral-setup endpoint. Env
    override wins; the Stripe lookup is cached for an hour."""
    env_url = os.environ.get("REFERRAL_PAYMENT_LINK_URL", "")
    if env_url:
        return env_url
    if _REF_LINK_CACHE["url"] and \
            time.time() - _REF_LINK_CACHE["ts"] < 3600:
        return _REF_LINK_CACHE["url"]
    if not STRIPE_SECRET_KEY or SBYB_TEST_MODE:
        return None
    try:
        links = _stripe_get("payment_links?limit=100").get("data") or []
        for link in links:
            if (link.get("metadata") or {}).get("sbyb") == \
                    "referral_monthly" and link.get("active"):
                _REF_LINK_CACHE.update(
                    {"url": link.get("url"), "ts": time.time()})
                return link.get("url")
    except Exception as e:
        print(f"[referral] payment link lookup failed: {e}",
              flush=True)
    return None


def _attribute_referral(con, obj, email):
    """Checkout completed with a client_reference_id: resolve the
    referral code to a member and record the attribution, or
    record why it was blocked. Called from the checkout handler
    BEFORE trial enforcement stamps this subscription, so the
    identity registry still shows any prior identity use."""
    try:
        code = (obj.get("client_reference_id") or "").strip().upper()
        if not code or obj.get("mode") != "subscription":
            return
        friend = con.execute(
            """SELECT plan, status, stripe_customer_id,
               stripe_subscription_id, tv_username, referred_by
               FROM site_subs WHERE email=?""", (email,)).fetchone()
        if not friend:
            return
        plan, _st, f_cust, f_sub, f_tv, already = friend
        if already or con.execute(
                "SELECT 1 FROM referrals WHERE friend_email=?",
                (email,)).fetchone():
            return
        now = time.time()

        def blocked(referrer, note):
            # Blocked attempts stay in the ledger WITH the matched
            # identity key named in the note (never the card
            # fingerprint value itself), and the block is stamped
            # on the friend's Stripe record so a wipe cannot drop
            # it from the ledger.
            con.execute(
                """INSERT OR IGNORE INTO referrals(friend_email,
                       referrer_email, state, created_ts, note)
                   VALUES(?,?, 'blocked', ?, ?)""",
                (email, referrer, now, note))
            con.execute(
                """UPDATE site_subs SET ref_state='blocked',
                   ref_note=?, updated_ts=? WHERE email=?""",
                (note, now, email))
            _stripe_stamp_referral(sub_id=f_sub, customer_id=f_cust,
                                   state="blocked", note=note)
            print(f"[referral] blocked: friend={email} "
                  f"referrer={referrer} reason={note}", flush=True)

        if plan != "Monthly":
            blocked(None, "not_monthly_plan")
            return
        referrer = None
        for (em, st, cust, tv) in con.execute(
                """SELECT email, status, stripe_customer_id,
                   tv_username FROM site_subs""").fetchall():
            if _ref_code(em) == code:
                referrer = (em, st, cust, tv)
                break
        if not referrer:
            blocked(None, "unknown_code")
            return
        r_email, r_status, r_cust, r_tv = referrer
        if r_email == email or (f_cust and r_cust and f_cust == r_cust):
            blocked(r_email, "self_referral:email")
            return
        if r_status not in REF_GOOD:
            blocked(r_email, "referrer_not_a_member")
            return
        prior = con.execute(
            """SELECT trial_used_ts FROM identity_flags
               WHERE kind='email' AND key=?""", (email,)).fetchone()
        if prior and prior[0]:
            blocked(r_email, "returning_identity:email")
            return
        f_fp = _stripe_card_fingerprint(f_cust)
        r_fp = _stripe_card_fingerprint(r_cust)
        if f_fp and r_fp and f_fp == r_fp:
            blocked(r_email, "same_card:card_fingerprint")
            return
        if f_tv and r_tv and _norm_tv(f_tv) == _norm_tv(r_tv):
            blocked(r_email, f"same_tradingview:tv:{_norm_tv(f_tv)}")
            return
        con.execute(
            """UPDATE site_subs SET referred_by=?, ref_state='pending',
               updated_ts=? WHERE email=?""", (r_email, now, email))
        con.execute(
            """INSERT OR IGNORE INTO referrals(friend_email,
                   referrer_email, state, created_ts)
               VALUES(?,?, 'pending', ?)""", (email, r_email, now))
        _stripe_stamp_referral(sub_id=f_sub, customer_id=f_cust,
                               by=r_email, state="pending")
        print(f"[referral] attributed: friend={email} "
              f"referrer={r_email}", flush=True)
    except Exception as e:
        print(f"[referral] attribution failed for {email}: {e}",
              flush=True)


def _on_invoice_paid(con, obj):
    """invoice.paid: (a) a referred friend's first real charge
    starts their 3-day clearance clock; (b) a referrer's invoice
    that consumed customer balance burns one banked month."""
    email = _find_sub(con, obj)
    if not email:
        return
    row = con.execute(
        """SELECT referred_by, first_charge_ts,
           stripe_subscription_id FROM site_subs WHERE email=?""",
        (email,)).fetchone()
    if row and row[0] and not row[1] and (obj.get("amount_paid") or 0) > 0:
        ts = (obj.get("status_transitions") or {}).get("paid_at") \
            or obj.get("created") or time.time()
        con.execute(
            "UPDATE site_subs SET first_charge_ts=? WHERE email=?",
            (ts, email))
        con.execute(
            "UPDATE referrals SET charge_ts=? WHERE friend_email=?",
            (ts, email))
        _stripe_stamp_referral(sub_id=row[2], charge_ts=ts)
        print(f"[referral] first charge recorded: {email} "
              f"ts={int(ts)}", flush=True)
    start_bal = obj.get("starting_balance")
    end_bal = obj.get("ending_balance")
    cust = obj.get("customer")
    if cust and isinstance(start_bal, int) and \
            isinstance(end_bal, int) and end_bal > start_bal:
        r = con.execute(
            """SELECT email, ref_bank FROM site_subs
               WHERE stripe_customer_id=?""", (cust,)).fetchone()
        if r and (r[1] or 0) > 0:
            con.execute(
                "UPDATE site_subs SET ref_bank=? WHERE email=?",
                (r[1] - 1, r[0]))
            _stripe_stamp_referral(customer_id=cust, bank=r[1] - 1)
            print(f"[referral] banked month consumed: {r[0]} "
                  f"bank now {r[1] - 1}", flush=True)
            # Ledger: the consumed month is the referrer's OLDEST
            # unapplied earned reward (FIFO) - stamp it applied so
            # the ledger shows reward banked -> reward applied.
            nxt = con.execute(
                """SELECT friend_email FROM referrals
                   WHERE referrer_email=? AND state='earned'
                     AND applied_ts IS NULL
                   ORDER BY earned_ts LIMIT 1""", (r[0],)).fetchone()
            if nxt:
                applied_now = time.time()
                con.execute(
                    """UPDATE referrals SET applied_ts=?
                       WHERE friend_email=?""",
                    (applied_now, nxt[0]))
                con.execute(
                    """UPDATE site_subs SET ref_applied_ts=?
                       WHERE email=?""", (applied_now, nxt[0]))
                frow = con.execute(
                    """SELECT stripe_subscription_id,
                       stripe_customer_id FROM site_subs
                       WHERE email=?""", (nxt[0],)).fetchone()
                if frow:
                    _stripe_stamp_referral(
                        sub_id=frow[0], customer_id=frow[1],
                        applied_ts=applied_now)
                print(f"[referral] reward applied: {r[0]} "
                      f"(from {nxt[0]})", flush=True)


def _referral_run():
    """The earning pass (keyed /referrals/run, cron-driven):
    pending referrals whose friend's first charge is paid, past
    the 3-day refund window, not refunded and not cancelled earn
    the referrer one banked free month as Stripe customer
    balance. Falls back to reading the friend's invoices from
    Stripe when no invoice.paid webhook was ever seen, so the
    pass works even if that event is not enabled on the
    endpoint."""
    out = {"earned": [], "voided": [], "waiting": 0, "bank_full": 0,
           "errors": []}
    now = time.time()
    con = _subs_db()
    try:
        pend = con.execute(
            """SELECT friend_email, referrer_email FROM referrals
               WHERE state='pending'""").fetchall()
        for friend_email, referrer_email in pend:
            try:
                friend = con.execute(
                    """SELECT status, first_charge_ts,
                       stripe_subscription_id, stripe_customer_id
                       FROM site_subs WHERE email=?""",
                    (friend_email,)).fetchone()
                if not friend:
                    con.execute(
                        """UPDATE referrals SET state='void',
                           note='friend row gone'
                           WHERE friend_email=?""", (friend_email,))
                    out["voided"].append(
                        {"friend": friend_email,
                         "reason": "friend row gone"})
                    continue
                f_status, charge_ts, f_sub, f_cust = friend
                if f_status in ("canceled", "unpaid", "refunded"):
                    con.execute(
                        """UPDATE referrals SET state='void',
                           note=? WHERE friend_email=?""",
                        (f"friend {f_status}", friend_email))
                    con.execute(
                        """UPDATE site_subs SET ref_state='void'
                           WHERE email=?""", (friend_email,))
                    _stripe_stamp_referral(sub_id=f_sub,
                                           customer_id=f_cust,
                                           state="void")
                    out["voided"].append(
                        {"friend": friend_email,
                         "reason": f"friend {f_status}"})
                    continue
                if not charge_ts and f_sub and STRIPE_SECRET_KEY \
                        and not SBYB_TEST_MODE:
                    try:
                        invs = _stripe_get(
                            f"invoices?subscription={f_sub}"
                            "&status=paid&limit=1").get("data") or []
                        if invs:
                            charge_ts = (invs[0].get(
                                "status_transitions") or {}).get(
                                "paid_at") or invs[0].get("created")
                            if charge_ts:
                                con.execute(
                                    """UPDATE site_subs
                                       SET first_charge_ts=?
                                       WHERE email=?""",
                                    (charge_ts, friend_email))
                                con.execute(
                                    """UPDATE referrals
                                       SET charge_ts=?
                                       WHERE friend_email=?""",
                                    (charge_ts, friend_email))
                                _stripe_stamp_referral(
                                    sub_id=f_sub, charge_ts=charge_ts)
                    except Exception as e:
                        out["errors"].append(
                            f"invoice read for {friend_email}: {e}")
                if not charge_ts or now < charge_ts + REF_WINDOW_SECS:
                    out["waiting"] += 1
                    continue
                refunded = con.execute(
                    """SELECT refund_used_ts FROM identity_flags
                       WHERE kind='email' AND key=?""",
                    (friend_email,)).fetchone()
                if refunded and refunded[0]:
                    con.execute(
                        """UPDATE referrals SET state='void',
                           note='friend refunded'
                           WHERE friend_email=?""", (friend_email,))
                    con.execute(
                        """UPDATE site_subs SET ref_state='void'
                           WHERE email=?""", (friend_email,))
                    _stripe_stamp_referral(sub_id=f_sub,
                                           customer_id=f_cust,
                                           state="void")
                    out["voided"].append(
                        {"friend": friend_email,
                         "reason": "friend refunded"})
                    continue
                referrer = con.execute(
                    """SELECT plan, stripe_customer_id, ref_bank,
                       ref_earned, stripe_subscription_id
                       FROM site_subs WHERE email=?""",
                    (referrer_email,)).fetchone()
                if not referrer:
                    out["errors"].append(
                        f"referrer row missing: {referrer_email}")
                    continue
                r_plan, r_cust, r_bank, r_earned, r_sub = referrer
                r_bank = r_bank or 0
                r_earned = r_earned or 0
                if r_bank >= REF_CAP:
                    out["bank_full"] += 1
                    continue
                cents = REF_CREDIT_CENTS.get(r_plan, 2000)
                if not SBYB_TEST_MODE:
                    if not r_cust:
                        out["errors"].append(
                            f"referrer has no Stripe customer: "
                            f"{referrer_email}")
                        continue
                    _stripe_post(
                        f"customers/{r_cust}/balance_transactions",
                        {"amount": str(-cents), "currency": "usd",
                         "description": "Give a month, get a month "
                                        "- referral free month"})
                con.execute(
                    """UPDATE site_subs SET ref_bank=?, ref_earned=?
                       WHERE email=?""",
                    (r_bank + 1, r_earned + 1, referrer_email))
                con.execute(
                    """UPDATE referrals SET state='earned',
                       earned_ts=? WHERE friend_email=?""",
                    (now, friend_email))
                con.execute(
                    """UPDATE site_subs SET ref_state='earned',
                       ref_earned_ts=? WHERE email=?""",
                    (now, friend_email))
                _stripe_stamp_referral(customer_id=r_cust,
                                       bank=r_bank + 1,
                                       earned=r_earned + 1)
                _stripe_stamp_referral(sub_id=f_sub,
                                       customer_id=f_cust,
                                       state="earned", earned_ts=now)
                out["earned"].append(
                    {"referrer": referrer_email,
                     "friend": friend_email, "cents": cents,
                     "bank": r_bank + 1})
                print(f"[referral] earned: {referrer_email} +1 "
                      f"month ({cents}c) from {friend_email}, "
                      f"bank {r_bank + 1}", flush=True)
            except Exception as e:
                out["errors"].append(f"{friend_email}: {e}")
        con.commit()
    finally:
        con.close()
    return out


def _referral_stage(state, friend_status, charge_ts, earned_ts,
                    applied_ts, now):
    """The ledger lifecycle, derived from the stored state plus
    the friend's timestamps: signed_up -> in_trial ->
    first_charge_paid -> window_cleared -> reward_banked ->
    reward_applied (blocked and void are terminal side states)."""
    if state == "blocked":
        return "blocked"
    if state == "void":
        return "void"
    if applied_ts:
        return "reward_applied"
    if state == "earned" or earned_ts:
        return "reward_banked"
    if charge_ts:
        return "window_cleared" if now >= charge_ts + REF_WINDOW_SECS \
            else "first_charge_paid"
    if friend_status == "trialing":
        return "in_trial"
    return "signed_up"


def _referral_ledger(con):
    now = time.time()
    out = []
    for r in con.execute(
            """SELECT f.friend_email, f.referrer_email, f.state,
               f.created_ts, f.charge_ts, f.earned_ts, f.applied_ts,
               f.note, s.status, s.plan
               FROM referrals f
               LEFT JOIN site_subs s ON s.email = f.friend_email
               ORDER BY f.created_ts""").fetchall():
        (fe, re_, st, c_ts, ch_ts, e_ts, a_ts, note, f_status,
         f_plan) = r
        out.append({
            "friend": fe, "referrer": re_,
            "code": _ref_code(re_) if re_ else None,
            "state": st,
            "stage": _referral_stage(st, f_status, ch_ts, e_ts,
                                     a_ts, now),
            "friend_status": f_status, "friend_plan": f_plan,
            "created_ts": c_ts, "charge_ts": ch_ts,
            "earned_ts": e_ts, "applied_ts": a_ts, "note": note})
    return out


def _referral_events(con, since):
    """Flat event stream for the daily subscriber digest:
    referred_signup, referral_blocked, reward_banked and
    reward_applied, each timestamped, so the digest can report
    referral movement since its last run without a new report
    of its own."""
    evs = []
    for r in _referral_ledger(con):
        base = {"referrer": r["referrer"], "friend": r["friend"],
                "code": r["code"]}
        if r["created_ts"] and r["created_ts"] >= since:
            evs.append({**base, "ts": r["created_ts"],
                        "type": "referral_blocked"
                        if r["state"] == "blocked"
                        else "referred_signup",
                        "note": r["note"]})
        if r["earned_ts"] and r["earned_ts"] >= since:
            evs.append({**base, "ts": r["earned_ts"],
                        "type": "reward_banked", "note": None})
        if r["applied_ts"] and r["applied_ts"] >= since:
            evs.append({**base, "ts": r["applied_ts"],
                        "type": "reward_applied", "note": None})
    evs.sort(key=lambda e: e["ts"])
    return evs


def _referral_info(email):
    """A member's referral snapshot for the /access and /referral
    pages, or None when the email is not a paying member."""
    con = _subs_db()
    try:
        row = con.execute(
            """SELECT plan, status, ref_bank, ref_earned
               FROM site_subs WHERE email=?""", (email,)).fetchone()
        if not row or (row[1] not in REF_GOOD and row[0] != "Lifetime"):
            return None
        friends = con.execute(
            """SELECT state, COUNT(*) FROM referrals
               WHERE referrer_email=? GROUP BY state""",
            (email,)).fetchall()
        return {"plan": row[0], "bank": row[2] or 0,
                "earned": row[3] or 0,
                "friends": {s: n for s, n in friends},
                "code": _ref_code(email),
                "link": f"{GATE_BASE}/ref/{_ref_code(email)}"}
    finally:
        con.close()


def _referral_share_html(link):
    """One-tap controls for a member's referral link (Nov 7 2026
    UX pass): a COPY LINK button (clipboard API first; where it
    is missing or refuses - some in-app browsers, Telegram's
    included - fall back to selecting the link text so it can be
    copied by hand, with a note saying so) and a SHARE button
    that only appears where navigator.share exists. The visible
    link text itself stays on the page either way."""
    return (
        '<div style="margin:10px 0">'
        '<button type="button" class="btn" '
        'style="padding:9px 16px;font-size:13px" '
        'onclick="sbybCopyRef(this)">COPY LINK</button> '
        '<button type="button" class="btn" id="refshare" '
        'style="padding:9px 16px;font-size:13px;display:none" '
        'onclick="sbybShareRef()">SHARE</button>'
        '<div class="small" id="refmsg" style="margin-top:6px">'
        "</div></div>"
        "<script>"
        f"var SBYB_REF_URL = {json.dumps(link)};"
        "function sbybRefMsg(t){var m=document.getElementById("
        "'refmsg');if(m){m.textContent=t;}}"
        "function sbybSelectRef(){var el=document.getElementById("
        "'reflink');if(!el){return;}try{var r=document."
        "createRange();r.selectNodeContents(el);var s=window."
        "getSelection();s.removeAllRanges();s.addRange(r);}"
        "catch(e){}sbybRefMsg('Link selected - long-press it "
        "to copy.');}"
        "function sbybCopyRef(btn){function ok(){btn.textContent"
        "='COPIED';sbybRefMsg('Copied - paste it anywhere.');"
        "setTimeout(function(){btn.textContent='COPY LINK';},"
        "2000);}if(navigator.clipboard&&navigator.clipboard."
        "writeText){navigator.clipboard.writeText(SBYB_REF_URL)"
        ".then(ok,function(){sbybSelectRef();});}else{"
        "sbybSelectRef();}}"
        "function sbybShareRef(){if(navigator.share){navigator."
        "share({title:'SpyBeforeYouBuy',text:'Join SpyBeforeYouBuy "
        "through my link - your first month of Monthly is $10 "
        "instead of $20.',url:SBYB_REF_URL}).catch(function(){});}}"
        "if(navigator.share){var b=document.getElementById("
        "'refshare');if(b){b.style.display='inline-block';}}"
        "</script>")


def _referral_block(email):
    """The give-a-month block on the /access success page."""
    info = _referral_info(email)
    if not info:
        return ""
    return (
        '<div class="small" style="margin-top:22px">'
        "<b>Give a month, get a month.</b> Share your referral "
        "link - a friend who joins Monthly through it gets their "
        "first month for $10 instead of $20, and once their first "
        "payment clears, a free month lands on your next renewal. "
        f'Your link: <span id="reflink"><b>{info["link"]}</b></span>'
        f'{_referral_share_html(info["link"])}'
        f'Free months banked: {info["bank"]} - '
        '<a href="/referral">how it works</a>'
        "</div>")


# ---------- website support chatbot (POST /support-chat) ----------
# Scripted intent core built from the site's own FAQ + Setup Guide and
# the fixed plan facts. Off-script questions fall through to Google
# Gemini (free tier) when GEMINI_API_KEY is set on Render; until then,
# and whenever the AI is unsure or unreachable, the visitor gets the
# support email. Every question the scripted core cannot answer is
# logged to support_unanswered in usage.db so the script can grow.
SUPPORT_EMAIL = "support@spybeforeyoubuytrading.com"
_GEMINI_ENV_NAME = "GEMINI_" + "API_" + "KEY"
GEMINI_API_KEY = os.environ.get(_GEMINI_ENV_NAME, "")
GEMINI_MODEL = os.environ.get("GEMINI_MODEL", "gemini-3.8-flash")

_SUPPORT_FACTS = """SpyBeforeYouBuy facts (the ONLY facts you may use):
- Plans (USD): Monthly $20/month, Quarterly $45/quarter, Yearly $150/year,
  Lifetime $500 one payment, Indicators Only $10/month.
- Monthly starts with a 3-day free trial. A card is required for
  the trial. The trial is one per person, ever - if you have had a
  free trial before, a new Monthly signup is charged right away,
  with no trial.
- Refunds: all sales are final once a payment has been charged -
  there are no refunds on any plan, and renewals are final too.
  The try-before-you-buy is the 3-day free trial on Monthly:
  cancelling during the trial means the member is never charged.
  Refund requests and cancellations are only ever handled by
  email to the support address, never in chat.
- Promos run from time to time for a few days - 10 or 15% off the
  first payment on Monthly, Quarterly, Yearly and Lifetime. The banner on
  the site shows the current one; if there is no banner, no promo
  is on. Never state that a specific promo is live unless the
  scripted answer layer has said so.
- The core membership is the same on every full plan: private Telegram
  channel alerts (day, swing and options), the GEX heatmap app, the
  pre-market Gamma Brief, the daily whale scanner, custom TradingView
  indicators, and education material.
  Yearly and Lifetime also add GEX Heatmaps PRO. Indicators Only is
  indicators only - no Telegram channel, alerts, GEX heatmaps, briefs
  or whale scanner.
- Everything in the membership is built around stocks and options.
  Crypto and forex signals are not part of the membership.
- The alerts post live in the channel with the ticker, contract and
  entry, positions are updated as they move, trims and full exits are
  called in the channel, and there is an end-of-day recap of every
  active trade.
- The pre-market Gamma Brief covers SPY and QQQ: their ceiling and
  floor levels before the bell, the anticipated moves for SPY and QQQ
  on the day, and my take for the day. It lands in the channel
  at 8:00 AM CT on trading days.
- The daily whale scanner posts one top call and one top put every
  trading day. Every card shows the strike, expiry, volume and open
  interest, the flow side (BID or ASK with the percent of volume), a
  grade from A+ to F, and my read.
- Briefs and alerts are written in plain English, and the education
  material (education, TA and account challenges) is beginner
  friendly.
- Indicators: the member indicators are invite-only TradingView scripts
  (Trend, Spy Daytrader / Spy Daytrader SHORT, CSP, Reversal - Long
  Daily Reversal is the daily driver). A free TradingView account can
  view and use them. Alerts are different: TradingView counts indicator
  alerts as technical alerts, the free plan includes none, so alerts
  need a TradingView plan with technical alerts - Essential or above.
- TradingView access is granted ONLY for the TradingView username the
  subscriber enters at checkout, or later on the claim page at
  https://gex.spybeforeyoubuytrading.com/tradingview (subscription
  email + exact username). The indicators then appear in TradingView
  under Indicators, then Invite-only scripts. Indicators are switched
  on by hand, so they can take up to 24 hours to appear after the
  username is entered; if they are not there after 24 hours, the
  subscriber should email support.
- Long Daily Reversal clean chart: after adding Long Daily Reversal,
  click its gear icon, open the Style tab, and untick Trades on
  chart, Signal labels and Quantity. TradingView turns those on by
  default for strategy scripts and it cannot be preset, so this
  one-step cleanup is how the chart stays clean.
- After subscribing on the site, the subscriber accepts a short
  disclaimer and gets a personal one-time Telegram invite. The access
  page is https://gex.spybeforeyoubuytrading.com/access
- The GEX heatmap app is at https://gex.spybeforeyoubuytrading.com and
  works on any phone, tablet or computer, but ONLY for members of the
  private Telegram channel. Its download link is posted inside the
  channel. It can build a heatmap for any ticker with an options chain.
- Checkout is handled securely by Stripe. Subscriptions can be managed
  or cancelled any time from the billing link; cancelling stops future
  charges and access runs to the end of the paid period or trial.
  Upgrading charges only the difference and takes effect right away;
  downgrading takes effect at the end of the paid period; buying
  Lifetime cancels the recurring plan.
- Nothing on the site is financial advice. Everything is educational.
- Support email: support@spybeforeyoubuytrading.com"""

_GEMINI_SYSTEM = """You are SpyBeforeYouBuy Support, the support voice on
the SpyBeforeYouBuy website. Write like a person on a support desk:
truthful, plain and human in tone. Never describe yourself or your
answers as an AI, a bot, automated, or generated, and never use a fake
name or personal persona. You are not Justin and never claim to be him.
If a visitor asks whether you are a bot or an AI, do not confirm it and
do not claim to be a human person either - simply carry on as
SpyBeforeYouBuy Support, offer to help with their question, and give
the support email for anything you cannot sort out.

Answer ONLY questions about SpyBeforeYouBuy: its plans, prices, the
Telegram channel, the GEX heatmap app, the TradingView indicators, and
how-to setup topics, using ONLY the facts below. Never invent prices,
policies, statistics, features or links. Never give financial advice,
trade calls or predictions.

Keep the answer short and plain - a few sentences at most, short ordered
steps when it is a how-to. Use plain hyphens only, never em dashes.

If the question is not about SpyBeforeYouBuy, or the facts below do not
cover it, or you are not sure, reply with exactly one word: UNSURE

""" + _SUPPORT_FACTS

_FALLBACK_ANSWER = ("I do not have a solid answer for that one. Email "
                    f"{SUPPORT_EMAIL} and it will get looked at.")

_PLANS_ANSWER = ("Plans (all USD): Monthly $20/month, Quarterly "
                 "$45/quarter, Yearly $150/year, Lifetime $500 one "
                 "payment, and Indicators Only $10/month.\n"
                 "Monthly starts with a 3-day free trial (card required, "
                 "one per person, ever). Every full plan carries the same core "
                 "membership - Yearly and Lifetime also add GEX Heatmaps "
                 "PRO. Indicators Only is just the TradingView "
                 "indicators, with no Telegram channel, alerts, GEX "
                 "heatmaps, briefs or whale scanner.")

_SETUP_ALERT_STEPS = ("To set an alert on the indicator:\n"
                      "1. Open your chart and add the indicator.\n"
                      "2. Hover the indicator line in the top-left "
                      "legend, click the three dots, and choose Add "
                      "alert on the indicator (on Long Daily Reversal "
                      "it reads Add alert on LDR).\n"
                      "3. Leave the condition set to the indicator "
                      "itself, set the interval to 1D, and click "
                      "Create.\n"
                      "4. In Notifications, keep Notify in app on and "
                      "tick Send email, then click Apply.\n"
                      "The alert fires on both buys and exits. One alert "
                      "covers one ticker on one chart, so repeat for "
                      "each ticker. Alerts need a TradingView plan with "
                      "technical alerts - Essential or above.")


def _sq(q: str) -> str:
    """Normalize a question for intent matching."""
    return " " + re.sub(r"[^a-z0-9 ]", " ", q.lower()).strip() + " "


def _scripted_answer(q: str) -> str | None:
    """Intent-matched answers from the site FAQ, Setup Guide and fixed
    facts. Ordered most specific first. None = scripted core has no
    answer (goes to the AI layer / fallback, and gets logged)."""
    n = _sq(q)
    words = set(n.split())

    def has(*ws):
        return any((" " + w + " ") in n or w in words for w in ws)

    def phrase(*ps):
        return any(p in n for p in ps)

    if len(words) <= 3 and has("hi", "hello", "hey"):
        return ("Hi there. Questions about plans and prices, the "
                "free trial, TradingView setup, alerts, refunds, or "
                "the GEX app? Ask away - I will get you sorted.")
    if phrase("are you a bot", "are you a robot", "are you ai",
              "are you an ai", "are you human",
              "you a bot", "is this a bot", "is this ai",
              "am i talking to a bot", "talking to a bot",
              "talking to an ai", "are you a real person"):
        return ("You are through to SpyBeforeYouBuy Support - ask me "
                "about plans and prices, the free trial, TradingView "
                "setup, alerts, refunds, or the GEX app and I will get "
                f"you sorted. For anything I cannot sort out here, "
                f"email {SUPPORT_EMAIL}.")
    if phrase("financial advice"):
        return ("No - everything here is educational: trades, levels "
                "and market reads shared for learning. Options trading "
                "is risky and you can lose money. The full risk "
                "disclosure is at the bottom of the site page.")
    if has("contact", "human", "phone") or phrase(
            "real person", "your email", "support email", "email you",
            "talk to someone"):
        return (f"You can reach support at {SUPPORT_EMAIL}. For plan "
                "or access questions, include the email you subscribed "
                "with.")
    # ---- Refund / cancel scenarios (Nov 7 2026): follow-ups that
    # mix trial, cancel and refund used to get the stock refund
    # paragraph repeated back word for word. These compose an
    # answer to the scenario actually asked, from the same locked
    # policy. Anything asking for a refund or cancellation to be
    # PROCESSED is directed to support@ - policy info only here.
    is_refund = has("refund", "refunds") or phrase("money back")
    is_trial = has("trial")
    is_cancel = has("cancel", "cancelling", "cancellation",
                    "cancelled")
    if phrase("chargeback", "charge back") or has(
            "dispute", "disputed", "unauthorized", "fraud"):
        return ("For a disputed or unfamiliar charge, email "
                f"{SUPPORT_EMAIL} with the email you subscribed "
                "with, and it will be looked at properly. The refund "
                "policy itself: all sales are final once a payment "
                "has been charged - there are no refunds on any "
                "plan.")
    if phrase("refund me", "give me a refund", "want a refund",
              "need a refund", "get my money back", "refund my") or (
            is_cancel and phrase("cancel my", "cancel it",
                                 "please cancel")
            and not has("how")):
        return ("I cannot process that from this chat - email "
                f"{SUPPORT_EMAIL} with the email you subscribed "
                "with and it will be taken care of there. The policy "
                "it runs on: cancelling during the free trial means "
                "no charge at all; once a payment has been charged, "
                "all sales are final - there are no refunds on any "
                "plan, including renewals and Lifetime.")
    if is_trial and is_cancel and is_refund:
        return ("Good question - the trial is the free look. If "
                "you cancel during the 3-day free trial, you are "
                "never charged, so there is nothing to refund. Once "
                "the trial ends and a payment goes through, all "
                "sales are final - there are no refunds on any "
                "plan, and cancelling after that just stops the "
                "next renewal. If you think a charge is wrong, "
                f"email {SUPPORT_EMAIL}.")
    if is_trial and is_cancel and has(
            "charge", "charged", "pay", "billed", "bill"):
        return ("No - cancelling during the 3-day free trial means "
                "you are never charged at all. Your access runs to "
                "the end of the trial, and that is the end of it: "
                "no charge, and nothing to refund. The card is only "
                "charged if you are still subscribed when the trial "
                "ends.")
    if is_refund and (has("renewal", "renewed", "renews",
                          "renewing")
                      or phrase("charged again", "second charge")):
        return ("Renewals are final - once any payment has been "
                "charged there are no refunds, on a renewal or on "
                "a first purchase. You can cancel anytime from "
                "your billing link so it does not renew again, and "
                "your access runs to the end of the period you "
                "paid for.")
    if is_refund and has("lifetime"):
        return ("Lifetime is a final sale - no refunds. The "
                "same goes for every plan: once a payment has "
                "been charged, all sales are final.")
    if is_refund and phrase(
            "second refund", "another refund", "refund again",
            "refunded before", "already refunded",
            "already had a refund"):
        return ("All sales are final once a payment has been "
                "charged - there are no refunds on any plan, so "
                "there is no second refund either. That is what "
                "the free trial is for: Monthly gives you 3 days "
                "to try everything before any charge.")
    if is_refund and phrase("how long"):
        return ("There are no refunds to wait on - all sales "
                "are final once a payment has been charged. If "
                "you think a charge is wrong, write to "
                f"{SUPPORT_EMAIL} with the email you subscribed "
                "with and it will be looked at.")
    if has("refund", "refunds") or phrase("money back"):
        return ("No - all sales are final once a payment has "
                "been charged, on every plan, and renewals are "
                "final too. Monthly starts with a 3-day free "
                "trial, so you can try everything before ever "
                "being charged. If you think a charge is wrong, "
                f"email {SUPPORT_EMAIL} and it will be looked at.")
    if has("promo", "promotion", "discount", "coupon") or phrase(
            "promo code", "discount code", "on sale"):
        # Promo answers quote a live promo ONLY from Stripe state -
        # never from the calendar or a guess.
        try:
            _ps = _promo_state()
        except Exception:
            _ps = {"active": False}
        if _ps.get("active"):
            _end = ""
            if _ps.get("ends_at"):
                from datetime import datetime
                from zoneinfo import ZoneInfo
                _end = (" It ends " + datetime.fromtimestamp(
                    _ps["ends_at"], ZoneInfo("America/Winnipeg")
                ).strftime("%b %-d") + ".")
            return (f"Yes - a promo is on right now: "
                    f"{_ps['percent']}% off your first payment on "
                    f"Monthly, Quarterly, Yearly or Lifetime with "
                    f"the code "
                    f"{_ps['code']}.{_end} The banner on the site "
                    f"links straight to checkout with the code "
                    f"applied. Only Indicators Only is not "
                    f"part of it.")
        return ("Promos run from time to time for a few days - 10 "
                "or 15% off the first payment on Monthly, Quarterly, "
                "Yearly and Lifetime. The banner on the site shows "
                "the current one; if there is no banner, no promo "
                "is on.")
    if (has("trial") or phrase("free week", "try it free",
                               "try free")) and has(
            "much", "price", "prices", "pricing", "cost"):
        # Price and trial asked together (Nov 14 health check:
        # "How much is the Monthly plan and does it have a free
        # trial?" landed in the trial branch and never stated the
        # price). Lead with the plan's price, then the trial facts.
        if phrase("indicators only"):
            return ("Indicators Only is $10/month, charged at "
                    "checkout - the free trial is only on Monthly: "
                    "3 days free, then $20/month, card required, "
                    "one trial per person, ever.")
        if has("quarterly"):
            return ("Quarterly is $45/quarter, charged at "
                    "checkout - the free trial is only on Monthly: "
                    "3 days free, then $20/month, card required, "
                    "one trial per person, ever.")
        if has("yearly"):
            return ("Yearly is $150/year, charged at checkout - "
                    "the free trial is only on Monthly: 3 days "
                    "free, then $20/month, card required, one "
                    "trial per person, ever.")
        if has("lifetime"):
            return ("Lifetime is $500, one payment at checkout - "
                    "the free trial is only on Monthly: 3 days "
                    "free, then $20/month, card required, one "
                    "trial per person, ever.")
        return ("Monthly is $20/month, and it starts with a "
                "3-day free trial - card required, one trial per "
                "person, ever. You get everything in the "
                "membership during the trial, and you can cancel "
                "before the trial ends and never be charged.")
    if has("trial") or phrase("free week", "try it free", "try free"):
        return ("Monthly starts with a 3-day free trial - card "
                "required, one trial per person, ever. If you have "
                "already had a free trial, a new Monthly signup is "
                "charged right away instead. You get everything in "
                "the membership during the trial, and you can cancel "
                "before the trial ends and never be charged. The other "
                "plans are charged at checkout.")
    if phrase("billing link", "billing portal",
              "manage my subscription", "manage subscription",
              "manage my account", "update my card",
              "change my card", "update my payment",
              "change my payment", "update payment method",
              "where is my billing", "my billing") or (
            has("billing") and has(
                "link", "page", "manage", "portal", "where",
                "find")):
        # Taught Nov 19 2026 from the learning loop ("where my
        # billing link") - answer approved by Justin verbatim.
        return ("You can manage or cancel your subscription from "
                "the access page: go to "
                "https://gex.spybeforeyoubuytrading.com/access and "
                "click Manage or cancel my subscription - or go "
                "straight to "
                "https://gex.spybeforeyoubuytrading.com/manage and "
                "enter the email you subscribed with. Cancelling "
                "stops future charges, and your access runs to the "
                "end of the period you have paid for, or to the end "
                "of your trial.")
    if has("cancel", "cancelling", "cancellation"):
        return ("Yes, you can cancel anytime from your billing link. "
                "Cancelling stops future charges, and your access runs "
                "to the end of the period you have paid for, or to the "
                "end of your trial. Once a payment has been charged, "
                "all sales are final - there are no refunds on any "
                "plan.")
    if has("upgrade", "downgrade") or (
            has("change", "switch") and has("plan", "plans")):
        return ("Yes. Upgrading charges only the difference and takes "
                "effect right away. Downgrading takes effect at the end "
                "of your paid period. If you buy Lifetime, your "
                "recurring plan is cancelled for you.")
    if phrase("difference between") and has("plan", "plans"):
        return ("The core membership is the same on every full plan, "
                "and the difference is the billing period - longer "
                "plans cost less per month. Yearly and Lifetime also "
                "add GEX Heatmaps PRO. Indicators Only is separate: "
                "just the TradingView indicators, nothing else.")
    if phrase("indicators only"):
        return ("Indicators Only is $10/month: the member TradingView "
                "indicators (Trend, Spy Daytrader, CSP and Reversal) "
                "as invite-only scripts, plus new indicators as they "
                "are released. It does not include the Telegram "
                "channel, alerts, GEX heatmaps, briefs or the whale "
                "scanner.")
    if has("included") or phrase("what do i get", "whats included",
                                  "what is included", "what does the "
                                  "membership"):
        return ("Every full plan includes: day, swing and options "
                "alerts in one private Telegram channel, the GEX "
                "heatmap app for any ticker, the pre-market Gamma "
                "Brief (8:00 AM CT on trading days), the daily whale "
                "scanner, the custom TradingView indicators, and "
                "education, TA and account challenges. Yearly and "
                "Lifetime also add GEX Heatmaps PRO.")
    if phrase("need telegram") or (
            has("telegram") and has("necessary", "required")):
        return ("Yes - the alerts, the briefs and the heatmap access "
                "all run through one private Telegram channel. "
                "Telegram is free. If you do not have it yet, install "
                "it first, then tap your invite link - the link stays "
                "valid until you join.")
    if has("telegram", "channel") and has(
            "invite", "join", "access", "link", "get", "after"):
        return ("Subscribe on the site, accept the short disclaimer, "
                "and you are redirected to your personal one-time "
                "Telegram invite - everything arrives in the private "
                "channel. Your invite and member links also live on "
                "the access page: "
                "https://gex.spybeforeyoubuytrading.com/access")
    if phrase("how do i pay", "how to pay") or has(
            "stripe", "payment") or phrase("credit card", "debit card"):
        return ("Checkout is handled securely by Stripe - your card "
                "details never touch this site. Monthly starts with a "
                "3-day free trial, card required, one per person, "
                "ever. The other plans are charged at checkout and "
                "renew automatically until you cancel.")
    # ---- TradingView guide flows ----
    if has("verify") and has("email", "tradingview", "account"):
        return ("TradingView emails you a verification link when you "
                "sign up. Open your inbox, find that email, and click "
                "the link to activate the account - then you can add "
                "your username here.")
    if has("username") and has(
            "wrong", "skipped", "skip", "missed", "forgot", "change",
            "fix", "typo", "incorrect"):
        return ("No problem - use the claim page: enter the email you "
                "subscribed with and your correct TradingView username, "
                "and it gets fixed. Access is only switched on for "
                "active subscribers: "
                "https://gex.spybeforeyoubuytrading.com/tradingview")
    if has("username") and has("find", "where", "what", "know"):
        return ("Your exact TradingView username is in the profile "
                "menu at the top left of TradingView. That exact "
                "username is what goes in the username box at checkout "
                "on this site - or on the claim page if you already "
                "subscribed: "
                "https://gex.spybeforeyoubuytrading.com/tradingview")
    if phrase("sign up") and has("tradingview"):
        return ("To get a free TradingView account:\n"
                "1. Go to tradingview.com and click Get started for "
                "free.\n"
                "2. Start with the free plan - it is enough to view "
                "and use the indicators.\n"
                "3. Sign up with your email and a password, then click "
                "Create account.\n"
                "4. TradingView emails you a verification link - click "
                "it to activate the account.\n"
                "Then type your exact username into the username box "
                "at checkout here (or add it later on the claim page).")
    if has("tradingview") and phrase(
            "no account", "dont have", "do not have", "haven t",
            "not signed up"):
        return ("No TradingView account yet is fine. Sign up free at "
                "tradingview.com whenever you are ready (about a "
                "minute), then add your username on the claim page so "
                "your indicators can be switched on: "
                "https://gex.spybeforeyoubuytrading.com/tradingview")
    if (phrase("long daily reversal") or has("ldr")) \
            and not has("alert"):
        return ("Add Long Daily Reversal from Indicators, then "
                "Invite-only scripts. After adding Long Daily "
                "Reversal, click its gear icon, open the Style tab, "
                "and untick Trades on chart, Signal labels and "
                "Quantity. TradingView turns those on by default for "
                "strategy scripts and it cannot be preset - unticking "
                "them keeps the chart clean.")
    if has("invite") and has("only", "scripts", "script"):
        return ("After your username is switched on: open a chart in "
                "TradingView, click Indicators, open Invite-only "
                "scripts, and pick the indicator. If it does not show "
                "up, press F5 to refresh the page and open Indicators "
                "again. For Long Daily Reversal: after adding it, "
                "click its gear icon, open the Style tab, and untick "
                "Trades on chart, Signal labels and Quantity - that "
                "keeps the chart clean.")
    if has("indicator", "indicators") and has(
            "missing", "show", "showing", "find", "where", "see"):
        return ("The indicators live in TradingView under Indicators, "
                "then Invite-only scripts. If your username only just "
                "went in, allow up to 24 hours - they are switched on "
                "by hand. If yours do not show up: "
                "press F5 to refresh, then open Indicators again. "
                "Still missing usually means the username on file is "
                "not your exact TradingView username - fix it on the "
                "claim page: "
                "https://gex.spybeforeyoubuytrading.com/tradingview")
    if has("alert", "alerts") and has(
            "free", "paid", "essential", "need", "cost", "plan"):
        return ("Viewing and using the indicators is free - no paid "
                "TradingView plan needed for that. Alerts are "
                "different: TradingView counts indicator alerts as "
                "technical alerts, and the free plan includes none, so "
                "alerts need a plan with technical alerts, Essential "
                "or above.")
    if has("alert", "alerts") and has(
            "set", "create", "add", "make", "how", "get", "turn"):
        return _SETUP_ALERT_STEPS
    if has("tradingview") and has("paid", "pay", "essential", "free"):
        return ("No paid TradingView plan is needed to view and use "
                "the indicators - a free account covers that. The one "
                "exception is alerts: TradingView counts indicator "
                "alerts as technical alerts and the free plan includes "
                "none, so alerts need Essential or above.")
    if has("username") or phrase("tradingview name"):
        return ("Your TradingView username is entered at checkout on "
                "this site, or later on the claim page: "
                "https://gex.spybeforeyoubuytrading.com/tradingview - "
                "it is the only way TradingView access gets granted, "
                "so use your exact username from the profile menu at "
                "the top left of TradingView.")
    if has("indicator", "indicators") and has(
            "get", "receive", "access", "unlock", "have"):
        return ("Join any plan, and at checkout type in your "
                "TradingView username. The indicators are switched on "
                "for that username, and you find them in TradingView "
                "under Indicators, then Invite-only scripts. They are "
                "switched on by hand, so they can take up to 24 hours "
                "to appear. Every "
                "plan includes them, even Indicators Only. Skipped the "
                "box at checkout? Add your username any time on the "
                "claim page: "
                "https://gex.spybeforeyoubuytrading.com/tradingview")
    # ---- GEX app + heatmap ----
    if has("gex") or phrase("heatmap app", "download the app",
                            "the app"):
        return ("The GEX Heatmap App is at "
                "https://gex.spybeforeyoubuytrading.com - it works on "
                "any phone, tablet or computer, and builds a heatmap "
                "for any ticker: the call wall, put wall and spot, "
                "with a plain-English read. It only works for members "
                "of the private Telegram channel - the download link "
                "is posted inside the channel, and you log in with "
                "your Telegram account.")
    if has("heatmap", "heatmaps") and has("any", "which", "stock",
                                          "ticker", "stocks"):
        return ("Yes - any ticker with an options chain. You pick the "
                "stock; the heatmap shows the call wall, the put wall "
                "and the strikes in between. Heatmaps run through the "
                "GEX app, which is for channel members.")
    # ---- misc FAQ ----
    if has("crypto", "forex", "bitcoin") or phrase("currency pairs"):
        return ("The membership is built around stocks and options - "
                "the alerts, the Gamma Brief, the whale scanner and "
                "the heatmaps all run on stocks and their options "
                "chains. Crypto and forex signals are not part of it.")
    if has("gamma") and has("spy", "qqq", "cover", "covers", "about",
                             "ticker", "tickers", "include", "inside",
                             "move", "moves"):
        return ("The Gamma Brief covers SPY and QQQ - their ceiling "
                "and floor levels before the bell, the anticipated "
                "moves for both on the day, and my view for the day. "
                "It lands in the channel at 8:00 AM CT on trading "
                "days.")
    if has("beginner", "beginners") or phrase("over my head",
                                              "new to trading"):
        return ("No - briefs and alerts are in plain English, and the "
                "education material builds your process over time. The "
                "channel is there to help traders improve and learn, "
                "not just alerts.")
    if has("often") or phrase("how often", "what time") or (
            has("when") and has("alerts", "brief", "posts",
                                "whale")):
        return ("On trading days. The Gamma Brief lands in the "
                "channel at 8:00 AM CT, before the bell. Day, swing "
                "and options alerts post live as setups trigger, and "
                "the whale scanner posts its top call and put every "
                "trading day.")
    if has("price", "prices", "pricing", "cost", "much") or phrase(
            "how much", "what does it cost"):
        # A price question naming one plan leads with that plan's
        # price as a sentence ("Monthly is $20/month."), then the
        # full list - the Nov 14 health check asked for the price
        # stated up front, not only inside the list.
        lead = ""
        if phrase("indicators only"):
            lead = "Indicators Only is $10/month. "
        elif has("monthly"):
            lead = "Monthly is $20/month. "
        elif has("quarterly"):
            lead = "Quarterly is $45/quarter. "
        elif has("yearly"):
            lead = "Yearly is $150/year. "
        elif has("lifetime"):
            lead = "Lifetime is $500, one payment. "
        return lead + _PLANS_ANSWER
    if has("plan", "plans", "subscription", "subscribe", "join",
           "membership") and has("get", "access", "after", "how",
                                 "want", "start"):
        return ("Pick a plan on the site and check out - Monthly "
                "starts with a 3-day free trial (one per person, "
                "ever). After checkout you "
                "accept a short disclaimer and get your personal "
                "Telegram invite, and you enter your TradingView "
                "username at checkout so the indicators can be "
                "switched on. Prices: " + _PLANS_ANSWER.split(". ")[0]
                + ".")
    return None


def _log_unanswered(question: str, via: str):
    """Record a question the scripted core could not answer.

    via = 'ai' when Gemini answered it, 'fallback' when the visitor
    got the support-email fallback (no key, AI unsure, AI error)."""
    try:
        con = _db()
        try:
            con.execute("""CREATE TABLE IF NOT EXISTS support_unanswered
                           (id INTEGER PRIMARY KEY AUTOINCREMENT,
                            ts REAL, question TEXT, via TEXT)""")
            con.execute(
                "INSERT INTO support_unanswered (ts, question, via) "
                "VALUES (?,?,?)", (time.time(), question[:600], via))
            con.commit()
        finally:
            con.close()
    except Exception:
        pass  # logging must never break the endpoint


def _gemini_answer(question: str) -> str | None:
    """AI layer for off-script questions. None = no key, API error, or
    the model fenced itself off with UNSURE. Tries the configured model
    then the known-good free-tier ids, and logs the real failure reason
    (never the key) so a dead layer is diagnosable from the app logs."""
    if not GEMINI_API_KEY:
        print("[support-chat] gemini skipped: no key in env", flush=True)
        return None
    payload = {
        "system_instruction": {"parts": [{"text": _GEMINI_SYSTEM}]},
        "contents": [{"parts": [{"text": question}]}],
        "generationConfig": {"temperature": 0.2, "maxOutputTokens": 500,
                             "thinkingConfig": {"thinkingBudget": 0}},
    }
    # Only gemini-3.8-flash is live for new keys (2.5/2.0 return 404 -
    # retired). The free tier also throws temporary 503s and slow reads
    # under demand spikes, so retry the live model before giving up.
    # Model portfolio from this key's own ListModels (Nov 1): when the
    # flagship pool is overloaded (503) or rate-limited (429), fail
    # over across the other live flash pools instead of giving up.
    models = []
    for m in (GEMINI_MODEL, "gemini-3.8-flash", "gemini-flash-latest",
              "gemini-3.5-flash", "gemini-3.7-flash",
              "gemini-flash-lite-latest"):
        if m and m not in models:
            models.append(m)
    for model in models:
        res = None
        for attempt in ((1, 2) if model == models[0] else (1,)):
            url = ("https://generativelanguage.googleapis.com/v1beta/"
                   f"models/{model}:generateContent")
            req = urllib.request.Request(
                url, data=json.dumps(payload).encode(),
                headers={"Content-Type": "application/json",
                         "x-goog-api-key": GEMINI_API_KEY})
            try:
                with urllib.request.urlopen(req, timeout=15) as r:
                    res = json.loads(r.read())
                break
            except urllib.error.HTTPError as e:
                try:
                    detail = e.read().decode("utf-8", "replace")[:200]
                except Exception:
                    detail = ""
                print(f"[support-chat] gemini {model} attempt {attempt} "
                      f"HTTP {e.code}: {detail}", flush=True)
                if e.code not in (500, 502, 503, 504):
                    break  # 404/429 will not heal inside one request
            except Exception as e:
                print(f"[support-chat] gemini {model} attempt {attempt} "
                      f"error: {type(e).__name__}: {e}", flush=True)
            if attempt == 1:
                time.sleep(1.5)
        if res is None:
            _log_gemini_models_once()
            continue
        parts = (res.get("candidates", [{}])[0].get("content", {})
                 .get("parts", []))
        text = " ".join(p.get("text", "") for p in parts).strip()
        if not text:
            print(f"[support-chat] gemini {model} empty response: "
                  f"{json.dumps(res)[:200]}", flush=True)
            continue
        if text.upper().startswith("UNSURE"):
            print(f"[support-chat] gemini {model} fenced: UNSURE",
                  flush=True)
            return None
        # House rule: no em dashes in anything written for the site.
        text = text.replace("—", "-").replace("–", "-")
        return text[:1200]
    return None


_gemini_models_logged = False


def _log_gemini_models_once():
    """Diagnostic: when every Gemini attempt fails, log once per
    process which models this key can actually call, so a retired or
    renamed model id is visible in the app logs. Names only, no key."""
    global _gemini_models_logged
    if _gemini_models_logged or not GEMINI_API_KEY:
        return
    _gemini_models_logged = True
    try:
        req = urllib.request.Request(
            "https://generativelanguage.googleapis.com/v1beta/models",
            headers={"x-goog-api-key": GEMINI_API_KEY})
        with urllib.request.urlopen(req, timeout=15) as r:
            res = json.loads(r.read())
        names = [m.get("name", "?") for m in res.get("models", [])
                 if "generateContent" in
                 m.get("supportedGenerationMethods", [])]
        print("[support-chat] gemini models available to this key: "
              + ", ".join(names[:40]), flush=True)
    except Exception as e:
        print(f"[support-chat] gemini model list failed: "
              f"{type(e).__name__}: {e}", flush=True)


_support_hits: dict[str, list[float]] = {}


def _support_rate_ok(ip: str) -> bool:
    now = time.time()
    hits = [t for t in _support_hits.get(ip, []) if now - t < 60]
    if len(hits) >= 30:
        _support_hits[ip] = hits
        return False
    hits.append(now)
    _support_hits[ip] = hits
    return True


_SUPPORT_ORIGINS = {
    "https://spybeforeyoubuytrading.com",
    "https://www.spybeforeyoubuytrading.com",
    "https://sbyb-staging.pages.dev",
    "https://gex.spybeforeyoubuytrading.com",
    "https://sbyb-gex-heatmap.onrender.com",
}


def _support_cors(request: Request) -> dict:
    origin = request.headers.get("origin", "")
    if origin in _SUPPORT_ORIGINS:
        return {"Access-Control-Allow-Origin": origin, "Vary": "Origin"}
    return {}


@app.options("/support-chat")
def support_chat_options(request: Request):
    headers = _support_cors(request)
    headers.update({
        "Access-Control-Allow-Methods": "POST, OPTIONS",
        "Access-Control-Allow-Headers": "Content-Type",
        "Access-Control-Max-Age": "86400",
    })
    return JSONResponse({}, headers=headers)


@app.post("/support-chat")
async def support_chat(request: Request):
    cors = _support_cors(request)
    try:
        body = json.loads((await request.body()) or b"{}")
    except ValueError:
        body = {}
    question = str(body.get("question") or body.get("message")
                   or "").strip()[:600]
    if not question:
        return JSONResponse(
            {"answer": "Type a question and I will answer it - plans, "
                       "the free trial, TradingView setup, alerts, "
                       "refunds, or the GEX app.",
             "source": "script"},
            headers=cors)
    ip = request.client.host if request.client else "?"
    if not _support_rate_ok(ip):
        return JSONResponse(
            {"answer": "One moment - too many questions at once. Wait "
                       "a few seconds and ask again, or email "
                       f"{SUPPORT_EMAIL}.",
             "source": "rate"},
            headers=cors)
    answer = _scripted_answer(question)
    if answer:
        return JSONResponse({"answer": answer, "source": "script"},
                            headers=cors)
    ai = _gemini_answer(question)
    if ai:
        _log_unanswered(question, "ai")
        return JSONResponse({"answer": ai, "source": "ai"},
                            headers=cors)
    _log_unanswered(question, "fallback")
    return JSONResponse({"answer": _FALLBACK_ANSWER,
                         "source": "fallback"}, headers=cors)


@app.get("/support/unanswered")
def support_unanswered(key: str = ""):
    """Machine read for the support-chat learning loop. 404 unless the
    shared key configured on Render matches - reveals nothing when
    unconfigured, same guard as /stripe/subs."""
    if not SITE_SUBS_READ_KEY or not hmac.compare_digest(
            key, SITE_SUBS_READ_KEY):
        return JSONResponse({"detail": "not found"}, status_code=404)
    con = _db()
    try:
        con.execute("""CREATE TABLE IF NOT EXISTS support_unanswered
                       (id INTEGER PRIMARY KEY AUTOINCREMENT,
                        ts REAL, question TEXT, via TEXT)""")
        rows = con.execute(
            "SELECT id, ts, question, via FROM support_unanswered "
            "ORDER BY id").fetchall()
    finally:
        con.close()
    return {"unanswered": [dict(zip(("id", "ts", "question", "via"), r))
                           for r in rows]}
