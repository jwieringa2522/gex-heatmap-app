#!/usr/bin/env python3
"""Populate consolidated.html for 3 tickers from real pipeline data."""
import json, os, re

BASE = os.path.dirname(os.path.abspath(__file__))
data = json.load(open(os.path.join(BASE, "assets", "v2-data.json")))
tpl = open(os.path.join(BASE, "consolidated.html")).read()

def tile_html(t):
    c = f' class="v {t["c"]}"' if t["c"] else ' class="v"'
    return f'<div class="tile"><div class="k">{t["k"]}</div><div{c}>{t["v"]}</div></div>'

def card3_html(ticker, vd, tiles):
    lean = vd["lean"]
    pw = next(t["v"] for t in tiles if t["k"] == "PUT WALL")
    cw = next(t["v"] for t in tiles if t["k"] == "CALL WALL")
    if lean == "BEARISH":
        txt = (f"Put side in control - expect wider swings than usual. "
               f"<b class=\"r\">{pw}</b> below is the magnet level: holding above it "
               f"keeps things contained, losing it opens room lower. "
               f"The <b class=\"y\">MAP POINTS TO</b> card below names the exact "
               f"strike and date.")
    elif lean == "BULLISH":
        txt = (f"Call side in control - expect choppy, pinned price action. "
               f"<b class=\"g\">{cw}</b> above is the ceiling: stalls there are normal, "
               f"a break above opens room higher. "
               f"The <b class=\"y\">MAP POINTS TO</b> card below names the exact "
               f"strike and date.")
    else:
        txt = (f"Neither side in control - expect chop between the walls with no "
               f"strong magnet. No single strike stands out, so waiting for a "
               f"heavier wall is the patient play.")
    return txt

def playcard_html(d):
    pl = d["play"]
    if not pl:
        return ""
    side_cls = "put" if pl["side"] == "puts" else "call"
    return (f'<div class="play"><div class="kicker">MAP POINTS TO</div>'
            f'<div class="big"><span class="{side_cls}">{pl["strike"]} {pl["side"]}</span> / {pl["expiry"]} expiry</div>'
            f'<p>{pl["body"]}</p><div class="why">{pl["why"]}</div></div>')

def cards_html(ticker, d):
    vd, tiles = d["verdict"], d["tiles"]
    out = []
    for c in d["cards"][:2]:
        out.append(f'<div class="step"><div class="num">{c["n"]}</div>'
                   f'<h4>{c["title"]}</h4><p>{c["html"]}</p></div>')
    out.append(f'<div class="step"><div class="num">3</div>'
               f'<h4>WHAT TO WATCH</h4><p>{card3_html(ticker, vd, tiles)}</p></div>')
    return "".join(out)

for ticker in ["IREN", "AAPL", "AMD"]:
    d = data[ticker]
    vd = d["verdict"]
    banner_cls = {"BEARISH": "bearish", "BULLISH": "bullish"}.get(vd["lean"], "neutral")
    html = tpl
    subs = {
        "TICKER": ticker,
        "TILES": "".join(tile_html(t) for t in d["tiles"] if t["k"] != "LEAN"),
        "BANNER_CLASS": banner_cls,
        "BANNER_HEADLINE": vd["headline"],
        "BANNER_CLAUSE": vd["clause"],
        "AS_OF": d["as_of"],
        "HEATMAP_SRC": f"assets/v2-{ticker}.png",
        "CARDS": cards_html(ticker, d),
        "PLAYCARD": playcard_html(d),
    }
    for k, v in subs.items():
        html = html.replace("{{" + k + "}}", v)
    assert "{{" not in html, f"unfilled placeholder in {ticker}"
    # plain hyphens only - no em dashes
    assert "\u2014" not in html and "\u2013" not in html, "dash found"
    path = os.path.join(BASE, f"v2-{ticker.lower()}.html")
    open(path, "w").write(html)
    print("wrote", path)
