#!/usr/bin/env python3
"""Screenshot the consolidated v2 mockups with render-venv Playwright."""
import os
from playwright.sync_api import sync_playwright

BASE = os.path.dirname(os.path.abspath(__file__))
SHOTS = os.path.join(BASE, "shots")
os.makedirs(SHOTS, exist_ok=True)

def shot(page, path, **kw):
    kw.setdefault("type", "jpeg")
    kw.setdefault("quality", 80)
    page.screenshot(path=path, **kw)
    size = os.path.getsize(path) // 1024
    print(f"{os.path.basename(path)}: {size}KB")

with sync_playwright() as p:
    b = p.chromium.launch()

    # --- desktop 1440 full pages ---
    pg = b.new_page(viewport={"width": 1440, "height": 1000})
    for t, name in [("iren", "v2-01-iren-full-desktop"),
                    ("aapl", "v2-02-aapl-full-desktop"),
                    ("amd", "v2-03-amd-full-desktop")]:
        pg.goto(f"file://{BASE}/v2-{t}.html")
        pg.wait_for_timeout(600)
        shot(pg, f"{SHOTS}/{name}.jpg", full_page=True)

    # --- close-ups on IREN desktop ---
    pg.goto(f"file://{BASE}/v2-iren.html")
    pg.wait_for_timeout(600)
    pg.locator(".verdict").screenshot(path=f"{SHOTS}/v2-04-banner-closeup.jpg", type="jpeg", quality=80)
    print("v2-04-banner-closeup.jpg done")
    pg.locator(".play").screenshot(path=f"{SHOTS}/v2-05-playcard-closeup.jpg", type="jpeg", quality=80)
    print("v2-05-playcard-closeup.jpg done")
    pg.locator(".bleed").screenshot(path=f"{SHOTS}/v2-08-heatmap-region.jpg", type="jpeg", quality=80)
    print("v2-08-heatmap-region.jpg done")
    pg.close()

    # --- AAPL play card (bullish, green) ---
    pg2 = b.new_page(viewport={"width": 1440, "height": 1000})
    pg2.goto(f"file://{BASE}/v2-aapl.html")
    pg2.wait_for_timeout(600)
    pg2.locator(".play").screenshot(path=f"{SHOTS}/v2-09-aapl-playcard.jpg", type="jpeg", quality=80)
    print("v2-09-aapl-playcard.jpg done")
    pg2.close()

    # --- mobile 390 ---
    m = b.new_page(viewport={"width": 390, "height": 844}, is_mobile=True)
    for t, name in [("iren", "v2-06-mobile-iren"), ("aapl", "v2-07-mobile-aapl")]:
        m.goto(f"file://{BASE}/v2-{t}.html")
        m.wait_for_timeout(600)
        shot(m, f"{SHOTS}/{name}.jpg", full_page=True)
    m.close()

    # --- tablet 834 ---
    tb = b.new_page(viewport={"width": 834, "height": 1112})
    tb.goto(f"file://{BASE}/v2-iren.html")
    tb.wait_for_timeout(600)
    shot(tb, f"{SHOTS}/v2-10-tablet-iren.jpg", full_page=True)
    tb.close()

    b.close()
print("all shots done")
