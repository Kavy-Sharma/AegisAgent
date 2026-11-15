#!/usr/bin/env python3
"""
scripts/check_aura_layout.py
Verifies Aura Companion stage layout using Playwright:
- Desktop 1440x860:
  * Left card, center ring, right card side-by-side with no overlap
  * Ring fully inside viewport
  * Dock bottom inside viewport
  * No horizontal page scroll
  * Canvas covers stage
- Mobile 390x800:
  * No horizontal scroll
  * Ring fully visible
  * Dock controls in one row
  * Approval card visible when pending
- Saves screenshots to docs/screenshots/ (not committed)
"""

import sys
import time
import threading
from pathlib import Path
from werkzeug.serving import make_server
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from web.server import create_app
import security.auth

OUT_DIR = ROOT / "docs" / "screenshots"
OUT_DIR.mkdir(parents=True, exist_ok=True)

def verify_layout():
    security.auth.reset_password("admin", "kavy100504")

    port = 5006
    base_url = f"http://127.0.0.1:{port}"
    app = create_app()
    app.config["TESTING"] = True
    server = make_server("127.0.0.1", port, app)
    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()
    time.sleep(1.0)

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)

            # -----------------------------------------------------------------
            # 1. Desktop Test: 1440x860
            # -----------------------------------------------------------------
            print("\n[CHECK 1: Desktop 1440x860]")
            context = browser.new_context(viewport={"width": 1440, "height": 860})
            page = context.new_page()

            # Login
            page.goto(f"{base_url}/login")
            page.wait_for_load_state("networkidle")
            if page.locator('input[name="username"]').count() > 0:
                page.fill('input[name="username"]', "admin")
                page.fill('input[name="password"]', "kavy100504")
                page.click('button[type="submit"]')
                page.wait_for_load_state("networkidle")

            # Navigate to /voice
            page.goto(f"{base_url}/voice")
            page.wait_for_load_state("networkidle")
            time.sleep(0.5)

            # Check 1a: No horizontal scroll
            scroll_width = page.evaluate("() => document.documentElement.scrollWidth")
            inner_width = page.evaluate("() => window.innerWidth")
            assert scroll_width <= inner_width, f"Desktop has horizontal scroll! scrollWidth={scroll_width}, innerWidth={inner_width}"
            print(f"  * No horizontal scroll: scrollWidth ({scroll_width}px) <= innerWidth ({inner_width}px)")

            # Check 1b: 3 columns side-by-side with no overlap
            left_col = page.locator(".as-left").bounding_box()
            center_col = page.locator(".as-center").bounding_box()
            right_col = page.locator(".as-right").bounding_box()

            assert left_col and center_col and right_col, "All 3 zones must exist in desktop layout"
            assert left_col["x"] + left_col["width"] <= center_col["x"] + 2, (
                f"Left column overlaps center! left.right={left_col['x']+left_col['width']}, center.left={center_col['x']}"
            )
            assert center_col["x"] + center_col["width"] <= right_col["x"] + 2, (
                f"Center column overlaps right! center.right={center_col['x']+center_col['width']}, right.left={right_col['x']}"
            )
            print(f"  * Side-by-side layout: Left (w={left_col['width']:.0f}) | Center (w={center_col['width']:.0f}) | Right (w={right_col['width']:.0f}) - no overlap")

            # Check 1c: Ring fully inside viewport
            ring = page.locator("#aura-stage-ring").bounding_box()
            assert ring, "Mascot ring must exist"
            assert ring["x"] >= 0 and ring["y"] >= 0, f"Ring positioned offscreen! x={ring['x']}, y={ring['y']}"
            assert ring["x"] + ring["width"] <= 1440, f"Ring overflows horizontally! right={ring['x']+ring['width']}"
            assert ring["y"] + ring["height"] <= 860, f"Ring overflows vertically! bottom={ring['y']+ring['height']}"
            print(f"  * Ring inside viewport: rect=({ring['x']:.0f}, {ring['y']:.0f}, {ring['width']:.0f}x{ring['height']:.0f})")

            # Check 1d: Dock bottom inside viewport
            dock = page.locator("#aura-stage-dock").bounding_box()
            assert dock, "Dock must exist"
            assert dock["y"] + dock["height"] <= 860 + 2, f"Dock overflows viewport bottom! bottom={dock['y']+dock['height']}"
            assert dock["y"] >= 0, f"Dock positioned offscreen top! y={dock['y']}"
            print(f"  * Dock inside viewport: top={dock['y']:.0f}, bottom={dock['y']+dock['height']:.0f}")

            # Check 1e: Canvas covers stage
            canvas = page.locator("#aura-stage-fx").bounding_box()
            assert canvas, "Canvas must exist"
            assert canvas["width"] >= 1400 and canvas["height"] >= 800, f"Canvas does not cover stage: {canvas['width']}x{canvas['height']}"
            print(f"  * Canvas covers stage: {canvas['width']:.0f}x{canvas['height']:.0f}")

            # Screenshot
            page.screenshot(path=str(OUT_DIR / "aura_desktop_1440.png"))
            print(f"  * Saved screenshot: {OUT_DIR / 'aura_desktop_1440.png'}")
            page.close()
            context.close()

            # -----------------------------------------------------------------
            # 2. Mobile Test: 390x800
            # -----------------------------------------------------------------
            print("\n[CHECK 2: Mobile 390x800]")
            context_m = browser.new_context(viewport={"width": 390, "height": 800})
            page_m = context_m.new_page()

            # Login
            page_m.goto(f"{base_url}/login")
            page_m.wait_for_load_state("networkidle")
            if page_m.locator('input[name="username"]').count() > 0:
                page_m.fill('input[name="username"]', "admin")
                page_m.fill('input[name="password"]', "kavy100504")
                page_m.click('button[type="submit"]')
                page_m.wait_for_load_state("networkidle")

            # Navigate to /voice
            page_m.goto(f"{base_url}/voice")
            page_m.wait_for_load_state("networkidle")
            time.sleep(0.5)

            # Check 2a: No horizontal scroll
            m_scroll = page_m.evaluate("() => document.documentElement.scrollWidth")
            m_inner = page_m.evaluate("() => window.innerWidth")
            assert m_scroll <= m_inner, f"Mobile has horizontal scroll! scrollWidth={m_scroll}, innerWidth={m_inner}"
            print(f"  * No horizontal scroll: scrollWidth ({m_scroll}px) <= innerWidth ({m_inner}px)")

            # Check 2b: Ring fully visible
            m_ring = page_m.locator("#aura-stage-ring").bounding_box()
            assert m_ring, "Ring must exist on mobile"
            assert m_ring["x"] >= 0 and m_ring["x"] + m_ring["width"] <= 390, f"Ring overflows mobile width! x={m_ring['x']}, w={m_ring['width']}"
            assert m_ring["y"] >= 0, f"Ring above viewport! y={m_ring['y']}"
            print(f"  * Ring visible on mobile: rect=({m_ring['x']:.0f}, {m_ring['y']:.0f}, {m_ring['width']:.0f}x{m_ring['height']:.0f})")

            # Check 2c: Dock controls in one row
            mic_box = page_m.locator("#aura-stage-mic").bounding_box()
            inp_box = page_m.locator("#aura-stage-inp").bounding_box()
            send_box = page_m.locator("#aura-stage-send").bounding_box()

            assert mic_box and inp_box and send_box, "Dock mic, input and send must exist"
            assert abs(mic_box["y"] - inp_box["y"]) < 16, f"Mic and input not aligned in one row! mic_y={mic_box['y']}, inp_y={inp_box['y']}"
            assert abs(inp_box["y"] - send_box["y"]) < 16, f"Input and send not aligned in one row! inp_y={inp_box['y']}, send_y={send_box['y']}"
            print(f"  * Dock controls aligned in one row: mic_y={mic_box['y']:.0f}, inp_y={inp_box['y']:.0f}, send_y={send_box['y']:.0f}")

            # Screenshot mobile default
            page_m.screenshot(path=str(OUT_DIR / "aura_mobile_390.png"))
            print(f"  * Saved screenshot: {OUT_DIR / 'aura_mobile_390.png'}")

            # Check 2d: Approval card visible when pending
            page_m.evaluate("""() => {
                window.AuraStage.syncApprovals([{
                    tool_name: 'unlock_door',
                    request_id: 'test-req-layout',
                    request_hash: 'layout-hash',
                    timeout_seconds: 60
                }]);
            }""")
            time.sleep(0.3)
            apcard = page_m.locator("#aura-stage-apcard")
            assert apcard.is_visible(), "Approval card must be visible when pending"
            ap_box = apcard.bounding_box()
            assert ap_box and ap_box["height"] > 30, f"Approval card rendered with zero height: {ap_box}"
            print(f"  * Approval card visible when pending: rect=({ap_box['x']:.0f}, {ap_box['y']:.0f}, {ap_box['width']:.0f}x{ap_box['height']:.0f})")

            # Screenshot mobile with pending approval
            page_m.screenshot(path=str(OUT_DIR / "aura_mobile_pending_390.png"))
            print(f"  * Saved screenshot: {OUT_DIR / 'aura_mobile_pending_390.png'}")

            page_m.close()
            context_m.close()
            browser.close()

    finally:
        server.shutdown()

    print("\nALL LAYOUT VERIFICATIONS PASSED SUCCESSFULLY!")

if __name__ == "__main__":
    verify_layout()
