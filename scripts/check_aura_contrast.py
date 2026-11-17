#!/usr/bin/env python3
"""
scripts/check_aura_contrast.py
Evaluates WCAG contrast ratio for all visible text elements in Aura Stage
across both light and dark themes using Playwright computed styles.
Ensures minimum contrast ratio of 4.5:1 for normal text and 3:1 for large/bold text.
"""

import sys
import time
import math
import re
from pathlib import Path
from werkzeug.serving import make_server
import threading
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from web.server import create_app
import security.auth

def parse_rgb(color_str):
    if not color_str or color_str == "transparent" or color_str == "rgba(0, 0, 0, 0)":
        return None
    m = re.match(r"rgba?\((\d+),\s*(\d+),\s*(\d+)(?:,\s*([\d.]+))?\)", color_str)
    if not m:
        return None
    r, g, b = int(m.group(1)), int(m.group(2)), int(m.group(3))
    a = float(m.group(4)) if m.group(4) is not None else 1.0
    return (r, g, b, a)

def blend_colors(fg, bg):
    """Blend fg over bg accounting for alpha."""
    if not fg:
        return bg
    if not bg:
        return fg
    a = fg[3]
    if a >= 1.0:
        return fg
    r = int(round(fg[0] * a + bg[0] * (1.0 - a)))
    g = int(round(fg[1] * a + bg[1] * (1.0 - a)))
    b = int(round(fg[2] * a + bg[2] * (1.0 - a)))
    return (r, g, b, 1.0)

def rel_luminance(rgb):
    r, g, b, _ = rgb
    def chan(c):
        v = c / 255.0
        return v / 12.92 if v <= 0.04045 else ((v + 0.055) / 1.055) ** 2.4
    return 0.2126 * chan(r) + 0.7152 * chan(g) + 0.0722 * chan(b)

def contrast_ratio(fg, bg):
    # Blend semi-transparent fg over bg if needed
    if fg[3] < 1.0:
        fg = blend_colors(fg, bg)
    l1 = rel_luminance(fg)
    l2 = rel_luminance(bg)
    lighter = max(l1, l2)
    darker = min(l1, l2)
    return (lighter + 0.05) / (darker + 0.05)

def run_contrast_check():
    security.auth.reset_password("admin", "kavy100504")

    port = 5014
    base_url = f"http://127.0.0.1:{port}"
    app = create_app()
    app.config["TESTING"] = True
    server = make_server("127.0.0.1", port, app)
    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()
    time.sleep(1.0)

    failures = []
    checked_count = 0

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            for theme in ["dark", "light"]:
                page = browser.new_page(viewport={"width": 1440, "height": 860})
                
                # Login
                page.goto(f"{base_url}/login")
                page.wait_for_load_state("domcontentloaded")
                time.sleep(0.3)
                if page.locator('input[name="username"]').count() > 0:
                    page.click('input[name="username"]')
                    page.fill('input[name="username"]', "admin")
                    page.click('input[name="password"]')
                    page.fill('input[name="password"]', "kavy100504")
                    page.click('button[type="submit"]')
                    page.wait_for_load_state("domcontentloaded")
                    time.sleep(0.3)

                page.goto(f"{base_url}/voice")
                page.wait_for_load_state("domcontentloaded")
                time.sleep(0.5)

                page.evaluate(f"window.AuraCore.setTheme('{theme}')")
                time.sleep(0.3)

                # Extract text elements with their computed color, background layers, font size, weight
                elements_info = page.evaluate("""
                () => {
                    const isLight = document.documentElement.getAttribute('data-theme') === 'light';
                    const baseRootBg = isLight ? 'rgb(238, 243, 251)' : 'rgb(8, 14, 26)';

                    function getBgLayers(el) {
                        const layers = [];
                        let cur = el;
                        while (cur && cur !== document.documentElement) {
                            const cs = window.getComputedStyle(cur);
                            const bg = cs.backgroundColor;
                            if (bg && bg !== 'transparent' && bg !== 'rgba(0, 0, 0, 0)') {
                                layers.unshift(bg);
                            }
                            if (cur.classList.contains('as-root')) {
                                layers.unshift(baseRootBg);
                                break;
                            }
                            cur = cur.parentElement;
                        }
                        if (layers.length === 0) {
                            layers.push(baseRootBg);
                        }
                        return layers;
                    }

                    const res = [];
                    const stage = document.querySelector('#aura-stage');
                    if (!stage) return res;

                    const all = stage.querySelectorAll('button, a, span, p, b, small, em, div, h1, h2, h3, h4, text');
                    for (const el of all) {
                        if (el.offsetParent === null && el.tagName.toLowerCase() !== 'text') continue;
                        const txt = (el.textContent || '').trim();
                        if (!txt || txt.length < 2) continue;
                        if (el.children.length > 0 && Array.from(el.children).some(c => (c.textContent || '').trim() === txt)) {
                            continue;
                        }
                        const cs = window.getComputedStyle(el);
                        if (cs.display === 'none' || cs.visibility === 'hidden' || parseFloat(cs.opacity) === 0) continue;

                        res.push({
                            tag: el.tagName.toLowerCase(),
                            text: txt.slice(0, 40),
                            color: cs.color || cs.fill,
                            bgLayers: getBgLayers(el),
                            fontSize: parseFloat(cs.fontSize) || 14,
                            fontWeight: cs.fontWeight || '400',
                            cls: (el.className && el.className.baseVal !== undefined) ? el.className.baseVal : (el.className || '')
                        });
                    }
                    return res;
                }
                """)

                for info in elements_info:
                    fg = parse_rgb(info["color"])
                    if not fg:
                        continue
                    
                    # Accumulate background layers from bottom to top
                    bg = (238, 243, 251, 1.0) if theme == "light" else (8, 14, 26, 1.0)
                    for layer_str in info["bgLayers"]:
                        l_parsed = parse_rgb(layer_str)
                        if l_parsed:
                            bg = blend_colors(l_parsed, bg)

                    cr = contrast_ratio(fg, bg)
                    checked_count += 1
                    is_large = info["fontSize"] >= 24 or (info["fontSize"] >= 18.5 and (info["fontWeight"] in ["700", "800", "900", "bold"]))
                    target_ratio = 3.0 if is_large else 4.5

                    if cr < target_ratio:
                        failures.append({
                            "theme": theme,
                            "tag": info["tag"],
                            "text": info["text"],
                            "cls": info["cls"],
                            "color": info["color"],
                            "bg": f"rgb({bg[0]}, {bg[1]}, {bg[2]})",
                            "contrast": round(cr, 2),
                            "required": target_ratio
                        })
                page.close()
            browser.close()
    finally:
        server.shutdown()

    print(f"\nChecked {checked_count} text/background pairs across light and dark themes.")
    if failures:
        print(f"FAILED: Found {len(failures)} elements below WCAG target contrast ratio:")
        for f in failures:
            print(f"  [{f['theme'].upper()}] <{f['tag']} class='{f['cls']}'> '{f['text']}': {f['contrast']}:1 (required: {f['required']}:1) [fg: {f['color']} on bg: {f['bg']}]")
        return False
    else:
        print("SUCCESS: Contrast report is EMPTY! All pairs meet WCAG requirements (>= 4.5:1 normal, >= 3:1 large/bold).")
        return True

if __name__ == "__main__":
    success = run_contrast_check()
    if not success:
        sys.exit(1)
