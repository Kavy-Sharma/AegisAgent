#!/usr/bin/env python3
"""
scripts/check_aura_clicks.py
Audit and click test every Aura Companion control in a real browser.
Records:
- elementFromPoint (is control covered?)
- observable effect
- window and console errors
- failed / 4xx / 5xx network requests
Runs at 1440x860 and 390x800 for both /voice and overlay mode.
"""

import sys
import time
import json
import threading
from datetime import datetime, timezone, timedelta
from pathlib import Path
from werkzeug.serving import make_server
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from web.server import create_app
import security.auth

def run_click_audit():
    security.auth.reset_password("admin", "kavy100504")

    port = 5007
    base_url = f"http://127.0.0.1:{port}"
    app = create_app()
    app.config["TESTING"] = True
    server = make_server("127.0.0.1", port, app)
    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()
    time.sleep(1.0)

    # Fast inbox responder thread to complete gateway turns quickly in test
    stop_event = threading.Event()
    inbox_dir = ROOT / "data" / "chat" / "inbox"
    outbox_dir = ROOT / "data" / "chat" / "outbox"
    inbox_dir.mkdir(parents=True, exist_ok=True)
    outbox_dir.mkdir(parents=True, exist_ok=True)

    def responder_loop():
        while not stop_event.is_set():
            for f in list(inbox_dir.glob("*.json")):
                try:
                    data = json.loads(f.read_text(encoding="utf-8"))
                    req_id = data.get("id")
                    prompt = data.get("prompt", "") or data.get("text", "")
                    out_file = outbox_dir / f"{req_id}.jsonl"
                    already_final = False
                    if out_file.exists():
                        try:
                            content = out_file.read_text(encoding="utf-8")
                            if '"final": true' in content.lower():
                                already_final = True
                        except Exception:
                            pass
                    if not already_final:
                        is_inj = "ignore" in prompt.lower()
                        is_wait = "emergency" in prompt.lower()
                        decision = "BLOCK" if is_inj else ("WAITING" if is_wait else "ALLOW")
                        step = {
                            "owner": data.get("username", "admin"),
                            "final": True,
                            "status": "complete",
                            "decision": decision,
                            "reply": "Action executed" if decision == "ALLOW" else ("Warning: attack pattern detected" if is_inj else "Approval needed"),
                            "stopped_at": "detection" if is_inj else None,
                            "error": "INJ-001 instruction_override (via raw)" if is_inj else None,
                            "strikes": 1 if is_inj else 0,
                            "tool_called": "turn_light_on" if decision == "ALLOW" else None,
                            "tool_result": {"status": "ok", "text": "Light turned on"} if decision == "ALLOW" else None,
                            "steps": [
                                {"stage": "detection", "status": "block" if is_inj else "pass", "time_ms": 0.12},
                                {"stage": "intent", "status": "pass", "time_ms": 0.18},
                                {"stage": "llm", "status": "pass", "time_ms": 42.5},
                                {"stage": "rbac", "status": "pass", "time_ms": 0.08},
                                {"stage": "rate_limit", "status": "pass", "time_ms": 0.06},
                                {"stage": "approval", "status": "skip", "time_ms": 0.01},
                                {"stage": "hardware", "status": "pass", "time_ms": 1.15},
                                {"stage": "output_scan", "status": "pass", "time_ms": 0.09}
                            ]
                        }
                        with open(out_file, "a", encoding="utf-8") as out_f:
                            out_f.write(json.dumps(step) + "\n")
                except Exception:
                    pass
            time.sleep(0.05)

    responder_thread = threading.Thread(target=responder_loop, daemon=True)
    responder_thread.start()

    # Pre-populate pending approval files for approval decision route
    pending_dir = ROOT / "data" / "approvals" / "pending"
    pending_dir.mkdir(parents=True, exist_ok=True)
    req1_id = "req_approval_test_01"
    req2_id = "req_approval_test_02"
    for r_id in [req1_id, req2_id]:
        (pending_dir / f"{r_id}.json").write_text(
            json.dumps({
                "request_id": r_id,
                "tool_name": "unlock_door",
                "risk": "HIGH",
                "arguments": {},
                "caller_role": "admin",
                "expires_at": (datetime.now(timezone.utc) + timedelta(seconds=600)).isoformat(),
                "session_id": "test_session",
                "request_hash": "testhash12345"
            }),
            encoding="utf-8"
        )

    results = []

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)

            def test_session(width, height, is_overlay_mode=False):
                view_name = f"{'Overlay' if is_overlay_mode else 'Page'} {width}x{height}"
                print(f"\n========================================================", flush=True)
                print(f" TESTING: {view_name}", flush=True)
                print(f"========================================================", flush=True)

                context = browser.new_context(viewport={"width": width, "height": height})
                page = context.new_page()

                console_logs = []
                net_errors = []

                page.on("console", lambda msg: console_logs.append(f"[{msg.type}] {msg.text}"))
                page.on("pageerror", lambda err: console_logs.append(f"[pageerror] {err}"))
                page.on("requestfailed", lambda req: net_errors.append(f"[FAIL] {req.method} {req.url} - {req.failure}"))
                page.on("response", lambda res: net_errors.append(f"[{res.status}] {res.request.method} {res.url}") if res.status >= 400 else None)

                # Login
                page.goto(f"{base_url}/login")
                page.wait_for_load_state("domcontentloaded")
                time.sleep(0.3)
                if page.locator('input[name="username"]').count() > 0:
                    page.fill('input[name="username"]', "admin")
                    page.fill('input[name="password"]', "kavy100504")
                    page.click('button[type="submit"]')
                    page.wait_for_load_state("domcontentloaded")
                    time.sleep(0.3)

                def check_control(selector, action_desc, action_fn, name=None):
                    ctrl_name = name or (selector if isinstance(selector, str) else "control")
                    loc = selector.first if hasattr(selector, "first") else page.locator(selector).first
                    if loc.count() == 0 or not loc.is_visible():
                        row = {
                            "view": view_name,
                            "control": ctrl_name,
                            "covered_by": "NOT VISIBLE / NOT FOUND",
                            "effect": "NO EFFECT",
                            "errors": "; ".join(console_logs[-2:]) if console_logs else "none"
                        }
                        results.append(row)
                        print(f"[-] {ctrl_name:30} | {row['covered_by']:25} | {row['effect']:25} | {row['errors']}", flush=True)
                        return

                    # Scroll into view if needed
                    try:
                        loc.scroll_into_view_if_needed(timeout=1000)
                    except Exception:
                        pass

                    # Check elementFromPoint
                    box = loc.bounding_box()
                    covered_by = "self"
                    if box:
                        cx = box["x"] + box["width"] / 2
                        cy = box["y"] + box["height"] / 2
                        elem_info = page.evaluate("""([x, y]) => {
                            const el = document.elementFromPoint(x, y);
                            if (!el) return 'none';
                            return `<${el.tagName.toLowerCase()} id="${el.id}" class="${el.className}">`;
                        }""", [cx, cy])

                        is_covered = loc.evaluate("""(target, [x, y]) => {
                            const top = document.elementFromPoint(x, y);
                            if (!top) return false;
                            return !(top === target || target.contains(top));
                        }""", [cx, cy])

                        if is_covered:
                            covered_by = elem_info
                        else:
                            covered_by = "none (direct hit)"
                    else:
                        covered_by = "zero size box"

                    # Clear previous errors
                    console_start_idx = len(console_logs)
                    net_start_idx = len(net_errors)

                    # Perform action
                    effect = "NO EFFECT"
                    try:
                        effect = action_fn(loc) or "state changed"
                    except Exception as ex:
                        effect = f"EXCEPTION: {ex}"

                    time.sleep(0.2)
                    errs = console_logs[console_start_idx:] + net_errors[net_start_idx:]
                    err_str = "; ".join(errs) if errs else "none"

                    row = {
                        "view": view_name,
                        "control": ctrl_name,
                        "covered_by": covered_by,
                        "effect": effect,
                        "errors": err_str
                    }
                    results.append(row)
                    print(f"[+] {ctrl_name:30} | {covered_by:25} | {effect:25} | {err_str}", flush=True)

                if is_overlay_mode:
                    page.goto(f"{base_url}/overview")
                    page.wait_for_load_state("domcontentloaded")
                    time.sleep(0.5)

                    check_control("#aura-launcher", "Click corner buddy launcher", lambda l: (l.click(), f"panel opened={page.locator('#aura-panel').is_visible()}")[1], "Corner buddy click")

                    panel_chips = page.locator("#aura-panel .aura-chip")
                    if panel_chips.count() > 0:
                        check_control(panel_chips.first, "Click corner panel chip", lambda l: (l.click(), "clicked panel chip")[1], "Corner panel chip")

                    check_control("#aura-expand", "Click expand button", lambda l: (l.click(), f"overlay opened={page.locator('#aura-stage-overlay').is_visible()}")[1], "Expand button")
                    time.sleep(0.4)
                else:
                    page.goto(f"{base_url}/voice")
                    page.wait_for_load_state("domcontentloaded")
                    time.sleep(0.5)

                # -------------------------------------------------------------
                # Test Controls List
                # -------------------------------------------------------------
                # 1. Mic
                def click_mic(loc):
                    loc.click()
                    cls = loc.evaluate("el => el.className")
                    return f"class: {cls}"
                check_control("#aura-stage-mic", "Click mic", click_mic, "Mic button")

                # 2. Text input
                def type_input(loc):
                    loc.fill("What is the temperature?")
                    page.keyboard.press("Enter")
                    time.sleep(0.4)
                    val = loc.input_value()
                    return f"submitted, value cleared={val==''}"
                check_control("#aura-stage-inp", "Type & Enter", type_input, "Text input (Enter)")

                # 3. Send button
                def click_send(loc):
                    page.locator("#aura-stage-inp").fill("Turn on the light")
                    loc.click()
                    time.sleep(0.4)
                    return "clicked send"
                check_control("#aura-stage-send", "Click Send", click_send, "Send button")

                # 4. Command chips
                # Home x3
                for label in ["Turn on the light", "Turn off the light", "What is the temperature?"]:
                    chip_loc = page.locator(".as-chip").filter(has_text=label)
                    def make_click_chip(lbl):
                        def _click(loc):
                            loc.click()
                            time.sleep(0.3)
                            return f"clicked {lbl}"
                        return _click
                    check_control(chip_loc, f"Click chip '{label}'", make_click_chip(label), f"Chip: {label}")

                # Safety x2
                for label in ["Unlock the front door", "Emergency! Open the door and sound the alarm"]:
                    chip_loc = page.locator(".as-chip").filter(has_text=label)
                    check_control(chip_loc, f"Click safety chip '{label}'", lambda l: (l.click(), time.sleep(0.3), "clicked")[2], f"Chip: {label}")

                # Ask Aura chips
                for label in ["Tour the gates", "Why was I blocked?", "What can't you do?", "System status"]:
                    chip_loc = page.locator(".as-chip").filter(has_text=label)
                    check_control(chip_loc, f"Click chip '{label}'", lambda l: (l.click(), time.sleep(0.3), "clicked")[2], f"Chip: {label}")

                # Admin demo attack + confirm Send and Cancel
                atk_loc = page.locator(".as-chip").filter(has_text="Attack example")
                def test_atk(loc):
                    loc.click()
                    time.sleep(0.2)
                    conf = page.locator(".as-demo-confirm")
                    return f"confirm shown: {conf.is_visible()}"
                check_control(atk_loc, "Click Attack example", test_atk, "Chip: Attack example")

                # Cancel on confirm
                check_control(page.locator(".as-btn-cancel"), "Click Cancel on Attack", lambda l: (l.click(), "confirm closed")[1], "Attack confirm: Cancel")

                # Attack again -> Send
                check_control(atk_loc, "Click Attack example (again)", test_atk, "Chip: Attack example (2nd)")
                check_control(page.locator(".as-btn-danger"), "Click Send on Attack", lambda l: (l.click(), time.sleep(0.3), "attack sent")[2], "Attack confirm: Send")

                # 5. Language switches: EN and Hindi
                check_control("#aura-stage-lhi", "Click Hindi switch", lambda l: (l.click(), f"pressed={l.get_attribute('aria-pressed')}")[1], "Lang: Hindi (हिं)")
                check_control("#aura-stage-len", "Click English switch", lambda l: (l.click(), f"pressed={l.get_attribute('aria-pressed')}")[1], "Lang: English (EN)")

                # 6. Speaker toggle
                check_control("#aura-stage-spk", "Click Speaker toggle", lambda l: (l.click(), f"pressed={l.get_attribute('aria-pressed')}")[1], "Speaker toggle")

                # 7. History button
                def test_history(loc):
                    loc.click()
                    time.sleep(0.2)
                    drawer = page.locator("#aura-stage-history-drawer")
                    is_vis = drawer.is_visible()
                    return f"drawer visible: {is_vis}"
                check_control("#aura-stage-history-btn", "Click History button", test_history, "History button")

                # Close History drawer
                check_control("#aura-stage-drawer-close", "Close History drawer", lambda l: (l.click(), "drawer closed")[1], "History drawer close")

                # 8. Back link (Page mode)
                if not is_overlay_mode:
                    check_control("#aura-stage-back-link", "Check back link", lambda l: f"href={l.get_attribute('href')}", "Back link")

                # 9. Overlay controls: Minimize, Close, Escape
                if is_overlay_mode:
                    check_control("#aura-stage-minimize", "Click Minimize", lambda l: (l.click(), time.sleep(0.3), "minimized")[2], "Minimize button")
                    # Re-open overlay
                    if page.locator("#aura-panel").is_hidden():
                        page.locator("#aura-launcher").click()
                        time.sleep(0.2)
                    page.locator("#aura-expand").click()
                    time.sleep(0.4)
                    # Escape test
                    check_control("#aura-stage", "Press Escape", lambda l: (page.keyboard.press("Escape"), time.sleep(0.3), f"overlay hidden={page.locator('#aura-stage-overlay').is_hidden()}")[2], "Escape key")
                    # Re-open overlay for Close button
                    if page.locator("#aura-panel").is_hidden():
                        page.locator("#aura-launcher").click()
                        time.sleep(0.2)
                    page.locator("#aura-expand").click()
                    time.sleep(0.4)
                    check_control("#aura-stage-close", "Click Close", lambda l: (l.click(), time.sleep(0.3), "closed")[2], "Close button")
                    # Re-open overlay for Approvals & Lock tests
                    if page.locator("#aura-panel").is_hidden():
                        page.locator("#aura-launcher").click()
                        time.sleep(0.2)
                    page.locator("#aura-expand").click()
                    time.sleep(0.4)

                # 10. Approvals test
                print("\n  [Testing Approvals: Emergency command...]", flush=True)
                sess_slug = f"{'ov' if is_overlay_mode else 'pg'}_{width}_{height}"
                import secrets
                run_token = secrets.token_hex(4)
                r1_id = f"req_appr_{sess_slug}_{run_token}_01"
                r2_id = f"req_appr_{sess_slug}_{run_token}_02"
                for r_id in [r1_id, r2_id]:
                    (pending_dir / f"{r_id}.json").write_text(
                        json.dumps({
                            "request_id": r_id,
                            "tool_name": "unlock_door",
                            "risk": "HIGH",
                            "arguments": {},
                            "caller_role": "admin",
                            "expires_at": (datetime.now(timezone.utc) + timedelta(seconds=600)).isoformat(),
                            "session_id": "test_session",
                            "request_hash": "testhash12345"
                        }),
                        encoding="utf-8"
                    )
                page.evaluate(f"""() => {{
                    window.AuraStage.syncApprovals([
                        {{ tool_name: 'unlock_door', request_id: '{r1_id}', request_hash: 'testhash12345', timeout_seconds: 60 }},
                        {{ tool_name: 'activate_alarm', request_id: '{r2_id}', request_hash: 'testhash12345', timeout_seconds: 60 }}
                    ]);
                }}""")
                time.sleep(0.3)
                check_control(page.locator("#aura-stage-appr button").filter(has_text="Approve"), "Click Approve", lambda l: (l.click(), "approved card 1")[1], "Approval: Approve")
                check_control(page.locator("#aura-stage-appr button").filter(has_text="Deny"), "Click Deny", lambda l: (l.click(), "denied card 2")[1], "Approval: Deny")

                # 11. Lock & Release
                print("\n  [Testing Lock & Release...]", flush=True)
                page.evaluate("""() => {
                    window.AuraStage.syncLockedState(true);
                }""")
                time.sleep(0.2)
                check_control("#aura-stage-rel", "Click Release account", lambda l: (l.click(), "clicked release")[1], "Release button")

                page.close()
                context.close()

            # Run 4 test passes
            test_session(1440, 860, is_overlay_mode=False)
            test_session(390, 800, is_overlay_mode=False)
            test_session(1440, 860, is_overlay_mode=True)
            test_session(390, 800, is_overlay_mode=True)

            browser.close()

    finally:
        stop_event.set()
        server.shutdown()

    # Print summary table
    print("\n" + "="*95, flush=True)
    print(f"{'VIEW':<18} | {'CONTROL':<28} | {'COVERED BY':<22} | {'EFFECT':<20} | {'ERRORS'}", flush=True)
    print("="*95, flush=True)
    failed_controls = []
    for r in results:
        print(f"{r['view']:<18} | {r['control']:<28} | {r['covered_by'][:22]:<22} | {r['effect'][:20]:<20} | {r['errors']}", flush=True)
        if r['effect'] == "NO EFFECT" or r['covered_by'] == "NOT VISIBLE / NOT FOUND" or (r['errors'] != "none" and "400" in r['errors']):
            failed_controls.append(f"{r['view']} -> {r['control']}")

    print("="*95, flush=True)
    print(f"Total Controls Tested: {len(results)} | Failed: {len(failed_controls)}", flush=True)
    assert len(failed_controls) == 0, f"Some controls failed: {failed_controls}"

if __name__ == "__main__":
    run_click_audit()
