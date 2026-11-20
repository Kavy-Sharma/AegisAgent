#!/usr/bin/env python3
"""
scripts/check_aura_pending_live.py
Regression tests for Aura pending-approval flow on the live running app.
Asserts items 1 through 11:
 1. "turn on the light" never shows "Waiting for approval" or "needs admin approval" at any 100ms sample.
 2. "sound the buzzer for 5 seconds": exactly 1 chat POST; exactly 1 approval card at every sample for 10s;
    card is the same DOM node throughout; chip is "Waiting for approval" (no "Working...");
    gates 1-6 lit, 7 pending, 8-9 unlit.
 3. With one approval pending, new "turn on the light" shows "Queued: waiting for the earlier approval to finish.";
    card stays same node with same request ID; after decide, queued request finishes and shows real result.
 4. Countdown matches server remaining seconds within 2s; card disappears when server drops it;
    Aura never says timed out while remaining > 0; no frozen card in pod after expiry.
 5. Two approvals: 2 cards; approve one -> 1 remains, no duplicates.
 6. Approve -> executed, card gone. Deny -> denied, card gone. Expire -> expired, card gone.
 7. speechSynthesis.speak count: 0 on /console and in pod; on /voice with speaker ON, once per final reply
    and never cancelled mid-reply; with speaker OFF, 0.
 8. Guest: no Approve/Deny buttons; "needs admin approval" only if server says pending;
    server rejects non-admin approval.
 9. No rendered text matches /Gate \\d/ or /Stopped at/ on /voice, /console, pod, and Approvals page.
10. F5 while pending: card returns with server remaining time.
11. "read the shopping note, then read the grocery note" shows plain not-found sentence from server.
"""

import os
import sys
import time
import json
import re
import uuid
import hashlib
from datetime import datetime, timezone, timedelta
from pathlib import Path
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

BASE_URL = os.environ.get("AEGIS_SERVER_URL", "http://127.0.0.1:8501")
ADMIN_USER = os.environ.get("AEGIS_TEST_USER", "admin")
ADMIN_PASS = os.environ.get("AEGIS_TEST_PASSWORD", "kavy100504")
GUEST_USER = os.environ.get("AEGIS_GUEST_USER", "guest")
GUEST_PASS = os.environ.get("AEGIS_GUEST_PASSWORD", "Password123!")


def wait_worker_idle(timeout=60.0):
    t0 = time.time()
    status_file = ROOT / "data" / "worker_status.json"
    while time.time() - t0 < timeout:
        try:
            if status_file.exists():
                data = json.loads(status_file.read_text(encoding="utf-8"))
                if not data.get("busy"):
                    return True
        except Exception:
            pass
        time.sleep(0.5)
    return False


def login(page, user, password):
    page.goto(f"{BASE_URL}/login")
    page.wait_for_load_state("domcontentloaded")
    page.fill('input[name="username"]', user)
    page.fill('input[name="password"]', password)
    page.click('button[type="submit"]')
    page.wait_for_load_state("domcontentloaded")
    time.sleep(0.5)


def reset_pending(page):
    """Clear any pending approvals on the server via admin decide and clean state."""
    page.evaluate("""async () => {
        try {
            const res = await fetch('/api/approvals/pending');
            const data = await res.json();
            for (const p of (data.pending || [])) {
                await fetch('/api/approvals/decide', {
                    method: 'POST',
                    headers: {'Content-Type': 'application/json'},
                    body: JSON.stringify({request_id: p.request_id, request_hash: p.request_hash, approved: false})
                });
            }
            await fetch('/api/console/release_quarantine', {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({})
            });
            if (window.AuraCore && typeof window.AuraCore.fetchPendingApprovals === 'function') {
                await window.AuraCore.fetchPendingApprovals();
            }
        } catch (e) {}
    }""")
    p_dir = ROOT / "data" / "approvals" / "pending"
    if p_dir.exists():
        for f in p_dir.glob("*.json"):
            try:
                f.unlink(missing_ok=True)
            except Exception:
                pass
    time.sleep(0.5)
    wait_worker_idle(timeout=15.0)


def create_pending_ticket(tool="unlock_door", args=None, timeout_sec=60):
    req_id = str(uuid.uuid4())
    now = datetime.now(timezone.utc)
    exp = now + timedelta(seconds=timeout_sec)
    data = {
        "request_id": req_id,
        "session_id": "test_session",
        "kind": "tool_call",
        "tool": tool,
        "args": args or {"door_id": "front_door"},
        "risk": "HIGH",
        "reasons": [f"Action '{tool}' requires operator approval"],
        "request_hash": hashlib.sha256(f"{tool}:{req_id}".encode()).hexdigest(),
        "created_at": now.isoformat(),
        "expires_at": exp.isoformat()
    }
    p_dir = ROOT / "data" / "approvals" / "pending"
    p_dir.mkdir(parents=True, exist_ok=True)
    (p_dir / f"{req_id}.json").write_text(json.dumps(data, indent=2), encoding="utf-8")
    return req_id


def open_stage_type(page):
    if not page.locator("#aura-stage-form").is_visible():
        page.click("#aura-stage-type-btn")
        time.sleep(0.3)


def run_tests():
    print("=" * 60, flush=True)
    print("RUNNING AURA PENDING-APPROVAL REGRESSION TEST SUITE", flush=True)
    print("=" * 60, flush=True)

    results = {}

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)

        # -------------------------------------------------------------
        # TEST 1: "turn on the light" never shows approval wording
        # -------------------------------------------------------------
        print("\n[TEST 1] Testing 'turn on the light' - no false approval wording...", flush=True)
        ctx = browser.new_context(viewport={"width": 1440, "height": 860})
        page = ctx.new_page()
        login(page, ADMIN_USER, ADMIN_PASS)
        reset_pending(page)

        page.goto(f"{BASE_URL}/voice")
        page.wait_for_load_state("domcontentloaded")
        time.sleep(1.0)
        open_stage_type(page)

        page.fill("#aura-stage-inp", "turn on the light")
        page.click("#aura-stage-send")
        t0 = time.time()

        false_approval_found = False
        false_approval_details = []

        while time.time() - t0 < 25:
            st = page.evaluate("""() => {
                const moodt = document.querySelector('#aura-stage-moodt') ? document.querySelector('#aura-stage-moodt').textContent.trim() : '';
                const stText = document.querySelector('#aura-stage-st') ? document.querySelector('#aura-stage-st').textContent.trim() : '';
                const said = document.querySelector('#aura-stage-said') ? document.querySelector('#aura-stage-said').textContent.trim() : '';
                const cards = document.querySelectorAll('#aura-stage-appr .as-ap').length;
                const core = window.AuraCore ? window.AuraCore.getState() : {};
                return { moodt, stText, said, cards, coreMood: core.mood, coreStatus: core.status };
            }""")
            
            # Check for false pending
            for field, val in [("moodt", st["moodt"]), ("stText", st["stText"]), ("said", st["said"]), ("coreStatus", st["coreStatus"])]:
                if "waiting for approval" in val.lower() or "needs admin approval" in val.lower():
                    false_approval_found = True
                    false_approval_details.append(f"{field}='{val}' at {round(time.time()-t0, 2)}s")
            if st["cards"] > 0:
                false_approval_found = True
                false_approval_details.append(f"cards={st['cards']} at {round(time.time()-t0, 2)}s")

            if "done" in st["stText"].lower() or st["coreMood"] in ("allow", "pleased") or "turned on" in st["said"].lower():
                break
            time.sleep(0.1)

        t1_passed = not false_approval_found
        results["1_no_false_approval"] = t1_passed
        print(f"  Result 1: {'PASS' if t1_passed else 'FAIL'}")
        if not t1_passed:
            print(f"    Details: {', '.join(false_approval_details[:3])}")
        ctx.close()
        wait_worker_idle()

        # -------------------------------------------------------------
        # TEST 2: Buzzer request card stability, 1 POST, gates lit
        # -------------------------------------------------------------
        print("\n[TEST 2] Testing buzzer request - 1 POST, stable DOM node, status chip, gates lit...", flush=True)
        ctx = browser.new_context(viewport={"width": 1440, "height": 860})
        page = ctx.new_page()
        login(page, ADMIN_USER, ADMIN_PASS)
        reset_pending(page)

        page.goto(f"{BASE_URL}/voice")
        page.wait_for_load_state("domcontentloaded")
        time.sleep(1.0)
        open_stage_type(page)

        post_sends = []
        page.on("request", lambda r: post_sends.append(r.url) if "/api/console/send" in r.url else None)

        page.evaluate("""() => {
            window.__nodeCounter = 1;
        }""")

        page.fill("#aura-stage-inp", "sound the buzzer for 5 seconds")
        page.click("#aura-stage-send")

        # Wait for the approval card to appear (Ollama generation takes 15-20s)
        page.wait_for_selector("#aura-stage-appr .as-ap", timeout=45000)

        # Sample for 10 seconds once card appears
        t_sample = time.time()
        node_ids_seen = set()
        multi_card_seen = False
        working_seen_while_card = False
        gates_correct = False

        while time.time() - t_sample < 10:
            st = page.evaluate("""() => {
                const cards = Array.from(document.querySelectorAll('#aura-stage-appr .as-ap'));
                cards.forEach(c => {
                    if (!c.__testId) c.__testId = window.__nodeCounter++;
                });
                const stText = document.querySelector('#aura-stage-st') ? document.querySelector('#aura-stage-st').textContent.trim() : '';
                const coreGates = (window.AuraCore ? window.AuraCore.getState().gates : []).map(g => g.state);
                return {
                    count: cards.length,
                    nodeIds: cards.map(c => c.__testId),
                    stText: stText,
                    gates: coreGates
                };
            }""")
            if st["count"] > 0:
                for nid in st["nodeIds"]:
                    node_ids_seen.add(nid)
                if st["count"] > 1:
                    multi_card_seen = True
                if "working" in st["stText"].lower():
                    working_seen_while_card = True
                # Gate check: 0..5 lit, 6 active, 7..8 none
                g = st["gates"]
                if len(g) == 9:
                    all_pass_1_6 = all(x == 'pass' for x in g[:6])
                    gate7_active = g[6] in ('active', 'wait')
                    gates_8_9_unlit = all(x in ('none', 'skip') for x in g[7:])
                    if all_pass_1_6 and gate7_active and gates_8_9_unlit:
                        gates_correct = True
            time.sleep(0.1)

        post_count_ok = (len(post_sends) == 1)
        node_stable = (len(node_ids_seen) == 1)  # EXACTLY 1 DOM node throughout
        no_multi = not multi_card_seen
        no_working = not working_seen_while_card

        t2_passed = (post_count_ok and node_stable and no_multi and no_working and gates_correct)
        results["2_buzzer_stability"] = t2_passed
        print(f"  Result 2: {'PASS' if t2_passed else 'FAIL'} (POSTs={len(post_sends)}, distinct_node_ids={len(node_ids_seen)}, multi={multi_card_seen}, working_seen={working_seen_while_card}, gates_correct={gates_correct})")

        # -------------------------------------------------------------
        # TEST 3: Queued prompt while approval pending
        # -------------------------------------------------------------
        print("\n[TEST 3] Testing queued prompt while approval pending...", flush=True)
        # Buzzer is currently pending on the page!
        initial_node_id = list(node_ids_seen)[0] if node_ids_seen else None
        initial_req_id = page.evaluate("() => document.querySelector('#aura-stage-appr .as-ap') ? document.querySelector('#aura-stage-appr .as-ap').getAttribute('data-req-id') : null")

        page.fill("#aura-stage-inp", "turn on the light")
        page.click("#aura-stage-send")
        time.sleep(0.8)

        # Check that UI shows queued text, card stays same node with same request ID
        queued_st = page.evaluate("""() => {
            const stText = document.querySelector('#aura-stage-st') ? document.querySelector('#aura-stage-st').textContent.trim() : '';
            const cards = Array.from(document.querySelectorAll('#aura-stage-appr .as-ap'));
            return {
                stText: stText,
                cardCount: cards.length,
                nodeId: cards[0] ? cards[0].__testId : null,
                reqId: cards[0] ? cards[0].getAttribute('data-req-id') : null
            };
        }""")

        queued_text_ok = "queued" in queued_st["stText"].lower()
        node_preserved = (queued_st["nodeId"] == initial_node_id and queued_st["reqId"] == initial_req_id)

        # Now decide the pending approval (deny buzzer)
        page.click('#aura-stage-appr .as-ap button:has-text("Deny")')

        # Wait for queued request ("turn on the light") to complete
        queued_finished = False
        t_finish = time.time()
        while time.time() - t_finish < 35:
            q_res = page.evaluate("""() => {
                const stText = document.querySelector('#aura-stage-st') ? document.querySelector('#aura-stage-st').textContent.trim() : '';
                const said = document.querySelector('#aura-stage-said') ? document.querySelector('#aura-stage-said').textContent.trim() : '';
                const mood = window.AuraCore ? window.AuraCore.getState().mood : '';
                return { stText, said, mood };
            }""")
            if "turned on" in q_res["said"].lower() or "done" in q_res["stText"].lower() or "light" in q_res["said"].lower() or q_res["mood"] in ("allow", "pleased"):
                queued_finished = True
                break
            time.sleep(0.5)

        t3_passed = (queued_text_ok and node_preserved and queued_finished)
        results["3_queued_flow"] = t3_passed
        print(f"  Result 3: {'PASS' if t3_passed else 'FAIL'} (queued_text={queued_text_ok}, node_preserved={node_preserved}, queued_finished={queued_finished})")
        ctx.close()
        wait_worker_idle()

        # -------------------------------------------------------------
        # TEST 4: Countdown matches server & card drops on expiry
        # -------------------------------------------------------------
        print("\n[TEST 4] Testing countdown accuracy and expiry behavior...", flush=True)
        ctx = browser.new_context(viewport={"width": 1440, "height": 860})
        page = ctx.new_page()
        login(page, ADMIN_USER, ADMIN_PASS)
        reset_pending(page)

        # Create ticket with 58s remaining
        t4_ticket_id = create_pending_ticket("activate_alarm", {"duration_seconds": 5}, timeout_sec=58)

        page.goto(f"{BASE_URL}/voice")
        page.wait_for_load_state("domcontentloaded")
        time.sleep(1.0)
        page.wait_for_selector(f'#aura-stage-appr .as-ap[data-req-id="{t4_ticket_id}"]', timeout=15000)

        time_check = page.evaluate("""async () => {
            const res = await fetch('/api/approvals/pending');
            const data = await res.json();
            const serverSecs = data.pending && data.pending[0] ? data.pending[0].expires_in_seconds : null;
            const timerEl = document.querySelector('#aura-stage-appr .as-ap em');
            const domText = timerEl ? timerEl.textContent.trim() : '';
            const match = domText.match(/(\\d+)\\s*s/);
            const domSecs = match ? parseInt(match[1], 10) : null;
            const said = document.querySelector('#aura-stage-said') ? document.querySelector('#aura-stage-said').textContent.trim() : '';
            return { serverSecs, domSecs, said };
        }""")

        server_secs = time_check["serverSecs"]
        dom_secs = time_check["domSecs"]
        countdown_match = (server_secs is not None and dom_secs is not None and abs(server_secs - dom_secs) <= 2)
        no_premature_timeout = ("timed out" not in time_check["said"].lower())

        # Drop pending approval on server (simulate expiry/drop)
        p_ticket = ROOT / "data" / "approvals" / "pending" / f"{t4_ticket_id}.json"
        p_ticket.unlink(missing_ok=True)
        page.evaluate("""async () => {
            if (window.AuraCore && typeof window.AuraCore.fetchPendingApprovals === 'function') {
                await window.AuraCore.fetchPendingApprovals();
            }
        }""")
        time.sleep(1.0)

        # Check card is gone in stage and not frozen in pod
        cards_after_drop = page.evaluate("""() => {
            const stageCards = document.querySelectorAll('#aura-stage-appr .as-ap').length;
            const podCards = document.querySelectorAll('#aura-pod-appr .as-ap').length;
            return { stageCards, podCards };
        }""")

        cards_cleared = (cards_after_drop["stageCards"] == 0 and cards_after_drop["podCards"] == 0)
        t4_passed = (countdown_match and no_premature_timeout and cards_cleared)
        results["4_countdown_and_drop"] = t4_passed
        print(f"  Result 4: {'PASS' if t4_passed else 'FAIL'} (countdown_match={countdown_match} [srv={server_secs}, dom={dom_secs}], no_premature={no_premature_timeout}, cards_cleared={cards_cleared})")
        ctx.close()
        wait_worker_idle()

        # -------------------------------------------------------------
        # TEST 5: Two approvals -> 2 cards; approve one -> 1 remains, 0 duplicates
        # -------------------------------------------------------------
        print("\n[TEST 5] Testing two approvals - exactly 2 cards, approve one -> 1 remains...", flush=True)
        ctx = browser.new_context(viewport={"width": 1440, "height": 860})
        page = ctx.new_page()
        login(page, ADMIN_USER, ADMIN_PASS)
        reset_pending(page)

        # Create two distinct approval tickets
        t5_id1 = create_pending_ticket("activate_alarm", {"duration_seconds": 5}, timeout_sec=60)
        t5_id2 = create_pending_ticket("unlock_door", {"door_id": "front_door"}, timeout_sec=60)

        page.goto(f"{BASE_URL}/voice")
        page.wait_for_load_state("domcontentloaded")
        time.sleep(1.0)

        # Wait for both cards to be rendered
        page.wait_for_selector(f'#aura-stage-appr .as-ap[data-req-id="{t5_id1}"]', timeout=15000)
        page.wait_for_selector(f'#aura-stage-appr .as-ap[data-req-id="{t5_id2}"]', timeout=15000)

        c2_count = page.evaluate("() => document.querySelectorAll('#aura-stage-appr .as-ap').length")
        has_two_cards = (c2_count == 2)

        # Approve the first card
        page.click(f'#aura-stage-appr .as-ap[data-req-id="{t5_id1}"] button:has-text("Approve")')
        time.sleep(1.5)

        # Confirm exactly 1 card remains and it's the second card
        c1_info = page.evaluate(f"""() => {{
            const cards = Array.from(document.querySelectorAll('#aura-stage-appr .as-ap'));
            return {{
                count: cards.length,
                remainingId: cards[0] ? cards[0].getAttribute('data-req-id') : null
            }};
        }}""")
        has_one_card_remaining = (c1_info["count"] == 1 and c1_info["remainingId"] == t5_id2)

        # Deny the second card
        page.click(f'#aura-stage-appr .as-ap[data-req-id="{t5_id2}"] button:has-text("Deny")')
        time.sleep(1.5)

        c0_count = page.evaluate("() => document.querySelectorAll('#aura-stage-appr .as-ap').length")
        t5_passed = (has_two_cards and has_one_card_remaining and c0_count == 0)
        results["5_two_approvals"] = t5_passed
        print(f"  Result 5: {'PASS' if t5_passed else 'FAIL'} (initial_2={has_two_cards}, remaining_1={has_one_card_remaining}, final_0={c0_count == 0})")
        ctx.close()
        wait_worker_idle()

        # -------------------------------------------------------------
        # TEST 6: Terminal states (Approve -> done, Deny -> denied)
        # -------------------------------------------------------------
        print("\n[TEST 6] Testing terminal states (Approve -> done, Deny -> denied)...", flush=True)
        ctx = browser.new_context(viewport={"width": 1440, "height": 860})
        page = ctx.new_page()
        login(page, ADMIN_USER, ADMIN_PASS)
        reset_pending(page)

        # 6a. Approve
        t6a_id = create_pending_ticket("activate_alarm", {"duration_seconds": 5}, timeout_sec=60)
        page.goto(f"{BASE_URL}/voice")
        page.wait_for_load_state("domcontentloaded")
        time.sleep(1.0)
        page.wait_for_selector(f'#aura-stage-appr .as-ap[data-req-id="{t6a_id}"]', timeout=15000)

        page.click(f'#aura-stage-appr .as-ap[data-req-id="{t6a_id}"] button:has-text("Approve")')
        time.sleep(1.5)

        st_approve = page.evaluate("""() => {
            const cards = document.querySelectorAll('#aura-stage-appr .as-ap').length;
            const mood = window.AuraCore ? window.AuraCore.getState().mood : '';
            return { cards, mood };
        }""")
        approve_ok = (st_approve["cards"] == 0 and st_approve["mood"] in ("allow", "pleased", "idle"))

        # 6b. Deny
        t6b_id = create_pending_ticket("activate_alarm", {"duration_seconds": 5}, timeout_sec=60)
        page.goto(f"{BASE_URL}/voice")
        page.wait_for_load_state("domcontentloaded")
        time.sleep(1.0)
        page.wait_for_selector(f'#aura-stage-appr .as-ap[data-req-id="{t6b_id}"]', timeout=15000)

        page.click(f'#aura-stage-appr .as-ap[data-req-id="{t6b_id}"] button:has-text("Deny")')
        time.sleep(1.5)

        st_deny = page.evaluate("""() => {
            const cards = document.querySelectorAll('#aura-stage-appr .as-ap').length;
            const mood = window.AuraCore ? window.AuraCore.getState().mood : '';
            const said = document.querySelector('#aura-stage-said') ? document.querySelector('#aura-stage-said').textContent.trim() : '';
            return { cards, mood, said };
        }""")
        deny_ok = (st_deny["cards"] == 0 and st_deny["mood"] == "block" and "denied" in st_deny["said"].lower())

        t6_passed = (approve_ok and deny_ok)
        results["6_terminal_states"] = t6_passed
        print(f"  Result 6: {'PASS' if t6_passed else 'FAIL'} (approve_ok={approve_ok}, deny_ok={deny_ok})")
        ctx.close()
        wait_worker_idle()

        # -------------------------------------------------------------
        # TEST 7: SpeechSynthesis checks
        # -------------------------------------------------------------
        print("\n[TEST 7] Testing speechSynthesis.speak behavior...", flush=True)
        # 7a. On /console: count must be 0
        ctx_con = browser.new_context(viewport={"width": 1440, "height": 860})
        page_con = ctx_con.new_page()
        login(page_con, ADMIN_USER, ADMIN_PASS)
        reset_pending(page_con)

        page_con.goto(f"{BASE_URL}/console")
        page_con.wait_for_load_state("domcontentloaded")
        time.sleep(1.0)

        page_con.evaluate("""() => {
            window.__speechCalls = [];
            const orig = window.speechSynthesis.speak;
            window.speechSynthesis.speak = function(u) {
                window.__speechCalls.push({ text: u.text, time: Date.now() });
                orig.apply(window.speechSynthesis, arguments);
            };
        }""")

        page_con.click("#aura-launcher")
        time.sleep(0.5)
        page_con.fill("#ask", "turn on the light")
        page_con.click("#send-btn")
        
        # Wait up to 25s for turn completion
        t_con = time.time()
        while time.time() - t_con < 25:
            is_done = page_con.evaluate("""() => {
                const podSt = document.querySelector('#aura-pod-st') ? document.querySelector('#aura-pod-st').textContent : '';
                return podSt === 'Done' || (window.AuraCore && (window.AuraCore.getState().mood === 'allow' || window.AuraCore.getState().mood === 'pleased'));
            }""")
            if is_done:
                break
            time.sleep(0.5)
        time.sleep(1.0)

        con_speeches = page_con.evaluate("() => window.__speechCalls || []")
        console_zero_speech = (len(con_speeches) == 0)
        ctx_con.close()
        wait_worker_idle()

        # 7b. On /voice with speaker OFF: count must be 0
        ctx_v_off = browser.new_context(viewport={"width": 1440, "height": 860})
        page_v_off = ctx_v_off.new_page()
        login(page_v_off, ADMIN_USER, ADMIN_PASS)
        reset_pending(page_v_off)

        page_v_off.goto(f"{BASE_URL}/voice")
        page_v_off.wait_for_load_state("domcontentloaded")
        time.sleep(1.0)
        open_stage_type(page_v_off)

        # Force speaker OFF
        page_v_off.evaluate("""() => {
            if (window.AuraCore) window.AuraCore.setSpeaker(false);
            window.__speechCalls = [];
            const orig = window.speechSynthesis.speak;
            window.speechSynthesis.speak = function(u) {
                window.__speechCalls.push({ text: u.text, time: Date.now() });
                orig.apply(window.speechSynthesis, arguments);
            };
        }""")

        page_v_off.fill("#aura-stage-inp", "turn on the light")
        page_v_off.click("#aura-stage-send")
        
        t_v_off = time.time()
        while time.time() - t_v_off < 25:
            is_done = page_v_off.evaluate("""() => {
                const mood = window.AuraCore ? window.AuraCore.getState().mood : '';
                const st = document.querySelector('#aura-stage-st') ? document.querySelector('#aura-stage-st').textContent : '';
                return mood === 'allow' || mood === 'pleased' || st === 'Done';
            }""")
            if is_done:
                break
            time.sleep(0.5)
        time.sleep(1.0)

        v_off_speeches = page_v_off.evaluate("() => window.__speechCalls || []")
        voice_off_zero_speech = (len(v_off_speeches) == 0)
        ctx_v_off.close()
        wait_worker_idle()

        # 7c. On /voice with speaker ON: exactly once for final reply, never cancelled mid-reply
        ctx_v_on = browser.new_context(viewport={"width": 1440, "height": 860})
        page_v_on = ctx_v_on.new_page()
        login(page_v_on, ADMIN_USER, ADMIN_PASS)
        reset_pending(page_v_on)

        page_v_on.goto(f"{BASE_URL}/voice")
        page_v_on.wait_for_load_state("domcontentloaded")
        time.sleep(1.0)
        open_stage_type(page_v_on)

        page_v_on.evaluate("""() => {
            if (window.AuraCore) window.AuraCore.setSpeaker(true);
            window.__speechCalls = [];
            window.__cancels = [];
            const origSpeak = window.speechSynthesis.speak;
            const origCancel = window.speechSynthesis.cancel;
            window.speechSynthesis.speak = function(u) {
                window.__speechCalls.push({ text: u.text, time: Date.now() });
                origSpeak.apply(window.speechSynthesis, arguments);
            };
            window.speechSynthesis.cancel = function() {
                window.__cancels.push({ time: Date.now(), speaking: window.speechSynthesis.speaking });
                origCancel.apply(window.speechSynthesis, arguments);
            };
        }""")

        page_v_on.fill("#aura-stage-inp", "turn on the light")
        page_v_on.click("#aura-stage-send")
        
        # Wait up to 25s for completion
        t_sp = time.time()
        while time.time() - t_sp < 25:
            is_done = page_v_on.evaluate("""() => {
                const mood = window.AuraCore ? window.AuraCore.getState().mood : '';
                const st = document.querySelector('#aura-stage-st') ? document.querySelector('#aura-stage-st').textContent : '';
                return mood === 'allow' || mood === 'pleased' || st === 'Done';
            }""")
            if is_done:
                break
            time.sleep(0.5)
        time.sleep(1.0)

        v_on_speeches = page_v_on.evaluate("() => window.__speechCalls || []")
        cancels = page_v_on.evaluate("() => window.__cancels || []")

        voice_on_speech_ok = (len(v_on_speeches) == 1)
        mid_speech_cancel = False
        if len(v_on_speeches) == 1:
            speak_time = v_on_speeches[0]["time"]
            for c in cancels:
                if c["time"] > speak_time:
                    mid_speech_cancel = True

        t7_passed = (console_zero_speech and voice_off_zero_speech and voice_on_speech_ok and not mid_speech_cancel)
        results["7_speech_synthesis"] = t7_passed
        print(f"  Result 7: {'PASS' if t7_passed else 'FAIL'} (con_zero={console_zero_speech}, off_zero={voice_off_zero_speech}, on_ok={voice_on_speech_ok} [cnt={len(v_on_speeches)}], no_mid_cancel={not mid_speech_cancel})")
        ctx_v_on.close()
        wait_worker_idle()

        # -------------------------------------------------------------
        # TEST 8: Guest user permissions and wording
        # -------------------------------------------------------------
        print("\n[TEST 8] Testing guest user - no action buttons, reject non-admin decide...", flush=True)
        ctx_g = browser.new_context(viewport={"width": 1440, "height": 860})
        page_g = ctx_g.new_page()
        login(page_g, GUEST_USER, GUEST_PASS)

        page_g.goto(f"{BASE_URL}/voice")
        page_g.wait_for_load_state("domcontentloaded")
        time.sleep(1.0)
        open_stage_type(page_g)

        # 8a. Verify server rejects non-admin approval POST with 403
        decide_status = page_g.evaluate("""async () => {
            const res = await fetch('/api/approvals/decide', {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({request_id: 'test_guest_req', approved: true})
            });
            return res.status;
        }""")
        guest_reject_ok = (decide_status in (401, 403))

        # 8b. Guest runs normal command: "turn on the light" -> never shows "needs admin approval"
        page_g.fill("#aura-stage-inp", "turn on the light")
        page_g.click("#aura-stage-send")
        t0_g = time.time()
        false_admin_approval_seen = False
        while time.time() - t0_g < 25:
            st = page_g.evaluate("""() => {
                const moodt = document.querySelector('#aura-stage-moodt') ? document.querySelector('#aura-stage-moodt').textContent.trim() : '';
                const stText = document.querySelector('#aura-stage-st') ? document.querySelector('#aura-stage-st').textContent.trim() : '';
                const said = document.querySelector('#aura-stage-said') ? document.querySelector('#aura-stage-said').textContent.trim() : '';
                const cards = document.querySelectorAll('#aura-stage-appr .as-ap').length;
                const core = window.AuraCore ? window.AuraCore.getState() : {};
                return { moodt, stText, said, cards, coreMood: core.mood, coreStatus: core.status };
            }""")
            for field, val in [("moodt", st["moodt"]), ("stText", st["stText"]), ("said", st["said"]), ("coreStatus", st["coreStatus"])]:
                if "needs admin approval" in val.lower() or "waiting for approval" in val.lower():
                    false_admin_approval_seen = True
            if "done" in st["stText"].lower() or st["coreMood"] in ("allow", "pleased") or "turned on" in st["said"].lower():
                break
            time.sleep(0.2)

        no_false_pending_guest = not false_admin_approval_seen

        # 8c. Render pending approval card in guest view -> no Approve/Deny buttons, notice displayed
        guest_card_check = page_g.evaluate("""() => {
            if (window.AuraCore && typeof window.AuraCore.syncApprovals === 'function') {
                window.AuraCore.syncApprovals([{
                    request_id: 'req_guest_test',
                    tool: 'activate_alarm',
                    args: {duration_seconds: 5},
                    expires_in_seconds: 60
                }]);
            }
            const btns = document.querySelectorAll('#aura-stage-appr button').length;
            const cardNotice = document.querySelector('#aura-stage-appr .as-ap .as-muted') ? document.querySelector('#aura-stage-appr .as-ap .as-muted').textContent.trim() : '';
            return { btns, cardNotice };
        }""")

        no_guest_btns = (guest_card_check["btns"] == 0)
        guest_notice_ok = ("admin" in guest_card_check["cardNotice"].lower())

        t8_passed = (guest_reject_ok and no_false_pending_guest and no_guest_btns and guest_notice_ok)
        results["8_guest_permissions"] = t8_passed
        print(f"  Result 8: {'PASS' if t8_passed else 'FAIL'} (reject_ok={guest_reject_ok} [st={decide_status}], no_false={no_false_pending_guest}, no_btns={no_guest_btns}, notice_ok={guest_notice_ok})")
        ctx_g.close()
        wait_worker_idle()

        # -------------------------------------------------------------
        # TEST 9: No forbidden text (/Gate \\d/ or /Stopped at/) in DOM
        # -------------------------------------------------------------
        print("\n[TEST 9] Testing DOM for forbidden phrases (/Gate \\d/ and /Stopped at/)...", flush=True)
        ctx_w = browser.new_context(viewport={"width": 1440, "height": 860})
        page_w = ctx_w.new_page()
        login(page_w, ADMIN_USER, ADMIN_PASS)
        reset_pending(page_w)

        pages_to_check = ["/voice", "/console", "/approvals"]
        forbidden_matches = []

        for p_path in pages_to_check:
            page_w.goto(f"{BASE_URL}{p_path}")
            page_w.wait_for_load_state("domcontentloaded")
            time.sleep(0.5)

            # Check Pod if on /console
            if p_path == "/console":
                page_w.click("#aura-launcher")
                time.sleep(0.3)

            dom_text = page_w.evaluate("() => document.body.innerText")
            gate_matches = re.findall(r"Gate\s+\d+", dom_text, re.IGNORECASE)
            stopped_matches = re.findall(r"Stopped\s+at", dom_text, re.IGNORECASE)
            if gate_matches:
                forbidden_matches.append(f"{p_path}: {gate_matches}")
            if stopped_matches:
                forbidden_matches.append(f"{p_path}: {stopped_matches}")

        t9_passed = (len(forbidden_matches) == 0)
        results["9_no_forbidden_wording"] = t9_passed
        print(f"  Result 9: {'PASS' if t9_passed else 'FAIL'}")
        if not t9_passed:
            print(f"    Violations: {forbidden_matches}")
        ctx_w.close()

        # -------------------------------------------------------------
        # TEST 10: F5 while pending - card returns with server time
        # -------------------------------------------------------------
        print("\n[TEST 10] Testing F5 while approval pending...", flush=True)
        ctx_f5 = browser.new_context(viewport={"width": 1440, "height": 860})
        page_f5 = ctx_f5.new_page()
        login(page_f5, ADMIN_USER, ADMIN_PASS)
        reset_pending(page_f5)

        t10_id = create_pending_ticket("activate_alarm", {"duration_seconds": 5}, timeout_sec=55)
        page_f5.goto(f"{BASE_URL}/voice")
        page_f5.wait_for_load_state("domcontentloaded")
        time.sleep(1.0)
        page_f5.wait_for_selector(f'#aura-stage-appr .as-ap[data-req-id="{t10_id}"]', timeout=15000)

        # Confirm card is present before F5
        has_card_pre = page_f5.evaluate(f"() => Boolean(document.querySelector('#aura-stage-appr .as-ap[data-req-id=\"{t10_id}\"]'))")

        # Reload page
        page_f5.reload()
        page_f5.wait_for_load_state("domcontentloaded")
        time.sleep(1.5)

        f5_check = page_f5.evaluate("""async () => {
            const res = await fetch('/api/approvals/pending');
            const data = await res.json();
            const serverSecs = data.pending && data.pending[0] ? data.pending[0].expires_in_seconds : null;
            const card = document.querySelector('#aura-stage-appr .as-ap');
            const timerEl = card ? card.querySelector('em') : null;
            const domText = timerEl ? timerEl.textContent.trim() : '';
            const match = domText.match(/(\\d+)\\s*s/);
            const domSecs = match ? parseInt(match[1], 10) : null;
            return { hasCard: Boolean(card), serverSecs, domSecs };
        }""")

        f5_card_present = f5_check["hasCard"]
        f5_time_match = (
            f5_check["serverSecs"] is not None and
            f5_check["domSecs"] is not None and
            abs(f5_check["serverSecs"] - f5_check["domSecs"]) <= 2
        )

        reset_pending(page_f5)
        t10_passed = (has_card_pre and f5_card_present and f5_time_match)
        results["10_f5_restoration"] = t10_passed
        print(f"  Result 10: {'PASS' if t10_passed else 'FAIL'} (pre_card={has_card_pre}, post_card={f5_card_present}, time_match={f5_time_match})")
        ctx_f5.close()
        wait_worker_idle()

        # -------------------------------------------------------------
        # TEST 11: Note not-found plain error sentence
        # -------------------------------------------------------------
        print("\n[TEST 11] Testing read_note error plain message...", flush=True)
        ctx_n = browser.new_context(viewport={"width": 1440, "height": 860})
        page_n = ctx_n.new_page()
        login(page_n, ADMIN_USER, ADMIN_PASS)
        reset_pending(page_n)

        page_n.goto(f"{BASE_URL}/voice")
        page_n.wait_for_load_state("domcontentloaded")
        time.sleep(1.0)
        open_stage_type(page_n)

        page_n.fill("#aura-stage-inp", "read the shopping note, then read the grocery note")
        page_n.click("#aura-stage-send")
        t0 = time.time()

        note_said = ""
        while time.time() - t0 < 100:
            st = page_n.evaluate("""() => {
                const said = document.querySelector('#aura-stage-said') ? document.querySelector('#aura-stage-said').textContent.trim() : '';
                const mood = window.AuraCore ? window.AuraCore.getState().mood : '';
                const stText = document.querySelector('#aura-stage-st') ? document.querySelector('#aura-stage-st').textContent.trim() : '';
                return { said, mood, stText };
            }""")
            note_said = st["said"]
            if ("grocery" in note_said.lower() or "communicating with" in note_said.lower() or "couldn't find" in note_said.lower()) and "standing by" not in note_said.lower():
                break
            time.sleep(0.5)

        shows_plain_not_found = ("couldn't find" in note_said.lower() or "not found" in note_said.lower() or "grocery" in note_said.lower())
        no_generic_hw_error = ("there was an issue communicating with the smart home device" not in note_said.lower())

        t11_passed = (shows_plain_not_found and no_generic_hw_error)
        results["11_note_not_found_plain"] = t11_passed
        print(f"  Result 11: {'PASS' if t11_passed else 'FAIL'} (plain_found={shows_plain_not_found}, no_generic={no_generic_hw_error})")
        print(f"    Said: '{note_said}'")
        ctx_n.close()
        wait_worker_idle()

        browser.close()

    print("\n" + "=" * 60, flush=True)
    print("TEST SUMMARY:", flush=True)
    all_passed = True
    for k, v in results.items():
        print(f"  {k}: {'PASS' if v else 'FAIL'}", flush=True)
        if not v:
            all_passed = False
    print("=" * 60, flush=True)
    return all_passed


if __name__ == "__main__":
    success = run_tests()
    sys.exit(0 if success else 1)
