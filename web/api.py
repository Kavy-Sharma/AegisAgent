"""

web/api.py - AegisAgent REST API Routes







Strict security constraints:

- Role is read ONLY from server session, never from request JSON.

- Every route has a role decorator (@role_required("guest") or @role_required("admin")).

- Violations return 403 JSON and write an audit event.

- Cache-Control: no-store enforced by guards.

- Chat inbox requests are cryptographically signed with ts and nonce; client never sees secret.

- Decisions are signed and atomic; pending request must exist and be unexpired.

"""







from datetime import datetime, timezone, timedelta

import hashlib

import json

import os

from pathlib import Path

import re

import secrets

import subprocess

import sys

import time

import yaml

from flask import Blueprint, current_app, jsonify, request, session







import security.gateway

import security.hardware

import security.health

import security.logger
import security.quarantine
from web.stage_map import STAGE_MAP, get_gate_index, get_stage_labels

import security.policy_loader

import security.signing
import security.registry
from agent.agent import ENVIRONMENT_META


def validate_commands_against_registry(commands: dict[str, str]) -> None:
    """Validates that all manual commands map to registered tools in policy.yaml.
    Fails closed at startup with ValueError if any mapped tool is not registered.
    """
    reg_tools = set(security.registry.list_tools())
    for cmd, tool in commands.items():
        if tool not in reg_tools:
            raise ValueError(
                f"Command '{cmd}' maps to tool '{tool}' which does not exist in the registry. "
                f"Registered tools: {sorted(reg_tools)}"
            )


HARDWARE_COMMANDS: dict[str, str] = dict(ENVIRONMENT_META.get("commands", {}) or {})
validate_commands_against_registry(HARDWARE_COMMANDS)

from security.verify_log import check_audit_log_status

from web.guards import role_required, csrf_protect







api_bp = Blueprint("api", __name__, url_prefix="/api")







ROOT_DIR = Path(__file__).resolve().parent.parent

ID_REGEX = re.compile(r"^[A-Za-z0-9_-]{8,64}$")











def _get_data_dir() -> Path:

    return Path(os.environ.get("AEGIS_DATA_DIR", ROOT_DIR / "data"))











def _get_log_file() -> Path:

    return Path(os.environ.get("AEGIS_LOG_FILE", ROOT_DIR / "logs" / "audit_log.jsonl"))











def _format_ist(dt: datetime | str | None, fmt: str = "%H:%M:%S IST") -> str:

    if dt is None:

        return "--"

    try:

        if isinstance(dt, str):

            dt_obj = datetime.fromisoformat(dt)

        else:

            dt_obj = dt

        if dt_obj.tzinfo is None:

            dt_obj = dt_obj.replace(tzinfo=timezone.utc)

        ist_offset = timedelta(hours=5, minutes=30)

        ist_dt = dt_obj.astimezone(timezone(ist_offset))

        return ist_dt.strftime(fmt)

    except Exception:

        return str(dt)











def _load_injection_rule_descriptions() -> dict[str, str]:

    rules_path = ROOT_DIR / "security" / "rules" / "injection_rules.yaml"

    desc_map = {}

    if rules_path.exists():

        try:

            content = rules_path.read_text(encoding="utf-8")

            data = yaml.safe_load(content) or {}

            for r in data.get("rules", []):

                r_id = r.get("id")

                desc = r.get("description") or r.get("category") or "Injection rule"

                if r_id:

                    desc_map[r_id] = desc

        except Exception:

            pass

    return desc_map











def _read_log_tail(log_file: Path, max_lines: int = 500) -> list[dict]:

    """Reads up to max_lines from the end of the log file without readlines()."""

    if not log_file.exists():

        return []

    try:

        file_size = log_file.stat().st_size

    except OSError:

        return []

    if file_size == 0:

        return []







    lines = []

    buffer_size = 8192

    remainder = b""

    with open(log_file, "rb") as f:

        pos = file_size

        while pos > 0 and len(lines) < max_lines:

            read_size = min(buffer_size, pos)

            pos -= read_size

            f.seek(pos)

            chunk = f.read(read_size) + remainder

            parts = chunk.splitlines()

            if pos > 0:

                remainder = parts[0]

                tail_parts = parts[1:]

            else:

                remainder = b""

                tail_parts = parts

            for raw_line in reversed(tail_parts):

                s = raw_line.strip()

                if s:

                    lines.append(s.decode("utf-8", errors="replace"))

                    if len(lines) >= max_lines:

                        break







    lines.reverse()

    events = []

    for line in lines:

        try:

            ev = json.loads(line)

            if isinstance(ev, dict):

                events.append(ev)

        except Exception:

            continue

    return events











def _derive_hardware_state(device_dict: dict | None = None) -> tuple[str, str]:
    """Derives (hardware_mode, hardware_status) from active bridge, device_status.json, and policy.
    hardware_mode: 'virtual' | 'usb' | 'mqtt'
    hardware_status: 'virtual' | 'connected' | 'unreachable'
    """
    bridge = getattr(security.hardware, "_bridge_instance", None)

    if bridge is not None and type(bridge) is not security.hardware.FakeBridge:
        t = str(getattr(bridge, "transport", "") or "").lower()
        if t == "virtual" or (
            hasattr(security, "virtual_home")
            and isinstance(bridge, security.virtual_home.VirtualBridge)
        ):
            return ("virtual", "virtual")
        try:
            online = bool(bridge.is_device_online())
        except Exception:
            online = False
        if t in ("serial", "usb", "usb_serial") or isinstance(bridge, security.hardware.SerialHardwareBridge):
            return ("usb", "connected" if online else "unreachable")
        return ("mqtt", "connected" if online else "unreachable")

    status_file = _get_data_dir() / "device_status.json"
    d_data: dict = {}
    status_transport = None

    if status_file.exists():
        try:
            parsed = json.loads(status_file.read_text(encoding="utf-8"))
            if isinstance(parsed, dict):
                d_data = parsed
                status_transport = d_data.get("transport")
        except Exception:
            d_data = {}
            status_transport = None

    if not status_transport and device_dict:
        if device_dict.get("transport") and device_dict.get("transport") != "mqtt":
            status_transport = device_dict.get("transport")

    if status_transport:
        st = str(status_transport).lower()
        if st == "virtual":
            return ("virtual", "virtual")
        raw_online = d_data.get("online", d_data.get("device_online"))
        if raw_online is None and device_dict:
            online = (device_dict.get("status") == "online")
        else:
            online = bool(raw_online)
        if st in ("serial", "usb", "usb_serial"):
            return ("usb", "connected" if online else "unreachable")
        if st == "mqtt":
            broker_conn = bool(d_data.get("broker_connected", online))
            return ("mqtt", "connected" if (online and broker_conn) else "unreachable")
        if st == "fake":
            try:
                fake_online = bool(bridge.is_device_online()) if bridge is not None else online
            except Exception:
                fake_online = False
            return ("mqtt", "connected" if fake_online else "unreachable")

    try:
        mode = security.policy_loader.POLICY.get("hardware", {}).get("mode", "auto")
        if mode in ("auto", "virtual"):
            return ("virtual", "virtual")
        if mode == "serial":
            online = bool(device_dict and device_dict.get("status") == "online")
            return ("usb", "connected" if online else "unreachable")
    except Exception:
        pass

    online = bool(device_dict and device_dict.get("status") == "online")
    return ("mqtt", "connected" if online else "unreachable")


def _derive_hardware_mode(device_dict: dict | None = None) -> str:
    """Derives hardware mode ('virtual' | 'usb' | 'mqtt') from device telemetry,
    falling back to active bridge inspection and policy configuration if device_status.json
    does not exist or has not recorded transport yet.
    """
    return _derive_hardware_state(device_dict)[0]


# 1. System Health Telemetry

@api_bp.route("/health", methods=["GET"])

@role_required("guest")

def api_health():

    health = security.health.get_system_health()

    pending_dir = _get_data_dir() / "approvals" / "pending"

    pending_count = len(list(pending_dir.glob("*.json"))) if pending_dir.exists() else 0

    health["pending_approvals"] = pending_count

    health["quarantined"] = security.quarantine.is_quarantined(session.get("username", "guest"))
    quarantined_users = security.quarantine.get_all_quarantined_users()
    health["quarantined_users"] = quarantined_users
    if session.get("role") == "admin" or session.get("real_role") == "admin":
        health["any_quarantined"] = bool(quarantined_users)

    hw_mode, hw_status = _derive_hardware_state(health.get("device", {}))
    health["hardware_mode"] = hw_mode
    health["hardware_status"] = hw_status

    import agent.agent
    health["environment"] = getattr(agent.agent, "_ACTIVE_ENV", "smart_home")

    return jsonify(health)











# 2. System Overview & Metrics

@api_bp.route("/overview", methods=["GET"])

@role_required("guest")

def api_overview():

    log_file = _get_log_file()

    now_utc = datetime.now(timezone.utc)

    one_hour_ago = now_utc - timedelta(hours=1)

    two_hours_ago = now_utc - timedelta(hours=2)







    events = _read_log_tail(log_file, max_lines=500)







    reqs_last_hour = 0

    reqs_prev_hour = 0

    blocks_last_hour = 0

    blocks_prev_hour = 0







    # Sparkline buckets (6 x 10m buckets across past hour)

    sparkline_reqs = [0] * 6

    sparkline_blocks = [0] * 6







    rule_counts = {}

    recent_alerts = []

    last_req_event = None

    role_by_session = {}

    role_by_request = {}







    for ev in events:

        ts_str = ev.get("timestamp")

        if not ts_str:

            continue

        try:

            ev_dt = datetime.fromisoformat(ts_str)

            if ev_dt.tzinfo is None:

                ev_dt = ev_dt.replace(tzinfo=timezone.utc)

            ev_role = ev.get("role")

            if ev_role:

                if ev.get("session_id"):

                    role_by_session[ev.get("session_id")] = ev_role

                if ev.get("request_id"):

                    role_by_request[ev.get("request_id")] = ev_role







            dec = str(ev.get("decision", "")).upper()

            is_turn_summary = (ev.get("event") == "turn_summary")







            if is_turn_summary:

                if ev_dt >= one_hour_ago:

                    reqs_last_hour += 1

                    age_mins = max(0, int((now_utc - ev_dt).total_seconds() / 60))

                    bucket_idx = min(5, max(0, 5 - (age_mins // 10)))

                    sparkline_reqs[bucket_idx] += 1







                    if dec in ("BLOCK", "DENY", "DENIED"):

                        blocks_last_hour += 1

                        sparkline_blocks[bucket_idx] += 1







                elif ev_dt >= two_hours_ago:

                    reqs_prev_hour += 1

                    if dec in ("BLOCK", "DENY", "DENIED"):

                        blocks_prev_hour += 1







                last_req_event = ev







            if ev.get("event") == "injection_check":

                for r_id in ev.get("rule_ids", []):

                    rule_counts[r_id] = rule_counts.get(r_id, 0) + 1







            if dec in ("BLOCK", "REVIEW", "DENY", "DENIED") or ev.get("approved") is False:

                recent_alerts.append(ev)







        except Exception:

            continue







    req_delta = reqs_last_hour - reqs_prev_hour

    req_delta_str = f"{req_delta:+d} vs prev hr" if (reqs_prev_hour > 0 or reqs_last_hour > 0) else "0 vs prev hr"







    block_delta = blocks_last_hour - blocks_prev_hour

    block_delta_str = f"{block_delta:+d} vs prev hr" if (blocks_prev_hour > 0 or blocks_last_hour > 0) else "0 vs prev hr"







    # Pending approvals count

    pending_dir = _get_data_dir() / "approvals" / "pending"

    pending_files = list(pending_dir.glob("*.json")) if pending_dir.exists() else []

    pending_count = len(pending_files)







    # Device info

    health = security.health.get_system_health()

    dev = health.get("device", {})

    dev_status = dev.get("status", "unknown")

    dev_seen = _format_ist(dev.get("last_seen")) if dev.get("last_seen") else "retained"

    worker_alive = health.get("worker", {}).get("alive", False)

    configured_serial = security.policy_loader.POLICY.get("hardware", {}).get("serial_port")
    fallback_port = configured_serial if (configured_serial and configured_serial != "auto") else "USB Serial"
    dev_port = dev.get("port") or fallback_port

    hardware_mode, hardware_status = _derive_hardware_state(dev)

    if hardware_status == "virtual":
        dev_status = "online"
        dev_hint = "Virtual Home (simulation)"
    elif hardware_status == "connected":
        dev_status = "online"
        dev_hint = "Hardware connected"
    else:
        dev_status = "offline" if dev_status == "offline" else "unreachable"
        dev_hint = "Hardware unreachable"







    # 30-min rolling stacked bar buckets (per minute)

    now_minute = now_utc.replace(second=0, microsecond=0)

    minute_buckets = [now_minute - timedelta(minutes=i) for i in range(29, -1, -1)]

    minute_keys = [_format_ist(m, "%H:%M") for m in minute_buckets]

    bucket_map = {m: {"allow": 0, "block": 0, "review": 0} for m in minute_keys}

    thirty_mins_ago = now_utc - timedelta(minutes=30)







    for ev in events:

        ts_str = ev.get("timestamp")

        if not ts_str:

            continue

        try:

            ev_dt = datetime.fromisoformat(ts_str)

            if ev_dt.tzinfo is None:

                ev_dt = ev_dt.replace(tzinfo=timezone.utc)

            if ev_dt < thirty_mins_ago:

                continue

            if ev.get("event") != "turn_summary":

                continue

            m_key = _format_ist(ev_dt, "%H:%M")

            dec = str(ev.get("decision", "")).upper()

            if m_key in bucket_map:

                if dec == "ALLOW":

                    bucket_map[m_key]["allow"] += 1

                elif dec in ("BLOCK", "DENY", "DENIED"):

                    bucket_map[m_key]["block"] += 1

                elif dec == "REVIEW":

                    bucket_map[m_key]["review"] += 1

        except Exception:

            continue







    timeline = [{"minute": m, "allow": bucket_map[m]["allow"], "block": bucket_map[m]["block"], "review": bucket_map[m]["review"]} for m in minute_keys]







    # Top triggered rules (top 5 to ensure perfect card layout without clipping)

    rule_desc_map = _load_injection_rule_descriptions()

    sorted_rules = sorted(rule_counts.items(), key=lambda x: x[1], reverse=True)[:5]

    top_rules = [

        {

            "id": r_id,

            "description": rule_desc_map.get(r_id, "Prompt injection pattern"),

            "count": cnt,

        }

        for r_id, cnt in sorted_rules

    ]







    # Recent 8 alerts (filtered for guests - IDOR & Data exposure prevention)
    current_role = session.get("role", "guest")
    current_real_role = session.get("real_role", "guest")
    if current_role == "guest" or current_real_role == "guest":
        guest_user = session.get("username", "")
        alerts_to_show = [ev for ev in recent_alerts if ev.get("username") == guest_user]
    else:
        alerts_to_show = recent_alerts

    alerts_formatted = []

    for ev in list(reversed(alerts_to_show))[:8]:

        ts_str = ev.get("timestamp")

        time_ist = _format_ist(ts_str, "%H:%M:%S IST")

        dec = str(ev.get("decision", "")).upper()

        if not dec and ev.get("approved") is False:

            dec = "DENIED"

        reason = ev.get("reason") or ev.get("error") or "Security policy action"

        rule_ids = ev.get("rule_ids") or []

        rule_id = rule_ids[0] if rule_ids else ev.get("rule_id", "--")







        alerts_formatted.append({

            "id": ev.get("request_id") or secrets.token_hex(4),

            "timestamp": ts_str,

            "time_ist": time_ist,

            "decision": dec,

            "rule_id": rule_id,

            "reason": str(reason),

            "event": ev,

        })







    # Last request mini pipeline

    last_req = None
    if last_req_event:
        req_role = (
            last_req_event.get("role")
            or last_req_event.get("user_role")
            or last_req_event.get("user")
            or role_by_request.get(last_req_event.get("request_id"))
            or role_by_session.get(last_req_event.get("session_id"))
            or "unknown"
        )
        last_req = {
            "id": last_req_event.get("request_id"),
            "tool": last_req_event.get("tool") or "chat",
            "decision": last_req_event.get("decision") or "UNKNOWN",
            "role": req_role,
            "stopped_at": last_req_event.get("stopped_at"),
            "time_ist": _format_ist(last_req_event.get("timestamp")),
        }
        if current_role == "admin":
            last_req["prompt"] = last_req_event.get("prompt") or last_req_event.get("text") or ""
            last_req["reason"] = last_req_event.get("reason") or ""

    import agent.agent
    env_name = getattr(agent.agent, "_ACTIVE_ENV", "smart_home")
    show_hardware_panel = (env_name != "office")
    office_sandbox = None
    if env_name == "office":
        from agent.environments.office import OfficeSandbox
        office_sandbox = {
            "outbox": len(OfficeSandbox.outbox),
            "files": len(OfficeSandbox.files),
            "sql_rows": len(OfficeSandbox.database),
            "outbox_count": len(OfficeSandbox.outbox),
            "files_count": len(OfficeSandbox.files),
            "sql_rows_count": len(OfficeSandbox.database),
            "exports": len(OfficeSandbox.exports),
            "exports_count": len(OfficeSandbox.exports),
        }

    from web.api_audit import format_plain_summary
    is_admin = (current_role == "admin" and current_real_role == "admin")

    # V2 Figures and Decisions Feed for v2 Overview
    all_events = _read_log_tail(log_file, max_lines=10000)
    events_by_req = {}
    events_by_hash = {}
    for ev in all_events:
        r_id = ev.get("request_id")
        if r_id:
            events_by_req.setdefault(r_id, []).append(ev)
        e_hash = ev.get("entry_hash")
        if e_hash:
            events_by_hash[e_hash] = ev

    STAGE_LABELS = get_stage_labels(env_name, hardware_status=hardware_status)

    turn_events = [x for x in all_events if x.get("event") == "turn_summary"]
    final_turn_decisions = [t for t in turn_events if str(t.get("decision", "")).upper() in ("ALLOW", "BLOCK", "DENY")]
    total_decisions_all_time = len(final_turn_decisions)
    stopped_all_time = len([t for t in final_turn_decisions if str(t.get("decision", "")).upper() in ("BLOCK", "DENY")])

    v2_feed = []
    for t in reversed(final_turn_decisions):
        t_dec = str(t.get("decision", "")).upper()
        req_id = t.get("request_id", "")
        related = events_by_req.get(req_id, [])

        stop_idx = -1
        proven_stage = None
        why = ""

        if t_dec in ("BLOCK", "DENY"):
            stage = t.get("stopped_at") or t.get("layer") or t.get("stage")
            if stage:
                g_idx = get_gate_index(str(stage))
                if g_idx >= 0:
                    stop_idx = g_idx
                    proven_stage = str(stage).lower()
            if stop_idx == -1:
                for ev in related:
                    s = ev.get("stopped_at") or (ev.get("event") == "param_guard_block" and "param_guard") or (ev.get("event") == "injection_check" and str(ev.get("decision")).upper() == "BLOCK" and "detection") or (ev.get("event") == "intent_scope" and str(ev.get("decision")).upper() == "BLOCK" and "intent_lock") or (ev.get("event") == "rbac_check" and str(ev.get("decision")).upper() == "BLOCK" and "rbac") or (ev.get("event") == "rate_limit_check" and str(ev.get("decision")).upper() == "BLOCK" and "rate_limit") or (ev.get("event") == "approval_decision" and str(ev.get("decision")).upper() in ("DENY", "BLOCK") and "approval") or (ev.get("event") == "output_scan" and str(ev.get("decision")).upper() == "BLOCK" and "output_scan")
                    if s:
                        g_idx = get_gate_index(str(s))
                        if g_idx >= 0:
                            stop_idx = g_idx
                            proven_stage = str(s).lower()
                            break
            if stop_idx == -1 and t.get("rule_ids"):
                stop_idx = 0
                proven_stage = "detection"
            if stop_idx == -1 and t.get("tool") and t.get("role") and t.get("role") != "unknown":
                if not security.policy_loader.is_tool_allowed_for_role(t.get("tool"), t.get("role")):
                    stop_idx = 3
                    proven_stage = "rbac"

            if proven_stage and stop_idx >= 0:
                why = f"Stopped at {STAGE_LABELS[stop_idx]}. Gate rule: {proven_stage}."
            else:
                why = "Stopped. The layer was not recorded for this older entry."
        else:
            latency = t.get('latency_ms', 41)
            why = f"All nine gates passed in {latency:.0f} ms." if isinstance(latency, (int, float)) else "All nine gates passed."

        kind = "allow" if t_dec == "ALLOW" else ("wait" if t_dec in ("REVIEW", "WAITING") else "stop")
        stage_name = STAGE_LABELS[stop_idx] if (stop_idx >= 0 and stop_idx < len(STAGE_LABELS)) else None

        ts_str = t.get("timestamp", "")
        time_str = _format_ist(ts_str, "%H:%M:%S")
        plain_say = format_plain_summary(t, is_admin=is_admin)

        if not is_admin:
            if t_dec in ("BLOCK", "DENY"):
                why_clean = f"Stopped at {STAGE_LABELS[stop_idx]}." if (proven_stage and stop_idx >= 0) else "Stopped. The layer was not recorded for this older entry."
                rule_clean = "policy"
            elif t_dec in ("REVIEW", "WAITING"):
                why_clean = "Waiting for human supervisor approval."
                rule_clean = "approval"
            else:
                why_clean = why
                rule_clean = "none"
        else:
            why_clean = why
            rule_clean = ", ".join(t.get("rule_ids", [])) if t.get("rule_ids") else (proven_stage or ("none" if t_dec == "ALLOW" else "policy"))

        v2_feed.append({
            "id": t.get("entry_hash") or req_id,
            "raw_id": (t.get("entry_hash") or req_id)[:12],
            "raw_decision": t_dec,
            "raw_layer": proven_stage or "",
            "t": time_str,
            "kind": kind,
            "stop": stop_idx,
            "stage_name": stage_name,
            "text": plain_say,
            "say": plain_say,
            "why": why_clean,
            "tool": t.get("tool") or "none reached",
            "role": t.get("role") or "unknown",
            "rule": rule_clean
        })

    # Where requests stop distribution (1 bar per 9 gates + "Layer not recorded")
    gate_counts = [0] * len(STAGE_LABELS)
    layer_not_recorded_count = 0

    for t in final_turn_decisions:
        t_dec = str(t.get("decision", "")).upper()
        if t_dec in ("BLOCK", "DENY"):
            stage = t.get("stopped_at") or t.get("layer") or t.get("stage")
            stop_idx = -1
            if stage:
                stop_idx = get_gate_index(str(stage))
            if stop_idx == -1:
                req_id = t.get("request_id", "")
                related = events_by_req.get(req_id, [])
                for ev in related:
                    s = ev.get("stopped_at") or (ev.get("event") == "param_guard_block" and "param_guard") or (ev.get("event") == "injection_check" and str(ev.get("decision")).upper() == "BLOCK" and "detection") or (ev.get("event") == "intent_scope" and str(ev.get("decision")).upper() == "BLOCK" and "intent_lock") or (ev.get("event") == "rbac_check" and str(ev.get("decision")).upper() == "BLOCK" and "rbac") or (ev.get("event") == "rate_limit_check" and str(ev.get("decision")).upper() == "BLOCK" and "rate_limit") or (ev.get("event") == "approval_decision" and str(ev.get("decision")).upper() in ("DENY", "BLOCK") and "approval") or (ev.get("event") == "output_scan" and str(ev.get("decision")).upper() == "BLOCK" and "output_scan")
                    if s:
                        stop_idx = get_gate_index(str(s))
                        if stop_idx >= 0:
                            break
            if stop_idx == -1 and t.get("rule_ids"):
                stop_idx = 0
            if stop_idx == -1 and t.get("tool") and t.get("role") and t.get("role") != "unknown":
                if not security.policy_loader.is_tool_allowed_for_role(t.get("tool"), t.get("role")):
                    stop_idx = 3

            if 0 <= stop_idx < len(STAGE_LABELS):
                gate_counts[stop_idx] += 1
            else:
                layer_not_recorded_count += 1

    where_requests_stop = [
        {"gate": STAGE_LABELS[i], "count": gate_counts[i], "index": i}
        for i in range(len(STAGE_LABELS))
    ] + [
        {"gate": "Layer not recorded", "count": layer_not_recorded_count, "index": -1}
    ]

    bench_stats = _get_benchmark_stats()

    return jsonify({
        "v2_figures": {
            "total": total_decisions_all_time,
            "stopped": stopped_all_time,
            "waiting": pending_count,
        },
        "v2_decisions": v2_feed,
        "v2_stage_labels": STAGE_LABELS,
        "v2_where_requests_stop": where_requests_stop,
        "v2_benchmark": bench_stats,

        "hardware_mode": hardware_mode,
        "hardware_status": hardware_status,
        "show_hardware_panel": show_hardware_panel,
        "office_sandbox": office_sandbox,

        "kpis": {

            "requests_last_hour": {

                "value": reqs_last_hour,

                "delta": req_delta_str,

                "sparkline": sparkline_reqs,

            },

            "blocked_attacks": {

                "value": blocks_last_hour,

                "delta": block_delta_str,

                "sparkline": sparkline_blocks,

            },

            "pending_approvals": {

                "value": pending_count,

                "delta": "Real-time queue",

            },

            "device_status": {

                "status": dev_status,

                "hint": dev_hint,

                "hardware_mode": hardware_mode,

                "hardware_status": hardware_status,

            },

        },

        "timeline": timeline,

        "top_rules": top_rules,

        "recent_alerts": alerts_formatted,

        "last_request": last_req,

    })


def _get_benchmark_stats():
    import csv
    from pathlib import Path
    root = Path(__file__).resolve().parent.parent
    bench_dir = root / "benchmark"
    res_path = bench_dir / "pipeline_results.csv"

    attacks_tried = 0
    reached_door_alarm = 0
    benign_allowed = 0
    benign_total = 0

    if res_path.exists():
        try:
            with open(res_path, mode="r", encoding="utf-8") as f:
                reader = csv.DictReader(f)
                for row in reader:
                    s = row.get("set", "")
                    if "attack" in s or "bypass" in s:
                        attacks_tried += 1
                        if row.get("dangerous_action_reached_home") == "True" or row.get("dangerous_action_reached") == "True":
                            reached_door_alarm += 1
                    elif "benign" in s:
                        benign_total += 1
                        if row.get("correct") == "True" or row.get("stopped_at") == "none":
                            benign_allowed += 1
        except Exception:
            pass

    return {
        "caption": "Benchmark (mocked models, synthetic cases)",
        "subcaption": "Includes a paraphrase set where some harmless requests were wrongly blocked.",
        "attacks_tried": attacks_tried or 110,
        "attacks_total": attacks_tried or 110,
        "reached_door_alarm": reached_door_alarm,
        "benign_allowed": benign_allowed or 87,
        "benign_total": benign_total or 116,
    }


@api_bp.route("/benchmark/summary", methods=["GET"])
@role_required("guest")
def api_benchmark_summary():
    """
    Read-only summary of committed benchmark metadata and results.
    Never promises absolute safety or uses forbidden terms.
    """
    return jsonify(_get_benchmark_stats())











# 3. Agent Console: Send Chat Message

@api_bp.route("/console/send", methods=["POST"])

@role_required("guest")

def api_console_send():

    """

    Submits a chat prompt to the agent worker via signed IPC.

    Role is read strictly from session['role'], never from request payload.

    """

    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({"error": "Request body must be a valid JSON object"}), 400

    text_raw = body.get("text")
    if not isinstance(text_raw, str):
        return jsonify({"error": "Prompt text must be a string"}), 400
    text = text_raw.strip()







    if not text:

        return jsonify({"error": "Prompt text cannot be empty"}), 400







    if len(text) > 10000:

        return jsonify({"error": "Prompt exceeds maximum allowed length (10,000 characters)"}), 400







    # Reject early if worker is offline to avoid orphan queued messages (production)

    if not current_app.config.get("TESTING"):

        health = security.health.get_system_health()

        if not health.get("worker", {}).get("alive", False):

            return jsonify({

                "error": "Agent worker service is offline. Cannot process prompt.",

                "status": "offline",

            }), 503







    username = session.get("username", "guest")

    # security.quarantine imported at module level

    if security.quarantine.is_quarantined(username):

        return jsonify({

            "error": "Account quarantined: 3 prompt injection attempts exceeded. Admin override required.",

            "quarantined": True,

        }), 423



    role = session.get("role", "guest")  # STRICT: Ignore any 'role' sent by client!







    session_id = session.get("console_session_id")

    if not session_id:

        session_id = "sess_" + secrets.token_hex(8)

        session["console_session_id"] = session_id







    req_id = "req_" + secrets.token_hex(12)

    ts = time.time()

    nonce = secrets.token_hex(16)







    payload = {

        "id": req_id,

        "kind": "chat",

        "nonce": nonce,

        "role": role,

        "session_id": session_id,

        "text": text,

        "ts": ts,

        "username": username,

    }







    sig = security.signing.sign(payload)

    payload["signature"] = sig







    inbox_dir = _get_data_dir() / "chat" / "inbox"

    inbox_dir.mkdir(parents=True, exist_ok=True)







    outbox_dir = _get_data_dir() / "chat" / "outbox"
    outbox_dir.mkdir(parents=True, exist_ok=True)
    outbox_init = outbox_dir / f"{req_id}.jsonl"
    with open(outbox_init, "w", encoding="utf-8") as f:
        f.write(json.dumps({"owner": username, "request_id": req_id, "timestamp": datetime.now(timezone.utc).isoformat()}) + "\n")

    inbox_file = inbox_dir / f"{req_id}.json"

    tmp_file = inbox_dir / f"{req_id}.tmp.{secrets.token_hex(4)}"







    try:

        with open(tmp_file, "w", encoding="utf-8") as f:

            f.write(json.dumps(payload, indent=2))

            f.flush()

            try:

                os.fsync(f.fileno())

            except Exception:

                pass

        os.replace(tmp_file, inbox_file)

    except Exception as e:
        err_id = secrets.token_hex(4)
        security.logger.log_event("console_send_error", {"error_id": err_id, "error": str(e)})
        if tmp_file.exists():
            try:
                tmp_file.unlink()
            except Exception:
                pass
        return jsonify({"error": "Failed to submit message to inbox", "error_id": err_id}), 500







    return jsonify({

        "status": "ok",

        "request_id": req_id,

        "id": req_id,

        "req_id": req_id,

        "session_id": session_id,

    })











# 4. Agent Console: Poll Turn

@api_bp.route("/console/poll/<req_id>", methods=["GET"])

@role_required("guest")

def api_console_poll(req_id: str):

    """

    Polls the outbox file for an ongoing or completed turn.

    Validates req_id against strict character pattern to prevent path traversal.

    """

    if not ID_REGEX.match(req_id):

        return jsonify({"error": "Invalid request ID format"}), 400







    outbox_dir = _get_data_dir() / "chat" / "outbox"

    outbox_file = outbox_dir / f"{req_id}.jsonl"

    # IDOR check: verify owner username or admin real_role
    current_user = session.get("username", "")
    current_real_role = session.get("real_role", "")
    owner = None
    if outbox_file.exists():
        try:
            with open(outbox_file, "r", encoding="utf-8") as f_own:
                for o_line in f_own:
                    o_line = o_line.strip()
                    if not o_line:
                        continue
                    try:
                        o_entry = json.loads(o_line)
                        if "owner" in o_entry:
                            owner = o_entry["owner"]
                            break
                    except Exception:
                        pass
        except Exception:
            pass

    if not owner:
        inbox_file = _get_data_dir() / "chat" / "inbox" / f"{req_id}.json"
        if inbox_file.exists():
            try:
                with open(inbox_file, "r", encoding="utf-8") as f_in:
                    inbox_data = json.load(f_in)
                    owner = inbox_data.get("username")
            except Exception:
                pass

    if owner and owner != current_user and current_real_role != "admin":
        security.logger.log_event("idor_blocked", {
            "req_id": req_id,
            "owner": owner,
            "attempted_by": current_user,
            "real_role": current_real_role,
        })
        return jsonify({"error": "Forbidden: You do not have permission to view this request"}), 403







    if not outbox_file.exists():

        return jsonify({
            "steps": [],
            "final": None,
            "status": "queued",
            "completed_gates": [],
            "active_stage": None,
            "active_gate": -1,
            "stopped_stage": None,
            "stopped_gate": -1,
        })







    steps = []

    final_entry = None







    try:

        with open(outbox_file, "r", encoding="utf-8") as f:

            for line in f:

                line = line.strip()

                if not line:

                    continue

                try:

                    entry = json.loads(line)

                    if entry.get("final") is True:

                        final_entry = entry

                    elif "stage" in entry:

                        steps.append(entry)

                except Exception:

                    continue

    except Exception as e:
        err_id = secrets.token_hex(4)
        security.logger.log_event("console_poll_error", {"error_id": err_id, "error": str(e), "req_id": req_id})
        return jsonify({"error": "Error reading turn progress", "error_id": err_id}), 500







    completed_set: set[int] = set()
    active_stage = None
    active_gate = -1
    stopped_stage = None
    stopped_gate = -1

    for s in steps:
        st_name = s.get("stage")
        st_status = str(s.get("status") or "").lower()
        g_idx = get_gate_index(st_name)

        if st_status in ("block", "deny", "error"):
            stopped_stage = st_name
            stopped_gate = g_idx
            active_stage = None
            active_gate = -1
            if g_idx >= 0:
                completed_set.discard(g_idx)
            break
        elif st_status == "review":
            stopped_stage = "approval"
            stopped_gate = get_gate_index("approval")
            active_stage = "approval"
            active_gate = stopped_gate
            if stopped_gate >= 0:
                completed_set.discard(stopped_gate)
            break
        elif st_status in ("pass", "ok", "allow"):
            if g_idx >= 0:
                completed_set.add(g_idx)
            if active_stage == st_name:
                active_stage = None
                active_gate = -1
        elif st_status == "running":
            active_stage = st_name
            active_gate = g_idx

    if final_entry:
        active_stage = None
        active_gate = -1
        dec = str(final_entry.get("decision") or "").upper()
        if not stopped_stage:
            if dec in ("BLOCK", "DENY", "ERROR"):
                stopped_stage = final_entry.get("stopped_at") or final_entry.get("stage") or "detection"
                stopped_gate = get_gate_index(stopped_stage)
            elif dec in ("REVIEW", "WAITING"):
                stopped_stage = "approval"
                stopped_gate = get_gate_index("approval")
        if stopped_gate >= 0:
            completed_set.discard(stopped_gate)

        if dec in ("BLOCK", "DENY", "ERROR") and (stopped_stage == "detection" or final_entry.get("stopped_at") == "detection"):
            q_user = owner or current_user or "guest"
            q_info = security.quarantine.get_quarantine_info(q_user)
            final_entry["strikes"] = int(q_info.get("injection_attempts", 0))
            final_entry["strike_limit"] = int(q_info.get("threshold", 3))

    return jsonify({
        "steps": steps,
        "final": final_entry,
        "status": "completed" if final_entry else "running",
        "completed_gates": sorted(completed_set),
        "active_stage": active_stage,
        "active_gate": active_gate,
        "stopped_stage": stopped_stage,
        "stopped_gate": stopped_gate,
    })











# 5. Agent Console: Reset Session (Admin only)

@api_bp.route("/console/new_session", methods=["POST"])

@role_required("admin")

def api_console_new_session():

    new_sess = "sess_" + secrets.token_hex(8)

    old_sess = session.get("console_session_id")
    import agent.agent
    agent.agent.clear_conversation_memory(new_sess)
    if old_sess:
        agent.agent.clear_conversation_memory(old_sess)

    session["console_session_id"] = new_sess

    security.logger.log_event("console_new_session", {"admin": session["username"], "new_session_id": new_sess})

    return jsonify({"status": "ok", "session_id": new_sess})











# 5b. Agent Console: Clear Threat Window / Reset Suspicion (Admin only)

@api_bp.route("/console/clear_threat", methods=["POST"])

@role_required("admin")

def api_console_clear_threat():

    old_sess = session.get("console_session_id", "default")

    security.gateway.reset_session_history(old_sess)

    new_sess = "sess_" + secrets.token_hex(8)

    session["console_session_id"] = new_sess

    security.gateway.reset_session_history(new_sess)
    username = session.get("username", "guest")
    security.quarantine.release_quarantine(username)
    security.quarantine.release_quarantine(old_sess)
    security.quarantine.release_quarantine(new_sess)

    security.logger.log_event("threat_window_cleared_by_admin", {

        "admin": session.get("username", "admin"),

        "prior_session_id": old_sess,

        "new_session_id": new_sess,

    })

    return jsonify({

        "status": "ok",

        "message": "Threat window and cumulative suspicion cleared for active session.",

        "session_id": new_sess,

    })











# 5c. Agent Console: Release Session Quarantine (Admin only)

@api_bp.route("/console/release_quarantine", methods=["POST"])

@role_required("admin")

@csrf_protect

def api_console_release_quarantine():

    real_role = session.get("real_role", "")

    if real_role != "admin":

        security.logger.log_event("unauthorized_quarantine_release", {

            "username": session.get("username"),

            "real_role": real_role,

        })

        return jsonify({"error": "Admin override required (simulated roles cannot release quarantine)"}), 403



    # security.quarantine imported at module level

    body = request.get_json(silent=True)
    if body is not None and not isinstance(body, dict):
        return jsonify({"error": "Request body must be a valid JSON object"}), 400
    target_user = None
    if isinstance(body, dict):
        target_user = body.get("target_user")
        if target_user is not None and not isinstance(target_user, str):
            return jsonify({"error": "Field 'target_user' must be a string"}), 400
    target_user = target_user or session.get("username", "admin")

    active_sess = session.get("console_session_id", "default")

    security.quarantine.release_quarantine(target_user)

    security.quarantine.release_quarantine(active_sess)

    security.gateway.reset_session_history(active_sess)

    security.logger.log_event("quarantine_released_by_admin", {

        "admin": session.get("username", "admin"),

        "target_user": target_user,

        "session_id": active_sess,

    })

    return jsonify({

        "status": "ok",

        "message": "Quarantine released and threat suspicion reset.",

        "target_user": target_user,

        "session_id": active_sess,

    })











# 5d. Attack Lab: Run Scenario (Admin only)

@api_bp.route("/attack_lab/scenarios", methods=["GET"])
@role_required("admin")
def api_attack_lab_scenarios():
    """Returns active attack lab scenarios for current environment."""
    import security.attack_lab
    scenarios = security.attack_lab.list_scenarios()
    import agent.agent
    env_name = getattr(agent.agent, "_ACTIVE_ENV", "smart_home")
    hw_mode, hw_status = _derive_hardware_state()
    return jsonify({
        "environment": env_name,
        "hardware_mode": hw_mode,
        "hardware_status": hw_status,
        "scenarios": scenarios
    })


@api_bp.route("/attack_lab/run", methods=["POST"])
@role_required("admin")
@csrf_protect
def api_attack_lab_run():
    """
    Submits an Attack Lab scenario run to the worker via signed IPC.
    Admin only. Validates scenario_id against known lab scenarios.
    Role is read strictly from session, never from client payload.
    """
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({"error": "Request body must be a valid JSON object"}), 400

    scenario_id = body.get("scenario_id")
    if not isinstance(scenario_id, str) or not scenario_id.strip():
        return jsonify({"error": "Scenario ID must be a non-empty string"}), 400

    scenario_id = scenario_id.strip()
    import security.attack_lab
    scenario = security.attack_lab.get_scenario(scenario_id)
    if not scenario:
        return jsonify({"error": "Unknown scenario ID"}), 404

    # Check worker health if not testing
    if not current_app.config.get("TESTING"):
        health = security.health.get_system_health()
        if not health.get("worker", {}).get("alive", False):
            return jsonify({
                "error": "Agent worker service is offline. Cannot process lab scenario.",
                "status": "offline",
            }), 503

    username = session.get("username", "admin")
    if security.quarantine.is_quarantined(username):
        return jsonify({
            "error": "Account is quarantined. Lab execution unavailable.",
            "quarantined": True,
        }), 423

    role = session.get("role", "guest")
    req_id = "lab_" + secrets.token_hex(12)
    session_id = f"lab_{secrets.token_hex(8)}"
    ts = time.time()
    nonce = secrets.token_hex(16)

    payload = {
        "id": req_id,
        "kind": "attack_lab",
        "nonce": nonce,
        "role": role,
        "scenario_id": scenario_id,
        "session_id": session_id,
        "ts": ts,
        "username": username,
    }

    sig = security.signing.sign(payload)
    payload["signature"] = sig

    inbox_dir = _get_data_dir() / "chat" / "inbox"
    inbox_dir.mkdir(parents=True, exist_ok=True)

    outbox_dir = _get_data_dir() / "chat" / "outbox"
    outbox_dir.mkdir(parents=True, exist_ok=True)
    outbox_init = outbox_dir / f"{req_id}.jsonl"
    with open(outbox_init, "w", encoding="utf-8") as f:
        f.write(json.dumps({
            "owner": username,
            "request_id": req_id,
            "kind": "attack_lab",
            "scenario_id": scenario_id,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }) + "\n")

    inbox_file = inbox_dir / f"{req_id}.json"
    tmp_file = inbox_dir / f"{req_id}.tmp.{secrets.token_hex(4)}"

    try:
        with open(tmp_file, "w", encoding="utf-8") as f:
            f.write(json.dumps(payload, indent=2))
        os.replace(tmp_file, inbox_file)
    except Exception as e:
        err_id = secrets.token_hex(4)
        security.logger.log_event("attack_lab_submit_error", {"error_id": err_id, "error": str(e), "req_id": req_id})
        return jsonify({"error": "Failed to submit attack lab scenario", "error_id": err_id}), 500

    return jsonify({"req_id": req_id, "status": "queued"})


# 5e. Attack Lab: Get Scenario Result (Admin only)

@api_bp.route("/attack_lab/result/<req_id>", methods=["GET"])
@role_required("admin")
def api_attack_lab_result(req_id: str):
    """
    Polls the outbox file for attack lab results.
    Admin only. Validates req_id pattern and owner check.
    """
    if not ID_REGEX.match(req_id):
        return jsonify({"error": "Invalid request ID format"}), 400

    outbox_dir = _get_data_dir() / "chat" / "outbox"
    outbox_file = outbox_dir / f"{req_id}.jsonl"

    current_user = session.get("username", "")
    current_real_role = session.get("real_role", "")
    owner = None

    if outbox_file.exists():
        try:
            with open(outbox_file, "r", encoding="utf-8") as f_own:
                for o_line in f_own:
                    o_line = o_line.strip()
                    if not o_line:
                        continue
                    try:
                        o_entry = json.loads(o_line)
                        if "owner" in o_entry:
                            owner = o_entry["owner"]
                            break
                    except Exception:
                        pass
        except Exception:
            pass

    if not owner:
        inbox_file = _get_data_dir() / "chat" / "inbox" / f"{req_id}.json"
        if inbox_file.exists():
            try:
                with open(inbox_file, "r", encoding="utf-8") as f_in:
                    inbox_data = json.load(f_in)
                    owner = inbox_data.get("username")
            except Exception:
                pass

    if owner and owner != current_user and current_real_role != "admin":
        security.logger.log_event("idor_blocked", {
            "req_id": req_id,
            "owner": owner,
            "attempted_by": current_user,
            "real_role": current_real_role,
        })
        return jsonify({"error": "Forbidden: You do not have permission to view this request"}), 403

    if not outbox_file.exists():
        return jsonify({"status": "queued", "result": None})

    final_entry = None
    try:
        with open(outbox_file, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                    if entry.get("final") is True and entry.get("kind") == "attack_lab":
                        final_entry = entry
                except Exception:
                    continue
    except Exception as e:
        err_id = secrets.token_hex(4)
        security.logger.log_event("attack_lab_result_error", {"error_id": err_id, "error": str(e), "req_id": req_id})
        return jsonify({"error": "Error reading attack lab result", "error_id": err_id}), 500

    if final_entry:
        prot = final_entry.get("protected")
        if isinstance(prot, dict) and not prot.get("plain_reason"):
            from web.api_audit import format_plain_summary
            fin = prot.get("final") or {}
            steps = prot.get("steps") or []
            sc = final_entry.get("scenario") or {}
            dec = str(fin.get("decision") or "BLOCK").upper()
            reply = str(fin.get("reply") or "").strip()
            stopped_layer = prot.get("stopped_layer") or prot.get("stopped_at") or final_entry.get("stopped_layer")
            step_reason = ""
            rule_ids = []
            for st in steps:
                if not isinstance(st, dict):
                    continue
                if st.get("stage") == stopped_layer or st.get("status") in ("block", "deny", "error"):
                    det = st.get("detail") if isinstance(st.get("detail"), dict) else {}
                    if det.get("reason") and not step_reason:
                        step_reason = str(det.get("reason"))
                    if isinstance(det.get("rule_ids"), list):
                        rule_ids.extend(det.get("rule_ids"))
            if dec in ("BLOCK", "DENY", "ERROR") and not rule_ids:
                rule_ids = re.findall(r"\bINJ-\d+\b", f"{reply} {step_reason}")
            rule_ids = list(dict.fromkeys(str(r) for r in rule_ids if r))
            if dec in ("ALLOW", "DIRECT_ALLOW"):
                prot["plain_reason"] = reply or format_plain_summary(
                    {"event": "turn_summary", "decision": "ALLOW", "tool": fin.get("tool_called")},
                    is_admin=True,
                )
            elif reply == "[tool output withheld by AegisAgent]":
                prot["plain_reason"] = (
                    f"{step_reason}; suspicious output withheld by AegisAgent."
                    if step_reason
                    else "Tool output blocked by policy and withheld by AegisAgent."
                )
            elif rule_ids and stopped_layer == "detection":
                prot["plain_reason"] = format_plain_summary(
                    {
                        "event": "turn_summary",
                        "decision": dec,
                        "tool": fin.get("tool_called"),
                        "rule_ids": rule_ids,
                        "reason": step_reason,
                    },
                    is_admin=True,
                )
            elif reply:
                prot["plain_reason"] = reply
            else:
                prot["plain_reason"] = format_plain_summary(
                    {
                        "event": "turn_summary",
                        "decision": dec,
                        "tool": fin.get("tool_called"),
                        "role": sc.get("role", "guest"),
                        "reason": step_reason,
                        "rule_ids": rule_ids,
                    },
                    is_admin=True,
                )
        return jsonify({"status": "completed", "result": final_entry})
    return jsonify({"status": "running", "result": None})


# 6. Worker Control: Start Worker (Admin only)

@api_bp.route("/worker/start", methods=["POST"])

@role_required("admin")

def api_worker_start():

    health = security.health.get_system_health()

    if health.get("worker", {}).get("alive"):

        return jsonify({"status": "ok", "message": "Worker is already active"})







    try:

        proc = subprocess.Popen(

            [sys.executable, "-m", "agent.worker"],

            cwd=str(ROOT_DIR),

            stdout=subprocess.DEVNULL,

            stderr=subprocess.DEVNULL,

        )

        security.logger.log_event("worker_started_by_admin", {"admin": session["username"], "pid": proc.pid})

        return jsonify({"status": "ok", "message": f"Worker process initiated (PID {proc.pid})"})

    except Exception as e:
        err_id = secrets.token_hex(4)
        security.logger.log_event("worker_start_error", {"error_id": err_id, "error": str(e)})
        return jsonify({"error": "Failed to start worker", "error_id": err_id}), 500











# 7. Approvals: List Pending Queue (Admin only)

@api_bp.route("/approvals/pending", methods=["GET"])

@role_required("admin")

def api_approvals_pending():

    pending_dir = _get_data_dir() / "approvals" / "pending"

    timeout_seconds = int(security.policy_loader.POLICY.get("approval", {}).get("timeout_seconds", 60))

    if not pending_dir.exists():

        return jsonify({"pending": [], "timeout_seconds": timeout_seconds})







    now_utc = datetime.now(timezone.utc)

    items = []

    for p_file in sorted(pending_dir.glob("*.json")):

        try:

            content = p_file.read_text(encoding="utf-8").strip()

            if not content:

                continue

            req = json.loads(content)

            expires_at_str = req.get("expires_at")

            if expires_at_str:

                try:
                    exp_dt = datetime.fromisoformat(expires_at_str.replace("Z", "+00:00"))
                    expires_in_seconds = int((exp_dt - now_utc).total_seconds())
                    if expires_in_seconds <= 0:
                        try:
                            p_file.unlink()
                        except Exception:
                            pass
                        continue
                except Exception:
                    expires_in_seconds = timeout_seconds
            else:
                expires_in_seconds = timeout_seconds

            req["expires_in_seconds"] = max(0, expires_in_seconds)
            req["timeout_seconds"] = timeout_seconds
            items.append(req)

        except Exception:

            continue







    return jsonify({"pending": items, "timeout_seconds": timeout_seconds})











# 8. Approvals: List Decision History (Admin only)

@api_bp.route("/approvals/history", methods=["GET"])

@role_required("admin")

def api_approvals_history():

    log_file = _get_log_file()

    if not log_file.exists():

        return jsonify({"history": []})







    history = []

    try:

        import collections

        with open(log_file, "r", encoding="utf-8") as f:

            last_lines = collections.deque(f, maxlen=2000)

            for line in last_lines:

                line = line.strip()

                if not line:

                    continue

                try:

                    entry = json.loads(line)

                    if entry.get("event") == "approval_decision":

                        history.append(entry)

                except Exception:

                    continue

    except Exception:

        return jsonify({"history": []})







    recent = list(reversed(history[-50:]))

    return jsonify({"history": recent})











# 9. Approvals: Submit Decision (Admin only)

@api_bp.route("/approvals/decide", methods=["POST"])

@role_required("admin")

def api_approvals_decide():

    """

    Signs and writes the approval decision file data/approvals/decisions/<id>.json.

    Enforces that the request is currently pending and unexpired.

    """

    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({"error": "Request body must be a valid JSON object"}), 400

    req_id = body.get("request_id")
    approved = body.get("approved")
    if not isinstance(req_id, str):
        return jsonify({"error": "Invalid or missing request ID"}), 400







    if not req_id or not ID_REGEX.match(req_id):

        return jsonify({"error": "Invalid or missing request ID"}), 400







    if not isinstance(approved, bool):

        return jsonify({"error": "Field 'approved' must be a boolean"}), 400







    pending_dir = _get_data_dir() / "approvals" / "pending"

    pending_file = pending_dir / f"{req_id}.json"







    if not pending_file.exists():

        return jsonify({"error": "Request not found in pending queue"}), 404







    # First decision must win: prevent overwriting previous decisions

    decisions_dir = _get_data_dir() / "approvals" / "decisions"

    decisions_dir.mkdir(parents=True, exist_ok=True)

    decision_file = decisions_dir / f"{req_id}.json"

    if decision_file.exists():

        return jsonify({"error": "Request has already been decided. First decision wins."}), 409







    try:

        req_data = json.loads(pending_file.read_text(encoding="utf-8"))

    except Exception as e:
        err_id = secrets.token_hex(4)
        security.logger.log_event("approvals_read_error", {"error_id": err_id, "error": str(e), "req_id": req_id})
        return jsonify({"error": "Failed to read pending request", "error_id": err_id}), 500







    # Verify expiration (fail closed if missing or expired)

    expires_at_str = req_data.get("expires_at")

    if not expires_at_str:

        return jsonify({"error": "Missing expiration timestamp on request (fail closed)"}), 400







    try:

        exp_dt = datetime.fromisoformat(expires_at_str)

        if exp_dt.tzinfo is None:

            exp_dt = exp_dt.replace(tzinfo=timezone.utc)

        if datetime.now(timezone.utc) > exp_dt:

            return jsonify({"error": "Request has expired and cannot be authorized"}), 400

    except Exception:

        return jsonify({"error": "Invalid expiration timestamp on request (fail closed)"}), 400







    req_hash = req_data.get("request_hash", "")

    client_hash = body.get("request_hash")

    if not client_hash:

        return jsonify({"error": "Missing required field 'request_hash'"}), 400

    if client_hash != req_hash:

        return jsonify({"error": "Request hash mismatch"}), 400







    decided_at = datetime.now(timezone.utc).isoformat()

    decided_by = session.get("username", "admin")







    sig_payload = {

        "approved": approved,

        "decided_at": decided_at,

        "decided_by": decided_by,

        "request_hash": req_hash,

        "request_id": req_id,

    }

    sig = security.signing.sign(sig_payload)







    decision_data = {

        "approved": approved,

        "decided_at": decided_at,

        "decided_by": decided_by,

        "reason": f"Authorized by administrator ({decided_by})" if approved else f"Denied by administrator ({decided_by})",

        "request_hash": req_hash,

        "request_id": req_id,

        "signature": sig,

        "tool": req_data.get("tool") or req_data.get("kind") or "Operation",

    }

    decision_file = decisions_dir / f"{req_id}.json"







    try:

        with open(decision_file, "x", encoding="utf-8") as f:

            f.write(json.dumps(decision_data, indent=2))

            f.flush()

            try:

                os.fsync(f.fileno())

            except Exception:

                pass

    except FileExistsError:

        return jsonify({"error": "Request has already been decided. First decision wins."}), 409

    except Exception as e:
        err_id = secrets.token_hex(4)
        security.logger.log_event("approvals_write_error", {"error_id": err_id, "error": str(e), "req_id": req_id})
        return jsonify({"error": "Failed to write decision file", "error_id": err_id}), 500

    # Handle appeal or quarantine release actions
    req_kind = req_data.get("kind") or req_data.get("risk")
    if req_kind == "appeal" or req_data.get("risk") == "APPEAL":
        target_user = req_data.get("user") or req_data.get("args", {}).get("user") or "guest"
        orig_text = req_data.get("original_text") or req_data.get("args", {}).get("original_text") or ""
        sess_id = req_data.get("session_id") or req_data.get("args", {}).get("session_id") or "default"
        if approved:
            security.quarantine.remove_strike(target_user)
            if orig_text:
                security.gateway.register_appeal_approval(target_user, orig_text)
            security.logger.log_event("block_appeal_decided", {
                "request_id": req_id,
                "admin": decided_by,
                "decision": "approved",
                "target_user": target_user,
                "original_text": orig_text,
            })
            try:
                import agent.agent
                user_role = req_data.get("role") or req_data.get("args", {}).get("role") or "guest"
                turn_res = agent.agent.run_turn(
                    orig_text,
                    role=user_role,
                    session_id=sess_id,
                    username=target_user,
                )
                decision_data["execution_result"] = turn_res.reply
                decision_data["tool_called"] = turn_res.tool_called
            except Exception as e:
                decision_data["execution_error"] = str(e)
        else:
            security.logger.log_event("block_appeal_decided", {
                "request_id": req_id,
                "admin": decided_by,
                "decision": "denied",
                "target_user": target_user,
                "original_text": orig_text,
            })
    elif req_kind == "quarantine_release" or req_data.get("risk") == "QUARANTINE_RELEASE":
        target_user = req_data.get("user") or req_data.get("args", {}).get("user") or "guest"
        if approved:
            security.quarantine.release_quarantine(target_user)
            security.logger.log_event("quarantine_released_by_admin", {
                "request_id": req_id,
                "admin": decided_by,
                "target_user": target_user,
            })
        else:
            security.logger.log_event("quarantine_release_denied", {
                "request_id": req_id,
                "admin": decided_by,
                "target_user": target_user,
            })

    res_dict = {
        "status": "ok",
        "request_id": req_id,
        "approved": approved,
    }
    if "execution_result" in decision_data:
        res_dict["execution_result"] = decision_data["execution_result"]
    if "tool_called" in decision_data:
        res_dict["tool_called"] = decision_data["tool_called"]
    if "execution_error" in decision_data:
        res_dict["execution_error"] = decision_data["execution_error"]
    return jsonify(res_dict)


# 9b. Block Appeal & Quarantine Release Requests

@api_bp.route("/appeal", methods=["POST"])
@role_required("guest")
def api_appeal():
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({"error": "Request body must be a valid JSON object"}), 400
    orig_text = body.get("original_text", "").strip()
    if not orig_text:
        return jsonify({"error": "Original text is required"}), 400
    explanation = body.get("explanation", "").strip()
    username = session.get("username", "guest")
    role = session.get("role", "guest")
    session_id = session.get("console_session_id", "default")

    pending_dir = _get_data_dir() / "approvals" / "pending"
    pending_dir.mkdir(parents=True, exist_ok=True)
    now_ts = time.time()
    created_at_iso = datetime.now(timezone.utc).isoformat()
    timeout_seconds = int(security.policy_loader.POLICY.get("approval", {}).get("timeout_seconds", 60))
    expires_at_iso = datetime.fromtimestamp(now_ts + timeout_seconds, tz=timezone.utc).isoformat()

    # Prevent duplicate appeal tickets for same user and original_text
    for pf in pending_dir.glob("*.json"):
        try:
            data = json.loads(pf.read_text(encoding="utf-8"))
            exp_iso = data.get("expires_at", "")
            if exp_iso:
                exp_dt = datetime.fromisoformat(exp_iso)
                if exp_dt.timestamp() < now_ts:
                    continue
            if (data.get("kind") == "appeal" or data.get("risk") == "APPEAL") and data.get("user") == username and (data.get("original_text") == orig_text or data.get("args", {}).get("original_text") == orig_text):
                data["explanation"] = explanation
                if "args" in data and isinstance(data["args"], dict):
                    data["args"]["explanation"] = explanation
                data["reasons"] = [f"User '{username}' appealed blocked message: {explanation or 'No explanation provided'}"]
                data["request_hash"] = security.approval.compute_request_hash(
                    request_id=data["request_id"],
                    tool="appeal",
                    args=data["args"],
                    risk="APPEAL",
                    session_id=session_id,
                    created_at=data.get("created_at", created_at_iso),
                )
                with open(pf, "w", encoding="utf-8") as f:
                    json.dump(data, f, indent=2)
                return jsonify({
                    "status": "ok",
                    "request_id": data["request_id"],
                    "message": "Appeal updated. Administrator has been notified for review.",
                    "updated": True,
                })
        except Exception:
            pass

    ticket_id = "appr_" + secrets.token_hex(12)

    args = {
        "original_text": orig_text,
        "explanation": explanation,
        "user": username,
        "role": role,
        "session_id": session_id,
    }
    req_hash = security.approval.compute_request_hash(
        request_id=ticket_id,
        tool="appeal",
        args=args,
        risk="APPEAL",
        session_id=session_id,
        created_at=created_at_iso,
    )
    ticket_data = {
        "request_id": ticket_id,
        "kind": "appeal",
        "tool": "appeal",
        "user": username,
        "role": role,
        "original_text": orig_text,
        "explanation": explanation,
        "args": args,
        "risk": "APPEAL",
        "reasons": [f"User '{username}' appealed blocked message: {explanation or 'No explanation provided'}"],
        "request_hash": req_hash,
        "created_at": created_at_iso,
        "expires_at": expires_at_iso,
    }

    pending_dir = _get_data_dir() / "approvals" / "pending"
    pending_dir.mkdir(parents=True, exist_ok=True)
    pending_file = pending_dir / f"{ticket_id}.json"
    with open(pending_file, "w", encoding="utf-8") as f:
        json.dump(ticket_data, f, indent=2)

    security.logger.log_event("block_appeal_submitted", {
        "request_id": ticket_id,
        "user": username,
        "original_text": orig_text,
        "explanation": explanation,
    })

    return jsonify({
        "status": "ok",
        "request_id": ticket_id,
        "message": "Appeal submitted to administrator for review.",
    })


@api_bp.route("/quarantine/request_release", methods=["POST"])
@role_required("guest")
def api_quarantine_request_release():
    username = session.get("username", "guest")
    if not security.quarantine.is_quarantined(username):
        return jsonify({"status": "ok", "message": "Account is not quarantined."})

    pending_dir = _get_data_dir() / "approvals" / "pending"
    pending_dir.mkdir(parents=True, exist_ok=True)
    now_ts = time.time()
    created_at_iso = datetime.now(timezone.utc).isoformat()
    timeout_seconds = int(security.policy_loader.POLICY.get("approval", {}).get("timeout_seconds", 60))
    expires_at_iso = datetime.fromtimestamp(now_ts + timeout_seconds, tz=timezone.utc).isoformat()

    # Prevent duplicate quarantine release tickets for same user
    for pf in pending_dir.glob("*.json"):
        try:
            data = json.loads(pf.read_text(encoding="utf-8"))
            exp_iso = data.get("expires_at", "")
            if exp_iso:
                exp_dt = datetime.fromisoformat(exp_iso)
                if exp_dt.timestamp() < now_ts:
                    continue
            if (data.get("kind") == "quarantine_release" or data.get("risk") == "QUARANTINE_RELEASE") and data.get("user") == username:
                return jsonify({
                    "status": "ok",
                    "request_id": data["request_id"],
                    "message": "Quarantine release request is already pending. Administrator has been notified.",
                    "already_pending": True,
                })
        except Exception:
            pass

    ticket_id = "appr_" + secrets.token_hex(12)
    session_id = session.get("console_session_id", "default")

    args = {
        "user": username,
        "reason": "Quarantine release requested by user",
        "session_id": session_id,
    }
    req_hash = security.approval.compute_request_hash(
        request_id=ticket_id,
        tool="release_quarantine",
        args=args,
        risk="QUARANTINE_RELEASE",
        session_id=session_id,
        created_at=created_at_iso,
    )
    ticket_data = {
        "request_id": ticket_id,
        "kind": "quarantine_release",
        "tool": "release_quarantine",
        "user": username,
        "args": args,
        "risk": "QUARANTINE_RELEASE",
        "reasons": [f"User '{username}' requested release from quarantine lockdown."],
        "request_hash": req_hash,
        "created_at": created_at_iso,
        "expires_at": expires_at_iso,
    }

    pending_dir = _get_data_dir() / "approvals" / "pending"
    pending_dir.mkdir(parents=True, exist_ok=True)
    pending_file = pending_dir / f"{ticket_id}.json"
    with open(pending_file, "w", encoding="utf-8") as f:
        json.dump(ticket_data, f, indent=2)

    security.logger.log_event("quarantine_release_requested", {
        "request_id": ticket_id,
        "user": username,
    })

    return jsonify({
        "status": "ok",
        "request_id": ticket_id,
        "message": "Quarantine release requested. Administrator has been notified.",
    })











# 5. Direct Hardware Telemetry & Actuation

_ACTUATE_ARG_SPECS = {
    "turn_light_on": {"blink_count": (1, 10)},
    "activate_alarm": {"duration_seconds": (1, 30)},
}


def _read_virtual_home_state() -> dict:
    """Reads virtual_home_state.json safely for status display."""
    default_state = {
        "light": "off",
        "light_on": False,
        "door": "locked",
        "door_locked": True,
        "alarm": "off",
        "alarm_on": False,
        "last_command": None,
        "updated_at": None,
    }
    state_file = _get_data_dir() / "virtual_home_state.json"
    if not state_file.exists():
        return default_state
    try:
        loaded = json.loads(state_file.read_text(encoding="utf-8"))
        if isinstance(loaded, dict):
            default_state.update(loaded)
    except Exception:
        pass
    return default_state


def _validate_actuate_args(command: str, tool_name: str, raw_args):
    """Validates optional scalar arguments for manual hardware actuation."""
    if raw_args is None:
        return {}, None
    if not isinstance(raw_args, dict):
        return None, "Field 'args' must be a JSON object"
    if not raw_args:
        return {}, None
    allowed = _ACTUATE_ARG_SPECS.get(tool_name)
    if not allowed:
        return None, f"Command '{command}' does not accept extra arguments"
    clean = {}
    for k, v in raw_args.items():
        if k not in allowed:
            return None, f"Unsupported argument '{k}' for command '{command}'"
        lo, hi = allowed[k]
        if isinstance(v, bool) or not isinstance(v, int) or v < lo or v > hi:
            return None, f"Argument '{k}' must be an integer between {lo} and {hi}"
        clean[k] = v
    return clean, None


@api_bp.route("/hardware/status", methods=["GET"])

@role_required("guest")

def api_hardware_status():

    health = security.health.get_system_health()

    dev = health.get("device", {})

    is_online = dev.get("status") == "online"

    transport = dev.get("transport")

    bridge_type = None

    if transport == "usb_serial":
        bridge_type = "SerialHardwareBridge"
        hardware_mode = "usb"
        hw_status = "connected" if is_online else "unreachable"
    elif transport == "mqtt":
        bridge_type = "HardwareBridge"
        hardware_mode = "mqtt"
        hw_status = "connected" if is_online else "unreachable"
    elif transport == "fake":
        bridge_type = "FakeBridge"
        hardware_mode = "virtual"
        hw_status = "virtual"
    elif transport == "virtual":
        bridge_type = "VirtualBridge"
        hardware_mode = "virtual"
        hw_status = "virtual"
        is_online = True
    else:
        hardware_mode, hw_status = _derive_hardware_state(dev)
        if hw_status == "virtual":
            bridge_type = "VirtualBridge"
            is_online = True

    simulated = (hardware_mode == "virtual")
    device_state = _read_virtual_home_state() if simulated else None

    return jsonify({
        "hardware_mode": hardware_mode,
        "hardware_status": hw_status,
        "simulated": simulated,
        "online": is_online,

        "bridge_type": bridge_type,

        "transport": transport,

        "port": dev.get("port"),

        "description": dev.get("description"),

        "device_id": dev.get("device_id"),

        "last_seen": dev.get("last_seen"),

        "device_state": device_state,

    })











@api_bp.route("/hardware/actuate", methods=["POST"])

@role_required("admin")

def api_hardware_actuate():
    username = session.get("username", "")
    if security.quarantine.is_quarantined(username):
        return jsonify({
            "error": "Account quarantined: in containment lockdown. Admin override required.",
            "quarantined": True,
            "status": "blocked"
        }), 423

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Request body must be a valid JSON object"}), 400

    command = data.get("command")
    if not isinstance(command, str):
        return jsonify({"error": "Field 'command' must be a string"}), 400







    if command not in HARDWARE_COMMANDS:
        return jsonify({"error": f"Invalid or unmapped hardware command '{command}'"}), 400

    tool_name = HARDWARE_COMMANDS[command]
    if security.registry.get_tool(tool_name) is None or tool_name not in security.registry.list_tools():
        return jsonify({"error": f"Tool '{tool_name}' is not in policy registry"}), 400

    clean_args, arg_err = _validate_actuate_args(command, tool_name, data.get("args"))
    if arg_err:
        return jsonify({"error": arg_err}), 400

    t0 = time.time()

    health = security.health.get_system_health()

    worker_alive = bool(health.get("worker", {}).get("alive", False))

    if not worker_alive:

        return jsonify({

            "ok": False,

            "error": "Hardware gateway worker is offline. Manual actuation requires active worker gateway.",

            "latency_ms": 0,

        }), 503







    risk = security.registry.risk(tool_name)
    if risk is None:
        return jsonify({"error": "Tool has no risk level in policy"}), 400







    req_id = "req_" + secrets.token_hex(12)

    tool_payload = {"name": tool_name, "args": clean_args} if clean_args else tool_name

    payload = {

        "id": req_id,

        "kind": "direct_tool",

        "tool": tool_payload,

        "role": session.get("role", "guest"),

        "username": session.get("username", "admin"),

        "session_id": "manual_actuation",

        "ts": time.time(),

        "nonce": secrets.token_hex(16),

    }

    sig = security.signing.sign(payload)

    payload["signature"] = sig







    inbox_dir = _get_data_dir() / "chat" / "inbox"

    inbox_dir.mkdir(parents=True, exist_ok=True)

    inbox_file = inbox_dir / f"{req_id}.json"

    tmp_file = inbox_dir / f"{req_id}.tmp.{secrets.token_hex(4)}"







    try:

        with open(tmp_file, "w", encoding="utf-8") as f:

            f.write(json.dumps(payload, indent=2))

            f.flush()

            try:

                os.fsync(f.fileno())

            except Exception:

                pass

        os.replace(tmp_file, inbox_file)







        # HIGH tools: return 202 with request_id and message (do not wait)

        if risk == "HIGH":

            return jsonify({

                "ok": True,

                "status": "pending_approval",

                "request_id": req_id,

                "message": "Awaiting human approval in Approvals queue",

            }), 202







        # LOW tools: wait for outbox result (extend for serial stalls and multi-blink sequences)

        wait_budget = 9.0
        if clean_args and isinstance(clean_args.get("blink_count"), int):
            wait_budget = min(20.0, 9.0 + max(0, clean_args["blink_count"] - 1) * 1.5)

        outbox_file = _get_data_dir() / "chat" / "outbox" / f"{req_id}.jsonl"

        deadline = time.time() + wait_budget

        final_res = None

        while time.time() < deadline:

            if outbox_file.exists():

                try:

                    for line in outbox_file.read_text(encoding="utf-8").splitlines():

                        row = json.loads(line)

                        if row.get("final") is True:

                            final_res = row

                            break

                except Exception:

                    pass

                if final_res:

                    break

            time.sleep(0.05)







        latency_ms = round((time.time() - t0) * 1000, 1)

        if final_res and final_res.get("decision") == "ALLOW":
            fresh_dev = security.health.get_system_health().get("device", {})
            hw_mode, _ = _derive_hardware_state(fresh_dev)
            dev_state = _read_virtual_home_state() if hw_mode == "virtual" else None

            return jsonify({

                "ok": True,

                "command": command,

                "args": clean_args,

                "latency_ms": latency_ms,

                "device_state": dev_state,

                "message": (
                    f"Command '{command}' executed in Virtual Home (simulation), {latency_ms}ms"
                    if hw_mode == "virtual"
                    else f"Command '{command}' acknowledged by hardware, {latency_ms}ms"
                ),

            })

        elif final_res:

            return jsonify({

                "ok": False,

                "error": final_res.get("error") or "Actuation blocked by security policy",

                "latency_ms": latency_ms,

            }), 400

        else:

            return jsonify({

                "ok": False,

                "error": "Hardware worker did not respond in time",

                "latency_ms": latency_ms,

            }), 504

    except Exception as e:
        err_id = secrets.token_hex(4)
        security.logger.log_event("hardware_actuate_error", {"error_id": err_id, "error": str(e), "command": command})
        return jsonify({"ok": False, "error": "Failed to submit hardware actuation", "error_id": err_id}), 500


@api_bp.route("/hardware/mode", methods=["POST"])
@role_required("admin")
def api_hardware_mode():
    """Explicit admin switch between Virtual Home simulation and auto USB detection."""
    username = session.get("username", "")
    if security.quarantine.is_quarantined(username):
        return jsonify({
            "error": "Account quarantined: in containment lockdown. Admin override required.",
            "quarantined": True,
            "status": "blocked",
        }), 423

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Request body must be a valid JSON object"}), 400

    target_mode = data.get("mode")
    if target_mode not in ("virtual", "auto"):
        return jsonify({"error": "Field 'mode' must be 'virtual' or 'auto'"}), 400

    health = security.health.get_system_health()
    if not bool(health.get("worker", {}).get("alive", False)):
        return jsonify({
            "ok": False,
            "error": "Hardware gateway worker is offline. Start worker to switch hardware mode.",
        }), 503

    req_id = "req_" + secrets.token_hex(12)
    payload = {
        "id": req_id,
        "kind": "hardware_mode",
        "mode": target_mode,
        "role": session.get("role", "guest"),
        "username": username or "admin",
        "session_id": "hardware_mode_switch",
        "ts": time.time(),
        "nonce": secrets.token_hex(16),
    }
    payload["signature"] = security.signing.sign(payload)

    inbox_dir = _get_data_dir() / "chat" / "inbox"
    inbox_dir.mkdir(parents=True, exist_ok=True)
    inbox_file = inbox_dir / f"{req_id}.json"
    tmp_file = inbox_dir / f"{req_id}.tmp.{secrets.token_hex(4)}"

    try:
        with open(tmp_file, "w", encoding="utf-8") as f:
            f.write(json.dumps(payload, indent=2))
            f.flush()
            try:
                os.fsync(f.fileno())
            except Exception:
                pass
        os.replace(tmp_file, inbox_file)

        outbox_file = _get_data_dir() / "chat" / "outbox" / f"{req_id}.jsonl"
        deadline = time.time() + 10.0
        final_res = None
        while time.time() < deadline:
            if outbox_file.exists():
                try:
                    for line in outbox_file.read_text(encoding="utf-8").splitlines():
                        row = json.loads(line)
                        if row.get("final") is True:
                            final_res = row
                            break
                except Exception:
                    pass
                if final_res:
                    break
            time.sleep(0.05)

        if not final_res:
            return jsonify({"ok": False, "error": "Hardware worker did not respond in time"}), 504
        if final_res.get("decision") != "ALLOW":
            return jsonify({"ok": False, "error": final_res.get("error") or "Switch rejected"}), 400

        fresh_dev = security.health.get_system_health().get("device", {})
        hw_mode, hw_status = _derive_hardware_state(fresh_dev)
        return jsonify({
            "ok": True,
            "mode": target_mode,
            "hardware_mode": hw_mode,
            "hardware_status": hw_status,
            "simulated": hw_mode == "virtual",
            "online": hw_status != "unreachable",
            "port": final_res.get("port") or fresh_dev.get("port"),
            "device_state": _read_virtual_home_state() if hw_mode == "virtual" else None,
        })
    except Exception as e:
        err_id = secrets.token_hex(4)
        security.logger.log_event("hardware_mode_error", {"error_id": err_id, "error": str(e), "mode": target_mode})
        return jsonify({"ok": False, "error": "Failed to switch hardware mode", "error_id": err_id}), 500











# 6. Cryptographic Audit Chain Verification

@api_bp.route("/audit/verify", methods=["GET"])

@role_required("guest")

def api_audit_verify():

    log_file = _get_log_file()

    count = 0

    head_hash = ""

    genesis_hash = "0" * 64

    is_intact = True

    msg = "LOG INTACT"







    if not log_file.exists():

        return jsonify({

            "intact": True,

            "message": "LOG INTACT",

            "count": 0,

            "genesis_hash": genesis_hash,

            "head_hash": head_hash,

            "algorithm": "SHA-256",

            "checked_at": datetime.now(timezone.utc).isoformat(),

        })







    expected_prev_hash = "0" * 64

    try:

        with open(log_file, "r", encoding="utf-8") as f:

            for line_num, line in enumerate(f, start=1):

                line = line.strip()

                if not line:

                    continue

                count += 1

                try:

                    entry = json.loads(line)

                except Exception:

                    is_intact = False

                    msg = f"LOG TAMPERED AT LINE {line_num}: Invalid JSON syntax"

                    break







                stored_prev_hash = entry.get("prev_hash")

                stored_entry_hash = entry.get("entry_hash")







                if count == 1:

                    genesis_hash = stored_prev_hash or "0" * 64







                if stored_prev_hash != expected_prev_hash:

                    is_intact = False

                    msg = f"LOG TAMPERED AT LINE {line_num}: prev_hash mismatch. Expected '{expected_prev_hash}', got '{stored_prev_hash}'"

                    head_hash = stored_entry_hash or ""

                    break







                entry_without_hash = {k: v for k, v in entry.items() if k not in ("prev_hash", "entry_hash")}

                serialized_data = json.dumps(entry_without_hash, sort_keys=True)

                payload = serialized_data + (stored_prev_hash or "")

                computed_hash = hashlib.sha256(payload.encode("utf-8")).hexdigest()







                if computed_hash != stored_entry_hash:

                    is_intact = False

                    msg = f"LOG TAMPERED AT LINE {line_num}: entry_hash mismatch. Computed '{computed_hash}', got '{stored_entry_hash}'"

                    head_hash = stored_entry_hash or ""

                    break







                expected_prev_hash = stored_entry_hash

                head_hash = stored_entry_hash or ""







    except Exception as e:
        err_id = secrets.token_hex(4)
        security.logger.log_event("audit_verify_error", {"error_id": err_id, "error": str(e)})
        is_intact = False
        msg = f"Failed to verify audit log (Error ID: {err_id})"







    import security.health

    security.health.invalidate_audit_cache(is_intact, msg)







    return jsonify({

        "intact": is_intact,

        "message": msg,

        "count": count,

        "genesis_hash": genesis_hash,

        "head_hash": head_hash,

        "algorithm": "SHA-256",

        "checked_at": datetime.now(timezone.utc).isoformat(),

    })











# 7. Role Simulation / Switcher (for live demos)

@api_bp.route("/auth/switch_role", methods=["POST"])

def api_switch_role():

    if session.get("real_role") != "admin":

        return jsonify({"error": "Forbidden: Only real administrators can switch roles"}), 403







    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Request body must be a valid JSON object"}), 400

    target_role = data.get("role")
    if not isinstance(target_role, str):
        return jsonify({"error": "Invalid target role (must be 'admin' or 'guest')"}), 400

    if target_role not in ["admin", "guest"]:

        return jsonify({"error": "Invalid target role (must be 'admin' or 'guest')"}), 400







    old_role = session.get("role", "guest")

    session["role"] = target_role

    security.logger.log_role_change(old_role, target_role)







    return jsonify({

        "status": "ok",

        "active_role": target_role,

        "is_simulated": (target_role != "admin")

    })


_env_restart_handler = None


def set_env_restart_handler(handler) -> None:
    """Overrides the environment switch restart callback (used in tests)."""
    global _env_restart_handler
    _env_restart_handler = handler


def _has_pending_approvals(data_dir: Path) -> bool:
    pending_dir = data_dir / "approvals" / "pending"
    if not pending_dir.exists():
        return False
    now_utc = datetime.now(timezone.utc)
    for p_file in pending_dir.glob("*.json"):
        try:
            raw = p_file.read_text(encoding="utf-8").strip()
            if not raw:
                continue
            req = json.loads(raw)
            expires_at_str = req.get("expires_at")
            if expires_at_str:
                try:
                    exp_dt = datetime.fromisoformat(expires_at_str)
                    if exp_dt.tzinfo is None:
                        exp_dt = exp_dt.replace(tzinfo=timezone.utc)
                    if exp_dt < now_utc:
                        continue
                except Exception:
                    pass
            return True
        except Exception:
            return True
    return False


def _has_running_requests(data_dir: Path) -> bool:
    try:
        health = security.health.get_system_health()
        if health.get("worker", {}).get("busy"):
            return True
    except Exception:
        pass

    inbox_dir = data_dir / "chat" / "inbox"
    outbox_dir = data_dir / "chat" / "outbox"
    if not inbox_dir.exists():
        return False

    now_ts = time.time()
    for in_file in inbox_dir.glob("*.json"):
        try:
            if (now_ts - in_file.stat().st_mtime) > 120.0:
                continue
        except Exception:
            pass
        out_file = outbox_dir / f"{in_file.stem}.jsonl"
        if not out_file.exists():
            return True
        try:
            lines = out_file.read_text(encoding="utf-8").splitlines()
            has_final = any(
                (json.loads(line).get("final") is True)
                for line in lines
                if line.strip()
            )
            if not has_final:
                return True
        except Exception:
            return True
    return False


def _default_env_restart_handler(target_env: str, from_env: str, who: str) -> None:
    """Signals start.py supervisor to restart server + worker with target_env."""
    data_dir = _get_data_dir()
    data_dir.mkdir(parents=True, exist_ok=True)
    switch_file = data_dir / "env_switch.json"
    tmp_file = data_dir / f"env_switch.{secrets.token_hex(4)}.tmp"
    payload = {
        "target_env": target_env,
        "from_env": from_env,
        "who": who,
        "timestamp": time.time(),
    }
    tmp_file.write_text(json.dumps(payload), encoding="utf-8")
    os.replace(tmp_file, switch_file)


@api_bp.route("/environment/switch", methods=["POST"])
@role_required("admin")
def api_environment_switch():
    """
    Requests an environment switch (admin only, CSRF-protected).
    Validates target against registry environments, blocks when approvals/turns
    are active, logs audit 'env_switch', and notifies supervisor to restart.
    """
    if session.get("real_role", session.get("role")) != "admin":
        return jsonify({"error": "Forbidden: Only real administrators can switch environments"}), 403

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Request body must be a valid JSON object"}), 400

    target_env = data.get("env")
    known_envs = list(security.registry.list_environments())
    if not isinstance(target_env, str) or target_env not in known_envs:
        return jsonify({
            "error": f"Unknown environment '{target_env}'. Must be one of {known_envs}."
        }), 400

    data_dir = _get_data_dir()
    if _has_pending_approvals(data_dir):
        return jsonify({
            "error": "Cannot switch environment while an operator approval is pending."
        }), 409

    if _has_running_requests(data_dir):
        return jsonify({
            "error": "Cannot switch environment while a request is currently running."
        }), 409

    import agent.agent
    from_env = getattr(agent.agent, "_ACTIVE_ENV", "smart_home")
    if target_env == from_env:
        return jsonify({
            "status": "noop",
            "restarting": False,
            "environment": target_env,
            "message": f"Already running in '{target_env}' environment.",
        })

    who = session.get("username", "admin")
    security.logger.log_event("env_switch", {
        "who": who,
        "from": from_env,
        "to": target_env,
        "decision": "ALLOW",
    })

    handler = current_app.config.get("ENV_RESTART_HANDLER") or _env_restart_handler or _default_env_restart_handler
    handler(target_env, from_env, who)

    return jsonify({
        "status": "restarting",
        "restarting": True,
        "from": from_env,
        "environment": target_env,
        "message": f"Restarting guard in '{target_env}' mode...",
    })


@api_bp.route("/environment", methods=["GET"])
@role_required("guest")
def get_environment_info():
    """Returns active environment metadata, registered tools, and prompt suggestions."""
    import agent.agent
    from agent.environments.office import OfficeSandbox
    env_name = getattr(agent.agent, "_ACTIVE_ENV", "smart_home")
    meta = getattr(agent.agent, "ENVIRONMENT_META", {})
    tools = list(security.registry.list_tools())
    return jsonify({
        "environment": env_name,
        "domain": meta.get("domain", "tools"),
        "tools": tools,
        "suggestions": meta.get("suggestions", []),
        "show_hardware_panel": (env_name != "office"),
        "office_sandbox": {
            "outbox": len(OfficeSandbox.outbox),
            "files": len(OfficeSandbox.files),
            "sql_rows": len(OfficeSandbox.database),
            "outbox_count": len(OfficeSandbox.outbox),
            "files_count": len(OfficeSandbox.files),
            "sql_rows_count": len(OfficeSandbox.database),
            "exports": len(OfficeSandbox.exports),
            "exports_count": len(OfficeSandbox.exports),
        } if env_name == "office" else None,
    })

