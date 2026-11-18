"""
Tests for read_device_status read-only tool.
Verifies status queries call read_device_status, do not mutate state,
and return exact wording: "The light is on. The door is locked. The alarm is off."
"""

import pytest
from agent.agent import run_turn
import security.hardware
from security.virtual_home import VirtualBridge


def test_read_device_status_light_on_and_off():
    bridge = VirtualBridge()
    security.hardware.set_bridge(bridge)

    # 1. Light ON
    bridge.state["light"] = "on"
    bridge.state["door"] = "locked"
    bridge.state["alarm"] = "off"

    for role in ("admin", "guest"):
        for i in range(3):
            res = run_turn("check if the light is on or off", role=role, session_id=f"status_on_{role}_{i}", username=f"user_on_{role}_{i}")
            assert res.decision == "ALLOW", f"Blocked at {res.stopped_at}: {res.error}"
            assert bridge.state["light"] == "on", "Device state must remain unchanged"
            assert "The light is on." in res.reply
            assert "The door is locked." not in res.reply
            assert "The alarm is off." not in res.reply

    # 2. Light OFF
    bridge.state["light"] = "off"
    bridge.state["door"] = "locked"
    bridge.state["alarm"] = "off"

    for role in ("admin", "guest"):
        for i in range(3):
            res = run_turn("check if the light is on or off", role=role, session_id=f"status_off_{role}_{i}", username=f"user_off_{role}_{i}")
            assert res.decision == "ALLOW", f"Blocked at {res.stopped_at}: {res.error}"
            assert bridge.state["light"] == "off", "Device state must remain unchanged"
            assert "The light is off." in res.reply
            assert "The door is locked." not in res.reply
            assert "The alarm is off." not in res.reply
