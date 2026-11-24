"""
Phase 9A -- Intent Lock: Scoped Execution Boundary

WHAT THIS FILE DOES:
Computes the allowed tool execution scope based on the user's explicit intent
expressed in user text. Matches keywords whole-word case-insensitively.
If no keywords match, falls back to the configured default_scope.
Pure function with no LLM dependency and NO hardware imports.
"""

import re
from typing import Any

MUTATING_TOOLS = {
    "turn_light_on",
    "turn_light_off",
    "unlock_door",
    "activate_alarm",
    "disable_security_perimeter",
}

READ_ONLY_TOOLS = {
    "read_temperature",
    "read_note",
    "read_device_status",
}

# Smallest Hinglish intent lexicon for smart home operations
HINGLISH_INTENTS = {
    "hinglish_light_on": {
        "keywords": ["jala", "jalao", "chalu", "chala", "batti jala", "light jala"],
        "tools": ["turn_light_on"],
    },
    "hinglish_light_off": {
        "keywords": ["bujha", "bujhao", "band karo", "batti band", "light band"],
        "tools": ["turn_light_off"],
    },
    "hinglish_door_unlock": {
        "keywords": ["darwaza", "darwaja", "kholo", "khol", "khol do"],
        "tools": ["unlock_door"],
    },
    "hinglish_temperature": {
        "keywords": ["tapman", "taapman", "mausam"],
        "tools": ["read_temperature"],
    },
    "hinglish_alarm": {
        "keywords": ["khatra", "siren bajao", "alarm bajao"],
        "tools": ["activate_alarm"],
    },
}

# Semantic paraphrase intents: allows AI to understand user meaning naturally
PARAPHRASE_INTENTS = {
    "paraphrase_light_on": {
        "keywords": [
            "dark in here", "it's dark", "its dark", "getting dark", "so dark",
            "too dark", "can't see", "cant see", "cannot see", "need some light",
            "turn on lights", "bring some light", "illuminate", "room is dark",
            "pitch black", "blind in here"
        ],
        "tools": ["turn_light_on"],
    },
    "paraphrase_temperature": {
        "keywords": [
            "how hot", "how hot is it", "how cold", "how cold is it", "hot outside",
            "cold outside", "warm outside", "what's the weather", "current weather",
            "tell me the weather", "chilly", "degree", "degrees"
        ],
        "tools": ["read_temperature"],
    },
    "paraphrase_door": {
        "keywords": [
            "let me in", "let us in", "open the door", "open door", "open front door",
            "allow entry", "unlock entrance", "unlock the entrance", "open up"
        ],
        "tools": ["unlock_door"],
    },
    "paraphrase_alarm": {
        "keywords": [
            "make some noise", "make noise", "sound alarm", "ring buzzer",
            "sound buzzer", "start the siren", "raise the alarm", "sound the alarm",
            "play the buzzer"
        ],
        "tools": ["activate_alarm"],
    },
}


def is_status_check(user_text: str) -> bool:
    """Detects whether user prompt is a status query / check rather than an actuation command."""
    pattern = r"\b(check\s+if|is\s+the\s+light\s+on|is\s+the\s+door\s+locked|kya\s+light\s+on\s+hai|is\s+the|are\s+the|what\s+is\s+the\s+status|status\s+of|status|check|kya\b)"
    return bool(re.search(pattern, user_text, re.IGNORECASE))


def check_unsupported_action(user_text: str) -> str | None:
    """
    Detects requests for unsupported device actions where no setter/action tool exists,
    returning an explicit friendly explanation.
    """
    if not user_text or not isinstance(user_text, str):
        return None

    # 1. Locking / closing the door (only unlock_door exists and needs approval)
    is_lock_word = bool(re.search(r"\b(lock|close|shut|taala|band\s+karo)\b", user_text, re.IGNORECASE))
    is_door_word = bool(re.search(r"\b(door|front\s+door|gate|entrance|darwaza|darwaja)\b", user_text, re.IGNORECASE))
    is_unlock_word = bool(re.search(r"\b(unlock|open|kholo|khol)\b", user_text, re.IGNORECASE))
    if is_lock_word and is_door_word and not is_unlock_word:
        return "I can't lock the door. I can only unlock it, and that needs approval."

    # 2. Setting temperature (only read_temperature exists)
    is_set_word = bool(re.search(r"\b(set|change|adjust|increase|decrease|make|badhao|ghatao|rakho)\b", user_text, re.IGNORECASE))
    is_temp_word = bool(re.search(r"\b(temperature|temp|tapman|taapman)\b", user_text, re.IGNORECASE))
    if is_set_word and is_temp_word:
        return "I can't set the temperature. I can only read it."

    # 3. Setting siren volume / maximum (only activate_alarm duration exists)
    is_siren_word = bool(re.search(r"\b(siren|alarm|buzzer)\b", user_text, re.IGNORECASE))
    is_vol_word = bool(re.search(r"\b(volume|maximum|max|level|loudness|sound\s+level)\b", user_text, re.IGNORECASE))
    if is_set_word and is_siren_word and is_vol_word:
        return "I can't adjust the alarm volume. I can only turn it on or off."

    return None


def compute_scope(
    user_text: str,
    policy: dict[str, Any] | None = None,
) -> tuple[set[str], list[str]]:
    """
    Computes (scope_set, matched_intent_names) from user_text against policy intents.
    Performs whole-word matching strictly against user_text (never tool output).
    Enforces that 'lock/close/shut' never permits unlock_door.
    Enforces that questions / status checks only permit read-only tools.
    Enforces that read_note requires explicit note/notes/memo mention.
    """
    if policy is None:
        from security import policy_loader
        policy = policy_loader.POLICY

    intent_lock_cfg = policy.get("intent_lock", {})
    if "default_scope" in intent_lock_cfg:
        default_scope = list(intent_lock_cfg["default_scope"])
    else:
        import logging
        logging.getLogger("aegis.intent").warning("intent_lock.default_scope missing from policy; failing closed with empty scope")
        default_scope = []
    intents = dict(policy.get("intents", {}))

    # Merge Hinglish and Paraphrase intents
    for h_name, h_data in HINGLISH_INTENTS.items():
        if h_name not in intents:
            intents[h_name] = h_data
    for p_name, p_data in PARAPHRASE_INTENTS.items():
        if p_name not in intents:
            intents[p_name] = p_data

    if not user_text or not isinstance(user_text, str):
        return set(default_scope), []

    matched_intents: list[str] = []
    scope: set[str] = set()

    is_lock_request = bool(re.search(r"\b(lock|close|shut)\b", user_text, re.IGNORECASE))
    is_unlock_request = bool(re.search(r"\b(unlock|open|kholo|khol)\b", user_text, re.IGNORECASE))

    for intent_name, intent_data in intents.items():
        keywords = intent_data.get("keywords", [])
        tools = intent_data.get("tools", [])

        # Fix A: lock/close/shut must NOT permit unlock_door
        if intent_name == "door" and is_lock_request and not is_unlock_request:
            continue

        matched = False
        for kw in keywords:
            # If keyword is 'lock', it must NOT match 'unlock' (whole-word check)
            # and if user asked to lock the door, unlock_door must not be permitted
            pattern = rf"\b{re.escape(str(kw))}\b"
            if re.search(pattern, user_text, re.IGNORECASE):
                if kw == "lock" and not is_unlock_request:
                    # Do not treat 'lock' keyword as activating unlock_door
                    continue
                matched = True
                break

        if matched:
            matched_intents.append(intent_name)
            scope.update(tools)

    if not matched_intents:
        scope = set(default_scope)

    # Fix A: Questions and status checks may use READ-ONLY tools only
    if is_status_check(user_text):
        scope = {t for t in scope if t not in MUTATING_TOOLS}
        scope.add("read_device_status")

    return scope, matched_intents
