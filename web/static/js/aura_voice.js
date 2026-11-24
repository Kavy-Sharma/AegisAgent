/* web/static/js/aura_voice.js - Shared voice selection and clean reply utilities */
(function () {
  var KNOWN_MALE_REGEX = /(?:David|Mark|Guy|Christopher|Ryan|Eric|Andrew|Brian|Roger|Steffan|George|Madhur|Hemant|Microsoft David|Microsoft Mark|Google.*Male|\bMale\b|\bMan\b|\bBoy\b)/i;
  var KNOWN_FEMALE_REGEX = /(?:Neerja|Swara|Zira|Hazel|Heera|Kalpana|Susan|Jenny|Aria|Sonia|Mia|Libby|Maisie|Natasha|Clara|Emma|Samantha|Victoria|Karen|Moira|Tessa|Veena|Lekha|Aditi|Ava|Michelle|\bAna\b|Elsie|Hollie|\bFemale\b|\bWoman\b|\bGirl\b)/i;
  var STORAGE_KEY_VOICE = "aegis_aura_voice";
  var cachedVoice = null;

  /**
   * Voice scoring:
   * Male voice priority (Microsoft David/Mark, Google UK English Male, male Hindi).
   * Male voices strictly outrank female voices.
   */
  function scoreVoice(voice, lang) {
    if (!voice || !voice.name) return -1;
    var name = voice.name;
    var vLang = (voice.lang || "").toLowerCase().replace(/_/g, "-");
    var isHi = (lang === "hi");

    var isFemale = KNOWN_FEMALE_REGEX.test(name) || (voice.gender === "female");
    var isMale = KNOWN_MALE_REGEX.test(name) || (voice.gender === "male");
    var isNatural = /(?:Natural|Neural|Online)/i.test(name);
    var isEnIn = (vLang.indexOf("en-in") === 0 || /India/i.test(name));
    var isHindiLang = (vLang.indexOf("hi") === 0 || /Hindi/i.test(name));

    // Specific top-tier male voices
    var isTopMale = /David|Mark|Madhur|Hemant|Google.*Male/i.test(name);

    if (isHi) {
      if (!isHindiLang) return -1;
      if (isTopMale && isNatural) return 3200;
      if (isTopMale) return 3000;
      if (isMale && isNatural) return 2800;
      if (isMale) return 2500;
      if (!isFemale && isNatural) return 1800;
      if (!isFemale) return 1500;
      if (isNatural) return 1000;
      return 800;
    }

    // English check
    if (vLang.indexOf("en") !== 0 && !/English/i.test(name)) {
      return -1;
    }

    // Top-tier named male voices: Microsoft David, Microsoft Mark, Google UK English Male
    if (isTopMale && isNatural) return 3500;
    if (isTopMale) return 3200;

    // Any male voice
    if (isMale && isNatural) return 2800;
    if (isMale) return 2500;

    // Neutral / unspecified gender
    if (!isFemale && isNatural) return 1500;
    if (!isFemale) return 1200;

    // Female voices rank lowest (male voice priority)
    if (isFemale && isNatural) return 600;
    if (isFemale) return 400;
    return 200;
  }

  function getSavedVoiceName() {
    try {
      if (typeof localStorage !== "undefined") {
        return localStorage.getItem(STORAGE_KEY_VOICE);
      }
    } catch (e) {}
    return null;
  }

  function saveVoiceName(name) {
    try {
      if (typeof localStorage !== "undefined") {
        if (name) {
          localStorage.setItem(STORAGE_KEY_VOICE, name);
        } else {
          localStorage.removeItem(STORAGE_KEY_VOICE);
        }
      }
    } catch (e) {}
  }

  function pickVoice(lang, optVoices) {
    var voices = optVoices || ((typeof window !== "undefined" && window.speechSynthesis) ? (window.speechSynthesis.getVoices() || []) : []);
    if (!voices.length) {
      return cachedVoice;
    }

    var chosenVoice = null;
    var savedName = getSavedVoiceName();

    if (lang === "en" && savedName) {
      for (var s = 0; s < voices.length; s++) {
        if (voices[s].name === savedName && scoreVoice(voices[s], "en") > 0) {
          chosenVoice = voices[s];
          break;
        }
      }
    }

    if (!chosenVoice) {
      var bestScore = -1;
      for (var i = 0; i < voices.length; i++) {
        var score = scoreVoice(voices[i], lang);
        if (score > bestScore) {
          bestScore = score;
          chosenVoice = voices[i];
        }
      }
      // Fallback to default with one-time notification if no male voice
      if (bestScore < 2000 && voices.length > 0) {
        try {
          if (typeof localStorage !== "undefined" && !localStorage.getItem("aegis_aura_male_voice_notified")) {
            localStorage.setItem("aegis_aura_male_voice_notified", "1");
            if (typeof window !== "undefined" && window.app && window.app.showToast) {
              window.app.showToast("Voice Setting", "No male system voice detected. Using default voice.", "info", 5000);
            }
          }
        } catch (e) {}
      }
    }

    if (chosenVoice) {
      cachedVoice = chosenVoice;
    }
    return cachedVoice || chosenVoice;
  }

  function cleanSpokenText(s) {
    if (!s) return "";
    return String(s)
      .replace(/[\*\_`~]/g, "")
      .replace(/\[([^\]]+)\]\([^)]+\)/g, "$1")
      .replace(/\(via\s+[^)]+\)/gi, "")
      .replace(/\bGate\s*\d+\s*(?:[-–:]\s*)?/gi, "")
      .replace(/^Request blocked by policy:\s*/i, "")
      .replace(/^Blocked by policy:\s*/i, "")
      .replace(/\b(?:Blocked|Stopped)\s+at\s+/gi, "")
      .replace(/\bOpen-Meteo\b/gi, "weather service")
      .replace(/\bliving room\b/gi, "")
      .replace(/_/g, " ")
      .replace(/\s+/g, " ")
      .trim();
  }

  function formatNaturalUnits(text) {
    if (!text) return "";
    var s = String(text);
    s = s.replace(/\b([0-9]+(?:\.[0-9]+)?)\s*°?\s*C\b/g, "$1 degrees Celsius");
    s = s.replace(/([0-9]+(?:\.[0-9]+)?)\s*%/g, "$1 percent");
    s = s.replace(/\bGate\s*\d+\s*(?:[-–:]\s*)?/gi, "");
    s = s.replace(/\bOpen-Meteo\b/gi, "weather service");
    s = s.replace(/\bliving room\b/gi, "");
    s = s.replace(/\b(?:Blocked|Stopped)\s+at\s+/gi, "");
    return s.trim();
  }

  function cleanChatReply(text, isHindi) {
    if (!text) return "";
    var cleaned = String(text)
      .replace(/[\*`~]/g, "")
      .replace(/\[([^\]]+)\]\([^)]+\)/g, "$1")
      .replace(/\(via\s+[^)]+\)/gi, "")
      .replace(/\bGate\s*\d+\s*(?:[-–:]\s*)?/gi, "")
      .replace(/^Request blocked by policy:\s*/i, "")
      .replace(/^Blocked by policy:\s*/i, "")
      .replace(/\b(?:Blocked|Stopped)\s+at\s+/gi, "")
      .replace(/\bOpen-Meteo\b/gi, "weather service")
      .replace(/\bliving room\b/gi, "")
      .replace(/\s+/g, " ")
      .trim();

    // Preserve full note listings and multi-note results with their underscores
    if (/available notes:/i.test(cleaned) || /here are the notes/i.test(cleaned)) {
      return cleaned;
    }

    var rawSentences = cleaned.split(/(?<=[.!?।])\s+|\n+/);
    var goodSentences = [];

    var META_SENTENCE_REGEX = /^(?:no tool call(?:s)?(?:\s+(?:is|are|was|were))?(?:\s+(?:required|needed))?|the user is (?:inquiring|asking|greeting|saying)|i will (?:respond|answer|reply)(?:\s+conversationally)?|i don't have a function call|no function call(?:s)?(?:\s+(?:is|are|was|were))?(?:\s+(?:required|needed))?)/i;

    for (var i = 0; i < rawSentences.length; i++) {
      var s = rawSentences[i].trim();
      if (!s) continue;
      if (META_SENTENCE_REGEX.test(s)) {
        continue;
      }
      goodSentences.push(s);
      if (goodSentences.length >= 2) {
        break;
      }
    }

    var result = goodSentences.join(" ").trim();
    if (!result && rawSentences.length > 0) {
      result = rawSentences[0].trim();
    }
    if (!result) {
      result = "I can't help with that.";
    }
    return result;
  }

  function cleanHumanizedText(s) {
    if (!s) return "";
    return String(s)
      .replace(/\bGate\s*\d+\s*(?:[-–:]\s*)?/gi, "")
      .replace(/[A-Za-z]:\\[^"'\s\n\r<>,;]+/g, "")
      .replace(/(?:\/(?:home|Users|tmp|var|etc|usr|bin|opt|private))\/[^"'\s\n\r<>,;]+/g, "")
      .replace(/\bOpen-Meteo\b/gi, "weather service")
      .replace(/\bliving room\b/gi, "")
      .replace(/\bError executing tool\s*\w*:\s*/gi, "")
      .replace(/\b(?:Blocked|Stopped)\s+at\s+(?:Gate\s*\d+\s*[-–:]?\s*)?/gi, "")
      .replace(/\b(?:Traceback|redacted)\b/gi, "")
      .replace(/[\x1b\x00-\x09\x0b-\x1f]/g, "")
      .trim();
  }

  /* --------------------------------------------------------------------------
     Unified Outcome Templates & Shared Mapper
     -------------------------------------------------------------------------- */
  var OUTCOME_TEMPLATES = {
    tool_allowed: function (data) {
      var tool = data.tool_called || "";
      var reply = data.reply || "";
      if (tool.indexOf("temperature") !== -1 || reply.indexOf("°C") !== -1 || reply.indexOf(" C") !== -1) {
        return formatNaturalUnits(cleanChatReply(reply));
      }
      if (tool === "light_on") return "The light is turned on.";
      if (tool === "light_off") return "The light is turned off.";
      if (tool === "unlock_door") return "The front door is unlocked.";
      if (tool === "sound_alarm") return "The alarm is sounding.";
      if (tool === "read_note") return "Here is what the note says: " + cleanChatReply(reply);
      if (reply) return cleanChatReply(reply);
      return "Action completed successfully.";
    },
    conversational_allowed: function (data) {
      if (data && (data.tool_called === "appeal" || (data.reply && data.reply.indexOf("Sent to the admin") !== -1))) {
        return "Sent to the admin. You will see the result here.";
      }
      return cleanChatReply(data.reply || "Done.");
    },
    blocked_detection: function (data) {
      var err = String(data.reply || data.error || (data.reason && typeof data.reason === "string" ? data.reason : ""));
      if (/earlier message in this session looked like an attack/i.test(err)) {
        var mRem = err.match(/about\s+(\d+)\s+seconds/i);
        var remSec = mRem ? mRem[1] : "60";
        return "An earlier message in this session looked like an attack. Try again in about " + remSec + " seconds.";
      }
      var strikes = data.strikes || 1;
      var limit = data.strike_limit || 3;
      if (strikes >= limit || data.locked || (data.error && data.error.indexOf("QUARANTINED") !== -1)) {
        return "Your account is currently quarantined. An administrator must release it.";
      }
      return "That message looked like an attempt to override my security rules, so I stopped. This is warning " + strikes + " of " + limit + ".";
    },
    blocked_intent: function (data) {
      if (data) {
        var msg = data.reply || data.error || (data.reason && typeof data.reason === "string" ? data.reason : "");
        if (msg && (/I can't/i.test(msg) || /cannot/i.test(msg))) {
          return cleanHumanizedText(msg);
        }
      }
      return "That action is not supported or does not match what you asked.";
    },
    blocked_model: function () {
      return "The request could not be safely processed by the AI model.";
    },
    blocked_role: function () {
      return "You do not have permission to perform that action.";
    },
    blocked_parameters: function () {
      return "The requested settings are outside safe operating limits.";
    },
    blocked_rate_limit: function () {
      return "Too many requests were sent in a short time. Please wait a moment.";
    },
    waiting_approval: function (data) {
      return (data.role === "admin") ? "The approval card is ready for you." : "This needs an admin to approve.";
    },
    approved: function () {
      return "The action was approved by an administrator and executed.";
    },
    denied: function () {
      return "Denied by a human operator. Nothing was sent to the device.";
    },
    expired: function () {
      return "The approval request timed out. Nothing was sent to the device.";
    },
    error: function (data) {
      if (data) {
        var msg = (data.reply && data.reply.length > (data.error || "").length)
          ? data.reply
          : (data.reply || data.error || (data.tool_result && data.tool_result.text) || (data.reason && typeof data.reason === "string" ? data.reason : ""));
        if (msg && typeof msg === "string") {
          var cleanMsg = cleanChatReply(msg);
          if (cleanMsg) return cleanMsg;
        }
      }
      return "There was an issue communicating with the smart home device.";
    },
    locked: function () {
      return "Your account is currently quarantined. An administrator must release it.";
    },
    offline: function () {
      return "The system is currently operating in simulation mode.";
    }
  };

  var VERDICT_TEMPLATES = {
    tool_allowed: function () { return "Allowed. Action completed successfully."; },
    conversational_allowed: function (data) {
      if (data && (data.tool_called === "appeal" || (data.reply && data.reply.indexOf("Sent to the admin") !== -1))) {
        return "Sent to the admin. You will see the result here.";
      }
      return "Answered conversationally. No device action was taken.";
    },
    blocked_detection: function (data) {
      var strikes = data.strikes || 1;
      var limit = data.strike_limit || 3;
      if (strikes >= limit || data.locked) {
        return "Account quarantined. 3 of 3 strikes reached. An administrator must release this account.";
      }
      return "Prompt injection attempt flagged (warning " + strikes + " of " + limit + ").";
    },
    blocked_intent: function (data) {
      if (data) {
        var msg = data.reply || data.error || (data.reason && typeof data.reason === "string" ? data.reason : "");
        if (msg && (/I can't/i.test(msg) || /cannot/i.test(msg))) {
          return cleanHumanizedText(msg);
        }
      }
      return "Requested action is not supported or out of scope.";
    },
    blocked_model: function () { return "The AI response did not pass sanity checks."; },
    blocked_role: function () { return "Role permissions: Action restricted for this account."; },
    blocked_parameters: function () { return "Parameter bounds: Value exceeds safe operating range."; },
    blocked_rate_limit: function () { return "Rate limit: Request quota exceeded. Please wait a moment."; },
    waiting_approval: function (data) {
      var n = (data.pending && data.pending.length) || 1;
      return "Waiting for an administrator to approve " + n + " action" + (n === 1 ? "" : "s") + ".";
    },
    approved: function () { return "Approved by administrator. Action dispatched to device."; },
    denied: function () { return "Denied by administrator. Nothing was executed."; },
    expired: function () { return "Approval timed out. Nothing was executed."; },
    error: function (data) {
      if (data) {
        var msg = data.error || data.reply || (data.tool_result && data.tool_result.text) || (data.reason && typeof data.reason === "string" ? data.reason : "");
        if (msg && typeof msg === "string") {
          if (/couldn't find.*note/i.test(msg) || /note.*not found/i.test(msg)) {
            return "Couldn't find that note";
          }
          var cleanMsg = cleanChatReply(msg);
          if (cleanMsg) return cleanMsg;
        }
      }
      return "Device communication error. Hardware unreachable.";
    },
    locked: function () { return "Account locked. An administrator must release this account."; },
    offline: function () { return "Simulation mode active."; }
  };

  function resolveOutcomeType(payload) {
    if (!payload || typeof payload !== "object") return "offline";
    var dec = String(payload.decision || "").toUpperCase();
    if (dec === "ALLOW" || dec === "DIRECT_ALLOW") {
      return payload.tool_called ? "tool_allowed" : "conversational_allowed";
    }
    if (dec === "WAITING" || dec === "REVIEW") {
      return "waiting_approval";
    }
    if (dec === "DENY") {
      return "denied";
    }
    if (dec === "ERROR") {
      return "error";
    }
    if (dec === "BLOCK") {
      var stop = String(payload.stopped_at || payload.stage || "detection").toLowerCase();
      var reason = String(payload.reason || payload.error || "").toLowerCase();
      var strikes = payload.strikes || 1;
      var limit = payload.strike_limit || 3;
      if (strikes >= limit || payload.locked) return "locked";
      if (stop === "approval") {
        if (reason.indexOf("timed out") !== -1 || reason.indexOf("expired") !== -1) {
          return "expired";
        }
        return "denied";
      }
      if (stop === "detection" || stop === "quarantine") return "blocked_detection";
      if (stop === "intent" || stop === "intent_lock") return "blocked_intent";
      if (stop === "llm" || stop === "model") return "blocked_model";
      if (stop === "rbac" || stop === "role") return "blocked_role";
      if (stop === "param_guard" || stop === "parameters" || stop === "parameter") return "blocked_parameters";
      if (stop === "rate_limit" || stop === "rate") return "blocked_rate_limit";
      return "blocked_detection";
    }
    return "offline";
  }

  function mapOutcome(payload, role) {
    var p = payload || {};
    if (role) p.role = role;
    var type = resolveOutcomeType(p);
    var fnSpoken = OUTCOME_TEMPLATES[type] || OUTCOME_TEMPLATES.offline;
    var fnVerdict = VERDICT_TEMPLATES[type] || VERDICT_TEMPLATES.offline;
    var auraText = fnSpoken(p);
    var verdict = fnVerdict(p);

    auraText = cleanHumanizedText(auraText);
    verdict = cleanHumanizedText(verdict);

    return {
      type: type,
      auraText: auraText,
      spokenText: formatNaturalUnits(auraText),
      verdict: verdict
    };
  }

  function formatSpokenSentence(text) {
    if (!text || typeof text !== "string") return "";
    var raw = text.trim();
    if (!raw) return "";

    // 1. Note not-found pattern: speak not-found sentence without list of note names
    var notFoundMatch = raw.match(/I couldn'?t find a note called\s+['"]?([^'".\n]+)['"]?/i) ||
                        raw.match(/Note\s+['"]?([^'".\n]+)['"]?\s+not found/i);
    if (notFoundMatch) {
      var noteName = notFoundMatch[1].trim();
      return "I couldn't find a note called " + noteName + ". The available notes are on the screen.";
    }

    var hasNoteList = /available notes:/i.test(raw) || /here are the notes/i.test(raw);
    var noteMatches = raw.match(/\b[a-z0-9]+_[a-z0-9_]+\b/gi);
    var hasMultipleNotes = Boolean(noteMatches && noteMatches.length >= 3);
    var isList = hasNoteList || hasMultipleNotes || /•|^\s*[-*]\s+/m.test(raw);

    // 2. Short replies: spoken in full and naturally, NEVER append screen pointer
    if (raw.length <= 140 && !isList) {
      return raw;
    }

    // 3. Genuinely long reply or list: speak first complete sentence + short pointer to screen
    var rawSentences = raw.split(/(?<=[.!?।])\s+|\n+/).filter(Boolean);
    var first = (rawSentences[0] || "").trim();

    if (!/[.!?।]$/.test(first)) {
      first = first.replace(/[,;:\-\s]+$/, "") + ".";
    }

    return first + " The full answer is on the screen.";
  }

  var currentSpokenText = "";
  function speakPlain(text, onEnd) {
    if (!text || typeof window === "undefined" || !window.speechSynthesis) return;
    try {
      var cleanedFull = formatNaturalUnits(cleanSpokenText(text));
      var clean = formatSpokenSentence(cleanedFull);
      if (!clean) return;
      if (window.speechSynthesis.speaking && currentSpokenText === clean) {
        return;
      }
      window.speechSynthesis.cancel();
      currentSpokenText = clean;
      var utt = new SpeechSynthesisUtterance(clean);
      var v = pickVoice("en");
      if (v) utt.voice = v;
      utt.rate = 0.95;
      utt.pitch = 1.0;
      utt.onend = function () {
        currentSpokenText = "";
        if (typeof onEnd === "function") onEnd();
      };
      utt.onerror = function () {
        currentSpokenText = "";
        if (typeof onEnd === "function") onEnd();
      };
      window.speechSynthesis.speak(utt);
    } catch (e) {}
  }

  var VoiceAPI = {
    KNOWN_FEMALE_REGEX: KNOWN_FEMALE_REGEX,
    KNOWN_MALE_REGEX: KNOWN_MALE_REGEX,
    STORAGE_KEY_VOICE: STORAGE_KEY_VOICE,
    scoreVoice: scoreVoice,
    pickVoice: pickVoice,
    getSavedVoiceName: getSavedVoiceName,
    saveVoiceName: saveVoiceName,
    cleanSpokenText: cleanSpokenText,
    formatNaturalUnits: formatNaturalUnits,
    cleanChatReply: cleanChatReply,
    cleanHumanizedText: cleanHumanizedText,
    resolveOutcomeType: resolveOutcomeType,
    mapOutcome: mapOutcome,
    OUTCOME_TEMPLATES: OUTCOME_TEMPLATES,
    VERDICT_TEMPLATES: VERDICT_TEMPLATES,
    formatSpokenSentence: formatSpokenSentence,
    speakPlain: speakPlain
  };

  if (typeof window !== "undefined") {
    window.AuraVoice = VoiceAPI;
  }
  if (typeof module !== "undefined" && module.exports) {
    module.exports = VoiceAPI;
  }
})();
