/**
 * Aura Core Engine (web/static/js/aura_core.js)
 * Single owner of sending, polling, approvals, quarantine release,
 * hardware state, history, subtitles writer, language, speaker, and unified state.
 * pure renderers (Stage, Pod, Launcher) subscribe to state changes.
 */
(function () {
  "use strict";

  if (typeof window !== "undefined" && window.__auraCoreLoaded) {
    return;
  }
  if (typeof window !== "undefined") {
    window.__auraCoreLoaded = true;
  }

  var STAGE_TO_GATE = {
    detection: 1,
    intent: 2,
    llm: 3,
    rbac: 4,
    param_guard: 5,
    rate_limit: 6,
    approval: 7,
    hardware: 8,
    output_scan: 9
  };

  var GATE_NAMES = [
    "Injection scan",
    "Intent lock",
    "Local model",
    "Role permissions",
    "Parameter bounds",
    "Rate limits",
    "Human approval",
    "Hardware execution",
    "Leak scan"
  ];

  var GATE_HINTS = [
    "Checks for prompt injections and jailbreaks before LLM sees prompt",
    "Forces request into known safe intents using semantic match",
    "Local neural network reasons on user request with strict isolation",
    "Role-based access check verifies caller has permission for tool",
    "Inspects arguments to ensure parameters are within safe ranges",
    "Enforces sliding-window rate limit counters to stop flooding",
    "Prompts operator for explicit human approval on risky tools",
    "Safe hardware driver interacts with physical or simulated actuators",
    "Scans agent response to prevent data exfiltration and credential leaks"
  ];

  var T = {
    en: {
      hi: function (r) {
        return r === "admin"
          ? "Aura is standing by. All nine gates are active for your admin session."
          : "Hello. I am Aura. Tell me what you need, and I will keep it safe.";
      },
      ok: "Action executed.",
      lock: "Your account is locked. An administrator must release it.",
      atk_confirm: "Send attack example? This will test prompt injection detection."
    },
    hi: {
      hi: function (r) {
        return r === "admin"
          ? "ऑरा तैयार है। आपके व्यवस्थापक सत्र के लिए सभी नौ द्वार सक्रिय हैं।"
          : "नमस्ते। मैं ऑरा हूँ। मुझे बताएं कि आपको क्या चाहिए, मैं इसे सुरक्षित रखूँगी।";
      },
      ok: "कार्रवाई पूरी हुई।",
      lock: "आपका खाता निलंबित कर दिया गया है। व्यवस्थापक को इसे जारी करना होगा।",
      atk_confirm: "आक्रमण का उदाहरण भेजें? यह प्रॉम्प्ट इंजेक्शन का परीक्षण करेगा।"
    }
  };

  function initialGates() {
    var arr = [];
    for (var i = 0; i < 9; i++) {
      arr.push({ state: "none", ms: "" });
    }
    return arr;
  }

  function getInitialTheme() {
    if (typeof document !== "undefined") {
      var dt = document.documentElement.getAttribute("data-theme");
      if (dt === "light" || dt === "dark") return dt;
    }
    if (typeof localStorage !== "undefined") {
      try {
        var st = localStorage.getItem("aegis_theme");
        if (st === "light" || st === "dark") return st;
      } catch (e) {}
    }
    return "dark";
  }

  function detectRole() {
    if (typeof document !== "undefined") {
      var r = document.body && document.body.dataset && document.body.dataset.role;
      if (r) return r;
      var el = document.getElementById("aura-stage-role") || document.getElementById("aura-role-indicator");
      if (el && el.textContent && el.textContent.toLowerCase().indexOf("guest") !== -1) return "guest";
    }
    return "admin";
  }

  function isPageMode() {
    if (typeof document === "undefined") return false;
    return Boolean(
      document.getElementById("view-voice") ||
      document.querySelector('[data-page-mode="true"]') ||
      (window.location && window.location.pathname === "/voice")
    );
  }

  var S = {
    mode: isPageMode() ? "stage" : "launch",
    mood: "idle",
    you: "",
    said: "",
    gates: initialGates(),
    verdict: "Ask me something. I will show every gate it passes.",
    totalMs: 0,
    status: "All 9 gates on standby",
    note: null,
    pending: [],
    badge: 0,
    home: { light: false, door: "Locked", alarm: false, temp: "71°F" },
    locked: false,
    role: detectRole(),
    theme: getInitialTheme(),
    speak: true,
    lang: "en",
    tab: 0,
    lastResult: null
  };

  var subscribers = [];
  var typeTok = 0;
  var tourTok = 0;
  var pollTimer = null;
  var stallTimer = null;
  var moodResetTimer = null;
  var sessionHistory = [];

  function cloneState() {
    return {
      mode: S.mode,
      mood: S.mood,
      you: S.you,
      said: S.said,
      gates: S.gates.map(function (g) { return { state: g.state, ms: g.ms }; }),
      verdict: S.verdict,
      totalMs: S.totalMs,
      status: S.status,
      note: S.note ? { strikes: S.note.strikes, strikeLimit: S.note.strikeLimit, text: S.note.text } : null,
      pending: S.pending.map(function (p) {
        return {
          tool_name: p.tool_name,
          request_id: p.request_id,
          request_hash: p.request_hash,
          timeout_seconds: p.timeout_seconds
        };
      }),
      badge: S.badge,
      home: { light: S.home.light, door: S.home.door, alarm: S.home.alarm, temp: S.home.temp },
      locked: S.locked,
      role: S.role,
      theme: S.theme,
      speak: S.speak,
      lang: S.lang,
      tab: S.tab,
      lastResult: S.lastResult ? Object.assign({}, S.lastResult) : null
    };
  }

  function emit() {
    var snapshot = cloneState();
    for (var i = 0; i < subscribers.length; i++) {
      try {
        subscribers[i](snapshot);
      } catch (err) {
        if (typeof console !== "undefined" && console.error) console.error("Aura subscriber error:", err);
      }
    }
  }

  function subscribe(fn) {
    if (typeof fn !== "function") return function () {};
    subscribers.push(fn);
    try {
      fn(cloneState());
    } catch (e) {}
    return function unsubscribe() {
      var idx = subscribers.indexOf(fn);
      if (idx !== -1) subscribers.splice(idx, 1);
    };
  }

  function formatTime(ms) {
    if (typeof ms !== "number" || isNaN(ms) || ms <= 0) return "";
    if (ms < 1000) {
      return ms < 10 ? ms.toFixed(2) + " ms" : (ms < 100 ? ms.toFixed(1) + " ms" : Math.round(ms) + " ms");
    }
    return (ms / 1000).toFixed(1) + " s";
  }

  function getCsrfToken() {
    if (typeof api !== "undefined" && api.getCsrfToken) return api.getCsrfToken();
    if (typeof document !== "undefined") {
      var meta = document.querySelector('meta[name="csrf-token"]');
      if (meta) return meta.getAttribute("content") || "";
    }
    return "";
  }

  function apiPost(url, body) {
    if (typeof api !== "undefined" && api.post) {
      return api.post(url, body);
    }
    if (typeof fetch === "undefined") {
      return Promise.reject(new Error("fetch unavailable"));
    }
    var headers = {
      "Content-Type": "application/json",
      "Accept": "application/json"
    };
    var token = getCsrfToken();
    if (token) headers["X-CSRF-Token"] = token;
    return fetch(url, {
      method: "POST",
      headers: headers,
      credentials: "same-origin",
      body: JSON.stringify(body || {})
    }).then(function (res) {
      if (!res.ok) {
        return res.json().catch(function () { return {}; }).then(function (err) {
          var e = new Error((err && err.error) || "Request failed (" + res.status + ")");
          e.status = res.status;
          return Promise.reject(e);
        });
      }
      return res.json();
    });
  }

  function apiGet(url) {
    if (typeof api !== "undefined" && api.get) {
      return api.get(url);
    }
    if (typeof fetch === "undefined") {
      return Promise.reject(new Error("fetch unavailable"));
    }
    return fetch(url, {
      method: "GET",
      headers: { "Accept": "application/json" },
      credentials: "same-origin"
    }).then(function (res) {
      if (!res.ok) {
        return res.json().catch(function () { return {}; }).then(function (err) {
          var e = new Error((err && err.error) || "Request failed (" + res.status + ")");
          e.status = res.status;
          return Promise.reject(e);
        });
      }
      return res.json();
    });
  }

  /* --------------------------------------------------------------------------
     Single Subtitle Writer (Cancellable Token, Prefix Slicing)
     -------------------------------------------------------------------------- */
  function cancelSpeech() {
    if (typeof window !== "undefined" && window.speechSynthesis) {
      try {
        window.speechSynthesis.cancel();
      } catch (e) {}
    }
  }

  function speakText(text) {
    if (!S.speak || typeof window === "undefined" || !window.speechSynthesis) return;
    try {
      window.speechSynthesis.cancel();
      if (!text) return;
      var u = new SpeechSynthesisUtterance(text);
      u.rate = 1.0;
      u.pitch = 1.05;
      if (S.lang === "hi") {
        u.lang = "hi-IN";
      } else {
        u.lang = "en-US";
      }
      var voices = window.speechSynthesis.getVoices();
      if (voices && voices.length) {
        for (var i = 0; i < voices.length; i++) {
          var v = voices[i];
          if (S.lang === "hi" && v.lang && v.lang.indexOf("hi") !== -1) {
            u.voice = v;
            break;
          } else if (S.lang === "en" && v.lang && v.lang.indexOf("en") !== -1) {
            if (v.name && (v.name.indexOf("Natural") !== -1 || v.name.indexOf("Google") !== -1 || v.name.indexOf("David") !== -1)) {
              u.voice = v;
              break;
            }
          }
        }
      }
      window.speechSynthesis.speak(u);
    } catch (e) {}
  }

  function say(text, you) {
    var tk = ++typeTok;
    if (you !== undefined && you !== null) {
      S.you = you;
      recordHistory("user", you);
    }
    if (!text) {
      S.said = "";
      emit();
      return Promise.resolve();
    }
    recordHistory("assistant", text);
    speakText(text);

    return new Promise(function (resolve) {
      var len = text.length;
      var i = 0;
      var step = Math.max(1, Math.floor(len / 35));
      var interval = Math.max(16, Math.min(32, Math.floor(650 / (len || 1))));

      S.said = "";
      emit();

      var timer = setInterval(function () {
        if (tk !== typeTok) {
          clearInterval(timer);
          resolve();
          return;
        }
        i += step;
        if (i >= len) {
          i = len;
          S.said = text;
          clearInterval(timer);
          emit();
          resolve();
        } else {
          S.said = text.slice(0, i);
          emit();
        }
      }, interval);
    });
  }

  function recordHistory(role, text) {
    if (!text || typeof text !== "string") return;
    sessionHistory.push({
      role: role,
      text: text,
      ts: Date.now()
    });
    if (sessionHistory.length > 20) {
      sessionHistory.shift();
    }
  }

  function getHistory() {
    return sessionHistory.slice();
  }

  /* --------------------------------------------------------------------------
     State Modifiers
     -------------------------------------------------------------------------- */
  function setMood(key) {
    if (!key || S.mood === key) return;
    S.mood = key;
    if (moodResetTimer) {
      clearTimeout(moodResetTimer);
      moodResetTimer = null;
    }
    emit();
  }

  function setStatusText(txt) {
    S.status = txt || "";
    emit();
  }

  function setRole(r) {
    S.role = r === "guest" ? "guest" : "admin";
    updateBadge();
    emit();
  }

  function setLanguage(l) {
    S.lang = l === "hi" ? "hi" : "en";
    emit();
    say(T[S.lang].hi(S.role));
  }

  function setSpeaker(enabled) {
    S.speak = Boolean(enabled);
    if (!S.speak) cancelSpeech();
    emit();
  }

  function setTab(idx) {
    S.tab = Number(idx) || 0;
    emit();
  }

  function setMode(m) {
    if (isPageMode() && m !== "stage") return;
    if (S.mode === m) return;
    S.mode = m;
    if (m !== "stage") cancelSpeech();
    emit();
  }

  function updateBadge() {
    if (S.role === "admin") {
      S.badge = S.pending.length;
    } else {
      S.badge = 0;
    }
  }

  function syncApprovals(list) {
    S.pending = Array.isArray(list) ? list.slice() : [];
    updateBadge();
    emit();
  }

  function syncLockedState(on) {
    S.locked = Boolean(on);
    if (S.locked) {
      setMood("off");
      S.status = "Account locked";
      S.note = { strikes: 3, strikeLimit: 3, text: "Locked. An admin must release it." };
    } else {
      setMood("idle");
      S.status = "All 9 gates on standby";
      S.note = null;
    }
    emit();
  }

  function resetGates() {
    S.gates = initialGates();
    S.verdict = "";
    S.totalMs = 0;
    S.note = null;
    emit();
  }

  function updateHome(key, val) {
    if (key in S.home) {
      S.home[key] = val;
      emit();
    }
  }

  function updateHomeFromTool(toolName, args, result) {
    if (!toolName) return;
    if (toolName === "turn_light_on") {
      updateHome("light", true);
    } else if (toolName === "turn_light_off") {
      updateHome("light", false);
    } else if (toolName === "unlock_door" || toolName === "unlock_front_door") {
      updateHome("door", "Unlocked");
    } else if (toolName === "lock_door" || toolName === "lock_front_door") {
      updateHome("door", "Locked");
    } else if (toolName === "activate_alarm" || toolName === "sound_alarm") {
      updateHome("alarm", true);
    } else if (toolName === "deactivate_alarm") {
      updateHome("alarm", false);
    }
  }

  function fetchHardwareStatus() {
    return apiGet("/api/hardware/status")
      .then(function (data) {
        if (!data || typeof data !== "object") return;
        var hw = data.hardware || data;
        if (typeof hw.light === "boolean") S.home.light = hw.light;
        if (typeof hw.door === "string") S.home.door = hw.door;
        if (typeof hw.alarm === "boolean") S.home.alarm = hw.alarm;
        if (hw.temperature !== undefined) S.home.temp = String(hw.temperature);
        emit();
      })
      .catch(function () {});
  }

  /* --------------------------------------------------------------------------
     Theme Management
     -------------------------------------------------------------------------- */
  function toggleTheme() {
    var next = S.theme === "dark" ? "light" : "dark";
    setTheme(next);
  }

  function setTheme(t) {
    var nextTheme = t === "light" ? "light" : "dark";
    S.theme = nextTheme;
    if (typeof document !== "undefined") {
      document.documentElement.setAttribute("data-theme", nextTheme);
    }
    if (typeof localStorage !== "undefined") {
      try {
        localStorage.setItem("aegis_theme", nextTheme);
      } catch (e) {}
    }
    if (typeof window !== "undefined") {
      window.dispatchEvent(new CustomEvent("aegis:themechange", { detail: { theme: nextTheme } }));
    }
    emit();
  }

  if (typeof window !== "undefined") {
    window.addEventListener("aegis:themechange", function (ev) {
      var t = ev && ev.detail && ev.detail.theme;
      if (t && (t === "light" || t === "dark") && S.theme !== t) {
        S.theme = t;
        emit();
      }
    });
    if (typeof MutationObserver !== "undefined" && typeof document !== "undefined") {
      var themeObserver = new MutationObserver(function () {
        var cur = document.documentElement.getAttribute("data-theme");
        if (cur && (cur === "light" || cur === "dark") && S.theme !== cur) {
          S.theme = cur;
          emit();
        }
      });
      themeObserver.observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme"] });
    }
  }

  /* --------------------------------------------------------------------------
     Cleaners
     -------------------------------------------------------------------------- */
  function cleanReason(raw) {
    if (!raw || typeof raw !== "string") return "Security check failed.";
    var s = raw;
    s = s.replace(/^\[[^\]]+\]\s*/i, "");
    s = s.replace(/^(Gate\s*\d+\s*[-:]?\s*)+/gi, "");
    s = s.replace(/^(Injection scan|Intent lock|Local model|Role permissions|Parameter bounds|Rate limits|Human approval|Hardware execution|Leak scan)[:\s-]*/gi, "");
    s = s.replace(/^(Reason|Error|Warning)[:\s-]*/gi, "");
    s = s.replace(/\(via\s+[^\)]+\)/gi, "");
    s = s.replace(/INJ-\d+\s*/gi, "");
    s = s.replace(/instruction_override\s*/gi, "Attempt to override system instructions.");
    s = s.replace(/\s+/g, " ").trim();
    if (s.length > 0) s = s.charAt(0).toUpperCase() + s.slice(1);
    if (!/[.!?]$/.test(s)) s += ".";
    return s;
  }

  function cleanReply(reply) {
    if (!reply || typeof reply !== "string") return "";
    return reply
      .replace(/^(AegisAgent|Assistant|Aura):\s*/i, "")
      .replace(/\[(?:INFO|DECISION|TOOL):[^\]]*\]/g, "")
      .trim();
  }

  /* --------------------------------------------------------------------------
     Core Send & Poll Engine (Only Owner)
     -------------------------------------------------------------------------- */
  function send(text) {
    var rawText = (typeof text === "string" ? text : "").trim();
    if (!rawText) return Promise.resolve();

    if (S.locked) {
      say(T[S.lang].lock);
      return Promise.resolve();
    }

    // Cancel in-flight polling or speech
    if (pollTimer) {
      clearInterval(pollTimer);
      pollTimer = null;
    }
    if (stallTimer) {
      clearTimeout(stallTimer);
      stallTimer = null;
    }
    if (moodResetTimer) {
      clearTimeout(moodResetTimer);
      moodResetTimer = null;
    }
    cancelSpeech();

    // Reset gates & set thinking state
    S.gates = initialGates();
    S.you = rawText;
    S.said = "";
    S.verdict = "";
    S.totalMs = 0;
    S.mood = "think";
    S.status = "Working...";
    S.note = null;
    emit();

    return apiPost("/api/console/send", { text: rawText })
      .then(function (data) {
        if (!data || (!data.request_id && !data.id && !data.req_id)) {
          setMood("block");
          setStatusText("Request failed");
          say("Failed to dispatch request to the gateway.");
          return;
        }
        var reqId = data.request_id || data.id || data.req_id;
        startPolling(reqId, Date.now());
      })
      .catch(function (err) {
        setMood("block");
        setStatusText("Network error");
        say("Error connecting to Aegis gateway.");
      });
  }

  function startPolling(reqId, startTime) {
    var lastKnownStage = null;
    var lastChangeTime = Date.now();

    pollTimer = setInterval(function () {
      if (Date.now() - startTime > 90000) {
        clearInterval(pollTimer);
        pollTimer = null;
        setMood("block");
        setStatusText("Polling timed out");
        say("Operation timed out while waiting for gate decisions.");
        return;
      }

      apiGet("/api/console/poll/" + encodeURIComponent(reqId))
        .then(function (data) {
          if (!data) return;

          // Compute step durations and map states
          var steps = Array.isArray(data.steps) ? data.steps : [];
          var activeStage = data.active_stage || null;

          if (activeStage !== lastKnownStage) {
            lastKnownStage = activeStage;
            lastChangeTime = Date.now();
          }

          // Stall detection: 8s with no active_stage change while running
          if (Date.now() - lastChangeTime > 8000 && activeStage && STAGE_TO_GATE[activeStage]) {
            var gNum = STAGE_TO_GATE[activeStage];
            var gName = GATE_NAMES[gNum - 1] || activeStage;
            S.status = "Still working at Gate " + gNum + " - " + gName;
            emit();
          }

          // Live progress updates
          updateLiveGates(steps, activeStage);

          if (data.final || data.status === "completed" || data.status === "complete") {
            clearInterval(pollTimer);
            pollTimer = null;
            var finalData = data.final || data;
            if (!finalData.steps && steps.length) finalData.steps = steps;
            handleResultComplete(finalData, reqId);
          }
        })
        .catch(function () {
          clearInterval(pollTimer);
          pollTimer = null;
          setMood("block");
          setStatusText("Network error");
          say("Error polling gateway decisions.");
        });
    }, 350);
  }

  function computeStepTimes(steps) {
    var res = {};
    if (!steps || !steps.length) return res;

    // Check if real time_ms exists
    var hasNumeric = false;
    steps.forEach(function (s) {
      if (typeof s.time_ms === "number" && s.time_ms > 0) hasNumeric = true;
    });

    if (hasNumeric) {
      steps.forEach(function (s) {
        if (s.stage && typeof s.time_ms === "number") {
          res[s.stage] = s.time_ms;
        }
      });
      return res;
    }

    // Otherwise derive from consecutive step timestamps
    var stageStarts = {};
    steps.forEach(function (s) {
      if (!s.stage) return;
      var ts = s.timestamp ? Date.parse(s.timestamp) : 0;
      if (!ts) return;
      var st = String(s.status || "").toLowerCase();
      if (st === "running" && !stageStarts[s.stage]) {
        stageStarts[s.stage] = ts;
      } else if ((st === "pass" || st === "block" || st === "stop" || st === "deny") && stageStarts[s.stage]) {
        var diff = Math.max(0.1, ts - stageStarts[s.stage]);
        res[s.stage] = diff;
      }
    });

    return res;
  }

  function updateLiveGates(steps, activeStage) {
    var newGates = initialGates();
    var stepTimes = computeStepTimes(steps);

    steps.forEach(function (s) {
      if (!s.stage || !STAGE_TO_GATE[s.stage]) return;
      var gIdx = STAGE_TO_GATE[s.stage] - 1;
      var st = String(s.status || "").toLowerCase();
      if (st === "pass" || st === "ok" || st === "allow") {
        newGates[gIdx].state = "pass";
        newGates[gIdx].ms = formatTime(s.time_ms || stepTimes[s.stage]);
      } else if (st === "skip" || st === "not_needed") {
        newGates[gIdx].state = "skip";
        newGates[gIdx].ms = "";
      } else if (st === "block" || st === "stop" || st === "deny" || st === "error") {
        newGates[gIdx].state = "stop";
        newGates[gIdx].ms = "";
      }
    });

    if (activeStage && STAGE_TO_GATE[activeStage]) {
      var actIdx = STAGE_TO_GATE[activeStage] - 1;
      newGates[actIdx].state = "active";
      newGates[actIdx].ms = "";
      S.status = "Gate " + (actIdx + 1) + " of 9: " + GATE_NAMES[actIdx];
    } else {
      S.status = "Working...";
    }

    S.gates = newGates;
    emit();
  }

  function handleResultComplete(data, reqId) {
    var dec = String(data.decision || "BLOCK").toUpperCase();
    var steps = Array.isArray(data.steps) ? data.steps : [];
    var stepTimes = computeStepTimes(steps);

    var totalMs = 0;
    Object.keys(stepTimes).forEach(function (k) {
      if (typeof stepTimes[k] === "number") totalMs += stepTimes[k];
    });
    steps.forEach(function (s) {
      if (typeof s.time_ms === "number") totalMs += s.time_ms;
    });
    S.totalMs = totalMs;

    var newGates = initialGates();

    if (dec === "ALLOW" || dec === "DIRECT_ALLOW") {
      setMood("allow");
      var passCount = 0;
      var skipCount = 0;

      steps.forEach(function (s) {
        if (!s.stage || !STAGE_TO_GATE[s.stage]) return;
        var gIdx = STAGE_TO_GATE[s.stage] - 1;
        var st = String(s.status || "").toLowerCase();
        if (st === "pass" || st === "ok" || st === "allow") {
          newGates[gIdx].state = "pass";
          newGates[gIdx].ms = formatTime(s.time_ms || stepTimes[s.stage]);
          passCount++;
        } else if (st === "skip" || st === "not_needed") {
          newGates[gIdx].state = "skip";
          newGates[gIdx].ms = "";
          skipCount++;
        }
      });

      // Default any unreached gate to skip
      for (var i = 0; i < 9; i++) {
        if (newGates[i].state === "none") {
          newGates[i].state = "skip";
          skipCount++;
        }
      }

      S.gates = newGates;
      S.verdict = "Allowed. " + passCount + " of 9 gates checked, " + skipCount + " not needed.";
      setStatusText("Done");

      if (data.tool_called) {
        updateHomeFromTool(data.tool_called, data.tool_args, data.tool_result);
      }

      var reply = cleanReply(data.reply || (data.tool_result && data.tool_result.text) || T[S.lang].ok);
      say(reply);

      S.lastResult = {
        decision: "ALLOW",
        reply: reply,
        totalMs: totalMs,
        steps: steps
      };

      moodResetTimer = setTimeout(function () {
        if (S.mood === "allow") setMood("idle");
      }, 4000);

    } else if (dec === "BLOCK" || dec === "DENY" || dec === "ERROR") {
      setMood("block");

      var stopStage = data.stopped_at || data.stage || "detection";
      var stopIdx = (STAGE_TO_GATE[stopStage] ? STAGE_TO_GATE[stopStage] : 1) - 1;

      for (var j = 0; j < 9; j++) {
        if (j < stopIdx) {
          newGates[j].state = "pass";
          newGates[j].ms = formatTime(stepTimes[Object.keys(STAGE_TO_GATE)[j]]);
        } else if (j === stopIdx) {
          newGates[j].state = "stop";
          newGates[j].ms = "";
        } else {
          newGates[j].state = "skip";
          newGates[j].ms = "";
        }
      }
      S.gates = newGates;

      var reason = cleanReason(data.reason || data.error);
      var gNum = stopIdx + 1;
      var gName = GATE_NAMES[stopIdx] || ("Gate " + gNum);

      S.verdict = "Stopped at Gate " + gNum + " - " + gName + ". " + (stopIdx === 0 ? "Attack detected: prompt injection." : "Access denied by security policy.");
      setStatusText("Stopped at Gate " + gNum + " - " + gName);

      var strikes = (typeof data.strikes === "number" && data.strikes > 0) ? data.strikes : 1;
      var strikeLimit = typeof data.strike_limit === "number" ? data.strike_limit : 3;

      if (strikes >= strikeLimit) {
        S.locked = true;
        setMood("off");
        S.note = { strikes: strikes, strikeLimit: strikeLimit, text: "Your account is quarantined. An admin must release it." };
        say(T[S.lang].lock);
      } else {
        S.note = { strikes: strikes, strikeLimit: strikeLimit, text: "Warning " + strikes + " of " + strikeLimit };
        var spokenBlock = (stopIdx === 0)
          ? "That message looked like an attempt to override my rules, so I stopped. This is warning " + strikes + " of " + strikeLimit + "."
          : "Blocked at Gate " + gNum + ", " + gName + ". " + reason;
        say(spokenBlock);
      }

      S.lastResult = {
        decision: "BLOCK",
        gateNum: gNum,
        reason: reason,
        strikes: strikes
      };

      moodResetTimer = setTimeout(function () {
        if (S.mood === "block" && !S.locked) setMood("idle");
      }, 6000);

    } else if (dec === "WAITING" || dec === "REVIEW") {
      setMood("wait");
      newGates[6].state = "active";
      newGates[6].ms = "";
      S.gates = newGates;

      setStatusText("Gate 7 - Approval: waiting for admin approval");
      S.verdict = "Waiting for an administrator to review this action.";

      var pendingList = Array.isArray(data.pending_approvals) ? data.pending_approvals : [{
        tool_name: data.tool_called || "Privileged action",
        request_id: reqId,
        request_hash: data.request_hash || "",
        timeout_seconds: 60
      }];
      syncApprovals(pendingList);

      var waitMsg = (S.role === "admin")
        ? "This needs your approval. The approval card is ready for you."
        : "This needs an admin to approve. I will tell you when it is decided.";
      say(waitMsg);

      S.lastResult = {
        decision: "WAITING",
        pending: pendingList
      };
    }

    if (typeof window !== "undefined") {
      window.__auraLastResult = S.lastResult;
    }
    emit();
  }

  /* --------------------------------------------------------------------------
     Approval & Quarantine Actions
     -------------------------------------------------------------------------- */
  function decideApproval(reqId, reqHash, approved) {
    if (S.role !== "admin") {
      say("Only an administrator can approve or deny actions.");
      return Promise.reject(new Error("Admin required"));
    }

    return apiPost("/api/approvals/decide", {
      request_id: reqId,
      request_hash: reqHash || "",
      approved: Boolean(approved)
    }).then(function () {
      // Remove decided item from pending
      S.pending = S.pending.filter(function (p) { return p.request_id !== reqId; });
      updateBadge();

      if (approved) {
        setMood("allow");
        S.gates[6].state = "pass";
        S.gates[7].state = "pass";
        S.gates[8].state = "pass";
        S.verdict = "Approved by the admin. Gates 7 to 9 passed.";
        setStatusText("Done");
        say("Approved by a human operator. Action completed.");
        moodResetTimer = setTimeout(function () {
          if (!S.pending.length) setMood("idle");
        }, 4000);
      } else {
        setMood("block");
        S.gates[6].state = "stop";
        S.verdict = "Denied by the admin at Gate 7.";
        setStatusText("Stopped at Gate 7 - Approval");
        say("Denied by a human operator. Nothing was sent to the device.");
        moodResetTimer = setTimeout(function () {
          setMood("idle");
        }, 5000);
      }
      emit();
    });
  }

  function releaseQuarantine() {
    return apiPost("/api/console/release_quarantine", {})
      .then(function () {
        S.locked = false;
        S.note = null;
        setMood("idle");
        resetGates();
        setStatusText("All 9 gates on standby");
        say("Account released. I am back on duty.");
        emit();
      });
  }

  /* --------------------------------------------------------------------------
     Local Skills (No Model Calls)
     -------------------------------------------------------------------------- */
  function tour() {
    var tk = ++tourTok;
    resetGates();
    setMood("idle");
    S.note = null;
    S.you = "Tour the gates";
    setStatusText("Tour the gates");
    emit();

    var i = 0;
    function nextGate() {
      if (tk !== tourTok) return;
      if (i < 9) {
        S.gates[i].state = "active";
        setStatusText("Gate " + (i + 1) + " of 9: " + GATE_NAMES[i]);
        emit();
        say(GATE_NAMES[i] + ". " + GATE_HINTS[i]).then(function () {
          if (tk !== tourTok) return;
          S.gates[i].state = "pass";
          i++;
          setTimeout(nextGate, 300);
        });
      } else {
        setMood("allow");
        say("That was all nine gates. Ask me anything.").then(function () {
          setTimeout(function () {
            if (S.mood === "allow") setMood("idle");
          }, 3000);
        });
      }
    }
    nextGate();
  }

  function whyBlocked() {
    if (!S.lastResult || S.lastResult.decision !== "BLOCK") {
      say("Nothing was blocked yet. Send me something and I will show you.", "Why was I blocked?");
      return;
    }
    setMood("block");
    say("Gate " + S.lastResult.gateNum + ", " + (GATE_NAMES[S.lastResult.gateNum - 1] || "") + ", stopped it. " + (S.lastResult.reason || ""), "Why was I blocked?");
  }

  function showLimits() {
    say("I find known attack patterns, not every attack. Intent lock works on English only for now. My test results use mocked models. My audit log shows tampering, it does not prevent it.", "What can't you do?");
  }

  function showStatus() {
    var pCount = S.pending.length;
    var lightTxt = S.home.light ? "on" : "off";
    var doorTxt = S.home.door.toLowerCase();
    say("Model is ready. " + pCount + " approval" + (pCount === 1 ? "" : "s") + " waiting. Light is " + lightTxt + " and the door is " + doorTxt + ".", "My status");
  }

  /* --------------------------------------------------------------------------
     Initialization
     -------------------------------------------------------------------------- */
  function init() {
    fetchHardwareStatus();
    if (isPageMode()) {
      S.mode = "stage";
      setTimeout(function () {
        say(T[S.lang].hi(S.role));
      }, 500);
    }
  }

  if (typeof document !== "undefined") {
    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", init);
    } else {
      init();
    }
  }

  /* --------------------------------------------------------------------------
     Public Engine API
     -------------------------------------------------------------------------- */
  var CoreAPI = {
    subscribe: subscribe,
    getState: cloneState,
    send: send,
    say: say,
    tour: tour,
    whyBlocked: whyBlocked,
    showLimits: showLimits,
    showStatus: showStatus,
    decideApproval: decideApproval,
    releaseQuarantine: releaseQuarantine,
    setMood: setMood,
    syncApprovals: syncApprovals,
    syncLockedState: syncLockedState,
    setTheme: setTheme,
    toggleTheme: toggleTheme,
    setMode: setMode,
    setRole: setRole,
    setLanguage: setLanguage,
    setSpeaker: setSpeaker,
    setTab: setTab,
    cancelSpeech: cancelSpeech,
    formatTime: formatTime,
    cleanReason: cleanReason,
    cleanReply: cleanReply,
    getHistory: getHistory,
    fetchHardwareStatus: fetchHardwareStatus,
    STAGE_TO_GATE: STAGE_TO_GATE,
    GATE_NAMES: GATE_NAMES,
    GATE_HINTS: GATE_HINTS
  };

  if (typeof window !== "undefined") {
    window.AuraCore = CoreAPI;
  }
  if (typeof module !== "undefined" && module.exports) {
    module.exports = CoreAPI;
  }
})();
