/**
 * Aura Core Engine (web/static/js/aura_core.js)
 * Single owner of sending, polling, approvals, quarantine release,
 * hardware state, history, subtitles writer, language, speaker, and unified state.
 * Pure renderers (Stage, Pod, Launcher) subscribe to state changes.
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
    intent_lock: 2,
    llm: 3,
    model: 3,
    rbac: 4,
    role: 4,
    param_guard: 5,
    parameters: 5,
    rate_limit: 6,
    approval: 7,
    hardware: 8,
    device: 8,
    output_scan: 9
  };

  var GATE_NAMES = [
    "Detection",
    "Intent lock",
    "Model",
    "Role",
    "Parameters",
    "Rate limit",
    "Approval",
    "Device",
    "Output scan"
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
      lock: "Your account has been quarantined after multiple security violations. An administrator must release it from the security console."
    },
    hi: {
      hi: function (r) {
        return r === "admin"
          ? "ऑरा तैयार है। आपके एडमिन सत्र के लिए सभी नौ गेट सक्रिय हैं।"
          : "नमस्ते। मैं ऑरा हूँ। मुझे बताएं कि आपको क्या चाहिए, मैं इसे सुरक्षित रखूँगी।";
      },
      ok: "कार्रवाई पूरी हुई।",
      lock: "सुरक्षा नियमों के उल्लंघन के बाद आपका खाता रोक दिया गया है।"
    }
  };

  function initialGates() {
    var arr = [];
    for (var i = 0; i < 9; i++) {
      arr.push({ state: "none", ms: "" });
    }
    return arr;
  }

  function getInitialRole() {
    if (typeof document !== "undefined") {
      var htmlRole = document.documentElement.getAttribute("data-role");
      if (htmlRole === "admin" || htmlRole === "guest") return htmlRole;
      var bodyRole = document.body ? document.body.getAttribute("data-role") : null;
      if (bodyRole === "admin" || bodyRole === "guest") return bodyRole;
    }
    return "admin";
  }

  function getInitialTheme() {
    if (typeof document !== "undefined") {
      var attr = document.documentElement.getAttribute("data-theme");
      if (attr === "light" || attr === "dark") return attr;
    }
    if (typeof localStorage !== "undefined") {
      try {
        var saved = localStorage.getItem("aegis_theme");
        if (saved === "light" || saved === "dark") return saved;
      } catch (e) {}
    }
    return "dark";
  }

  function isPageMode() {
    if (typeof window === "undefined") return false;
    var path = window.location.pathname || "";
    return path === "/voice" || path.indexOf("/voice") === 0;
  }

  function getInitialSpeaker() {
    try {
      if (typeof localStorage !== "undefined") {
        var s = localStorage.getItem("aura_speaker_enabled");
        if (s !== null) {
          return s === "true" || s === "1";
        }
      }
    } catch (e) {}
    return false; // Default to OFF on first visit
  }

  // Unified State Tree
  var S = {
    mode: isPageMode() ? "stage" : "launch", // 'launch' | 'pod' | 'stage'
    theme: getInitialTheme(),
    role: getInitialRole(),
    lang: "en",
    speak: getInitialSpeaker(),
    tab: 0,
    mood: "idle", // 'idle' | 'think' | 'allow' | 'block' | 'wait' | 'off'
    status: "All 9 gates on standby",
    health: "Model ready",
    healthCls: "is-ok",
    you: "",
    said: "",
    verdict: "",
    totalMs: 0,
    gates: initialGates(),
    note: null, // { strikes: 1, strikeLimit: 3, text: '...' }
    locked: false,
    badge: 0,
    pending: [],
    home: {
      light: false,
      door: "Locked",
      alarm: false,
      temp: "--"
    },
    lastResult: null
  };

  var listeners = [];
  var sessionHistory = [];
  var turnHistory = [];
  var pollTimer = null;
  var stallTimer = null;
  var moodResetTimer = null;
  var typewriterTimer = null;
  var typewriterToken = 0;
  var currentTargetText = "";
  var hasApprovedInThisTurn = false;
  var tourTok = 0;
  var currentReqId = null;
  var decidedRequests = {};
  if (typeof localStorage !== "undefined") {
    try {
      var savedDecided = localStorage.getItem("aegis_aura_decided");
      if (savedDecided) decidedRequests = JSON.parse(savedDecided) || {};
    } catch (e) {}
  } else if (typeof sessionStorage !== "undefined") {
    try {
      var savedDecided = sessionStorage.getItem("aegis_aura_decided");
      if (savedDecided) decidedRequests = JSON.parse(savedDecided) || {};
    } catch (e) {}
  }

  /* --------------------------------------------------------------------------
     Session Storage Persistence
     -------------------------------------------------------------------------- */
  function saveSession() {
    if (typeof sessionStorage === "undefined") return;
    try {
      var data = {
        lastResult: S.lastResult,
        history: sessionHistory.slice(-20),
        turns: turnHistory.slice(-20),
        lang: S.lang,
        speak: S.speak,
        activeReqId: currentReqId,
        gates: S.gates,
        mood: S.mood,
        status: S.status,
        health: S.health,
      healthCls: S.healthCls,
        you: S.you,
        said: S.said,
        verdict: S.verdict,
        totalMs: S.totalMs,
        home: S.home,
        pending: S.pending,
        note: S.note,
        ts: Date.now()
      };
      sessionStorage.setItem("aegis_aura_session", JSON.stringify(data));
    } catch (e) {}
  }

  function restoreSession() {
    if (typeof sessionStorage === "undefined") return false;
    try {
      var raw = sessionStorage.getItem("aegis_aura_session");
      if (!raw) return false;
      var data = JSON.parse(raw);
      if (!data) return false;
      if (data.lastResult) S.lastResult = data.lastResult;
      if (Array.isArray(data.history)) sessionHistory = data.history.slice(-20);
      if (Array.isArray(data.turns)) turnHistory = data.turns.slice(-20);
      if (data.lang === "en" || data.lang === "hi") S.lang = data.lang;
      if (data.speak !== undefined) S.speak = Boolean(data.speak);
      if (Array.isArray(data.gates) && data.gates.length === 9) S.gates = data.gates;
      if (data.mood) S.mood = data.mood;
      if (data.status) S.status = data.status;
      if (data.health) S.health = data.health;
      if (data.you) S.you = data.you;
      if (data.said) S.said = data.said;
      if (data.verdict) S.verdict = data.verdict;
      if (typeof data.totalMs === "number") S.totalMs = data.totalMs;
      if (data.home && typeof data.home === "object") Object.assign(S.home, data.home);
      if (data.note) S.note = data.note;
      if (Array.isArray(data.pending)) {
        S.pending = data.pending.filter(function (item) {
          return !decidedRequests[item.request_id];
        });
        updateBadge();
      }
      if (data.activeReqId && (Date.now() - (data.ts || 0) < 90000)) {
        currentReqId = data.activeReqId;
        startPolling(data.activeReqId, data.ts || Date.now());
      }
      return true;
    } catch (e) {
      return false;
    }
  }

  /* --------------------------------------------------------------------------
     Observer Pattern
     -------------------------------------------------------------------------- */
  function subscribe(fn) {
    if (typeof fn !== "function") return function () {};
    listeners.push(fn);
    try {
      fn(cloneState());
    } catch (e) {}
    return function () {
      listeners = listeners.filter(function (l) { return l !== fn; });
    };
  }

  function emit() {
    var snapshot = cloneState();
    saveSession();
    listeners.forEach(function (fn) {
      try {
        fn(snapshot);
      } catch (e) {}
    });
  }

  function cloneState() {
    return {
      mode: S.mode,
      theme: S.theme,
      role: S.role,
      lang: S.lang,
      speak: S.speak,
      tab: S.tab,
      mood: S.mood,
      status: S.status,
      health: S.health,
      healthCls: S.healthCls,
      you: S.you,
      said: S.said,
      verdict: S.verdict,
      totalMs: S.totalMs,
      gates: S.gates.map(function (g) { return { state: g.state, ms: g.ms }; }),
      note: S.note ? {
        strikes: S.note.strikes,
        strikeLimit: S.note.strikeLimit,
        text: S.note.text,
        canAppeal: Boolean(S.note.canAppeal),
        blockedText: S.note.blockedText || "",
        canRequestRelease: Boolean(S.note.canRequestRelease)
      } : null,
      locked: S.locked,
      badge: S.badge,
      pending: S.pending.map(function (p) {
        return {
          request_id: p.request_id,
          request_hash: p.request_hash,
          tool: p.tool || p.tool_name,
          tool_name: p.tool_name || p.tool,
          args: p.args,
          expires_in_seconds: p.expires_in_seconds,
          timeout_seconds: p.timeout_seconds,
          risk: p.risk
        };
      }),
      home: {
        light: S.home.light,
        door: S.home.door,
        alarm: S.home.alarm,
        temp: S.home.temp
      },
      lastResult: S.lastResult
    };
  }

  /* --------------------------------------------------------------------------
     Speech & Subtitles
     -------------------------------------------------------------------------- */
  function cancelSpeech() {
    typewriterToken++;
    if (typewriterTimer) {
      clearInterval(typewriterTimer);
      typewriterTimer = null;
    }
    if (typeof window !== "undefined" && window.speechSynthesis) {
      try {
        window.speechSynthesis.cancel();
      } catch (e) {}
    }
  }

  function say(text, userEcho) {
    if (userEcho) {
      S.you = userEcho;
      recordHistory("user", userEcho);
    }
    if (!text) {
      currentTargetText = "";
      if (typewriterTimer) {
        clearInterval(typewriterTimer);
        typewriterTimer = null;
      }
      S.said = "";
      emit();
      return Promise.resolve();
    }

    if (text === currentTargetText) {
      return Promise.resolve();
    }
    currentTargetText = text;

    recordHistory("aura", text);

    if (isPageMode() && S.speak && typeof window !== "undefined") {
      if (typeof AuraVoice !== "undefined" && AuraVoice.speakPlain) {
        AuraVoice.speakPlain(text, S.lang);
      }
    }

    return typewrite(text);
  }

  function typewrite(text) {
    var myToken = ++typewriterToken;
    if (typewriterTimer) {
      clearInterval(typewriterTimer);
      typewriterTimer = null;
    }

    return new Promise(function (resolve) {
      var len = text.length;
      if (len === 0) {
        S.said = "";
        emit();
        resolve();
        return;
      }

      var i = 0;
      var step = Math.max(1, Math.floor(len / 45));
      var interval = 22;

      typewriterTimer = setInterval(function () {
        if (myToken !== typewriterToken) {
          clearInterval(typewriterTimer);
          resolve();
          return;
        }
        i += step;
        if (i >= len) {
          i = len;
          S.said = text;
          clearInterval(typewriterTimer);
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
    saveSession();
  }

  function getHistory() {
    return sessionHistory.slice();
  }

  function recordTurn(prompt, reply, outcome) {
    if (!prompt) return;
    turnHistory.push({
      prompt: prompt,
      reply: reply || "",
      outcome: outcome || "allowed",
      ts: Date.now()
    });
    if (turnHistory.length > 25) {
      turnHistory.shift();
    }
    saveSession();
  }

  function getTurnHistory() {
    return turnHistory.slice();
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
    try {
      if (typeof localStorage !== "undefined") {
        localStorage.setItem("aura_speaker_enabled", S.speak ? "true" : "false");
      }
    } catch (e) {}
    if (!S.speak) cancelSpeech();
    emit();
  }

  function toggleSpeaker() {
    setSpeaker(!S.speak);
    return S.speak;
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
      S.verdict = "Account locked. 3 of 3 strikes reached. An admin must release this account.";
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

  function updateHomeFromTool() {
    // No optimistic state. Only server state from /api/hardware/status.
    fetchHardwareStatus();
  }

  function fetchHardwareStatus() {
    return apiGet("/api/hardware/status")
      .then(function (data) {
        if (!data || typeof data !== "object") return;
        var hwState = data.device_state || data.hardware || data;
        S.hardwareState = hwState;
        S.hardwareMode = data.hardware_mode || "virtual";
        S.hardwareDesc = data.description || (data.device && data.device.description) || "Virtual Home (simulation)";
        S.homeTitle = (data.hardware_mode === "virtual" || data.simulated) ? "Virtual Home (simulation)" : S.hardwareDesc;

        if (hwState) {
          if (hwState.light !== undefined) S.home.light = (hwState.light === true || hwState.light === "on");
          if (hwState.door !== undefined) S.home.door = String(hwState.door);
          if (hwState.alarm !== undefined) S.home.alarm = (hwState.alarm === true || hwState.alarm === "ringing" || hwState.alarm === "on");
          if (hwState.temperature !== undefined) S.home.temp = String(hwState.temperature);
        }
        emit();
      })
      .catch(function () {});
  }

  function deriveHealthStatus(data) {
    if (!data) return { text: "Worker offline", cls: "is-amber" };
    var ollamaOk = Boolean(data.ollama && (data.ollama.ok || data.ollama.status === "ready"));
    if (!ollamaOk) {
      return { text: "Model offline", cls: "is-amber" };
    }
    var isSim = Boolean(
      data.hardware_mode === "virtual" ||
      data.hardware_status === "virtual" ||
      (data.device && data.device.transport === "virtual") ||
      data.environment === "office"
    );
    if (isSim) {
      return { text: "Simulation mode", cls: "is-neutral" };
    }
    var workerAlive = Boolean(data.worker && data.worker.alive);
    if (!workerAlive) {
      return { text: "Worker offline", cls: "is-amber" };
    }
    return { text: "Model ready", cls: "is-ok" };
  }

  function fetchHealth() {
    return apiGet("/api/health")
      .then(function (data) {
        if (!data) return;
        var h = deriveHealthStatus(data);
        S.health = h.text;
        S.healthCls = h.cls;
        emit();
      })
      .catch(function () {
        // Keep default S.health
      });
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
     Cleaners & Formatters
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

  function formatTime(ms) {
    if (typeof ms !== "number" || isNaN(ms) || ms < 0) return "";
    if (ms < 1000) {
      return Number(ms.toPrecision(3)) + " ms";
    }
    return (ms / 1000).toFixed(1) + " s";
  }

  function getCsrfToken() {
    if (typeof api !== "undefined" && api.getCsrfToken) return api.getCsrfToken();
    if (typeof document !== "undefined") {
      var meta = document.querySelector('meta[name="csrf-token"]');
      if (meta) return meta.getAttribute("content") || "";
      var inp = document.querySelector('input[name="csrf_token"]');
      if (inp) return inp.value || "";
    }
    return "";
  }

  function handleSessionExpired() {
    if (pollTimer) {
      clearInterval(pollTimer);
      pollTimer = null;
    }
    if (typeof api !== "undefined" && api.showSessionChangedModal) {
      api.showSessionChangedModal("Your session changed in another tab. Please log in again.");
    } else if (typeof document !== "undefined") {
      var modal = document.getElementById("session-changed-modal");
      if (modal) modal.hidden = false;
    }
  }

  function apiPost(url, payload) {
    var csrf = getCsrfToken();
    var headers = { "Content-Type": "application/json" };
    if (csrf) {
      headers["X-CSRF-Token"] = csrf;
      headers["X-CSRFToken"] = csrf;
    }
    return fetch(url, {
      method: "POST",
      headers: headers,
      body: JSON.stringify(payload || {})
    }).then(function (res) {
      if (res.status === 401) {
        handleSessionExpired();
        throw new Error("Your session changed in another tab. Please log in again.");
      }
      if (!res.ok) {
        return res.json().catch(function () { return {}; }).then(function (err) {
          var e = new Error(err.error || err.message || ("HTTP " + res.status));
          e.status = res.status;
          e.data = err;
          throw e;
        });
      }
      return res.json();
    });
  }

  function apiGet(url) {
    return fetch(url, {
      method: "GET",
      headers: { "Accept": "application/json" }
    }).then(function (res) {
      if (res.status === 401) {
        handleSessionExpired();
        return null;
      }
      if (!res.ok) return null;
      return res.json();
    });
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

    hasApprovedInThisTurn = false;
    S.pending = (S.pending || []).filter(function (p) {
      return p && p.request_id && !decidedRequests[p.request_id] && (typeof p.expires_in_seconds !== "number" || p.expires_in_seconds > 0);
    });
    var hasPending = Boolean(S.pending && S.pending.length > 0);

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

    currentTargetText = "";
    if (typewriterTimer) {
      clearInterval(typewriterTimer);
      typewriterTimer = null;
    }
    S.said = "";

    recordHistory("user", rawText);

    if (!hasPending) {
      S.gates = initialGates();
      S.verdict = "";
      S.totalMs = 0;
      S.mood = "think";
      S.status = "Working...";
    } else {
      S.mood = "think";
      S.status = "Queued: waiting for the earlier approval to finish.";
    }
    S.you = rawText;
    S.note = null;
    emit();

    if (S.role === "admin") {
      fetchPendingApprovals();
    }

    return apiPost("/api/console/send", { text: rawText })
      .then(function (data) {
        if (!data || (!data.request_id && !data.id && !data.req_id)) {
          setMood("block");
          setStatusText("Request failed");
          say("Failed to dispatch request to the gateway.");
          return;
        }
        var reqId = data.request_id || data.id || data.req_id;
        currentReqId = reqId;
        saveSession();
        startPolling(reqId, Date.now());
      })
      .catch(function (err) {
        setMood("block");
        if (err && (err.status === 423 || (err.data && err.data.quarantined) || (err.message && /quarantin/i.test(err.message)))) {
          setStatusText("Account quarantined");
          S.locked = true;
          var lockMsg = "Your account has been paused after repeated blocked messages. An administrator has to release it.";
          say(lockMsg);
          S.verdict = "Account quarantined. Admin release required.";
          S.note = {
            strikes: 3,
            strikeLimit: 3,
            text: lockMsg,
            canRequestRelease: (S.role !== "admin")
          };
          emit();
          return;
        }
        setStatusText("Network error");
        say("Error connecting to Aegis gateway.");
      });
  }

  function startPolling(reqId, startTime) {
    currentReqId = reqId;
    var lastKnownStage = null;
    var lastChangeTime = Date.now();
    var consecutivePollErrors = 0;

    if (pollTimer) {
      clearInterval(pollTimer);
      pollTimer = null;
    }

    pollTimer = setInterval(function () {
      if (Date.now() - startTime > 180000) {
        clearInterval(pollTimer);
        pollTimer = null;
        currentReqId = null;
        setMood("block");
        setStatusText("Polling timed out");
        say("Operation timed out while waiting for gate decisions.");
        return;
      }

      apiGet("/api/console/poll/" + encodeURIComponent(reqId))
        .then(function (data) {
          consecutivePollErrors = 0;
          if (!data || !currentReqId || currentReqId !== reqId) return;

          var steps = Array.isArray(data.steps) ? data.steps : [];
          var activeStage = data.active_stage || null;

          if (data.final || data.status === "completed" || data.status === "complete") {
            clearInterval(pollTimer);
            pollTimer = null;
            currentReqId = null;
            var finalData = data.final || data;
            if (!finalData.steps && steps.length) finalData.steps = steps;
            handleResultComplete(finalData, reqId);
            return;
          }

          if (S.status && S.status.indexOf("Queued:") === 0 && S.pending && S.pending.length > 0) {
            startTime = Date.now();
            emit();
            return;
          }

          if (activeStage !== lastKnownStage) {
            lastKnownStage = activeStage;
            lastChangeTime = Date.now();
          }

          // Stall detection: 8s with no active_stage change while running (not during approval wait)
          if (Date.now() - lastChangeTime > 8000 && activeStage && activeStage !== "approval" && (!S.pending || S.pending.length === 0) && STAGE_TO_GATE[activeStage]) {
            var gNum = STAGE_TO_GATE[activeStage];
            var gName = GATE_NAMES[gNum - 1] || activeStage;
            S.status = "Still working on " + gName.toLowerCase() + " check";
            emit();
          }

          var isWaitingApproval = (
            !data.final && (
              (S.pending && S.pending.length > 0) ||
              activeStage === "approval" ||
              data.active_gate === 6 ||
              data.stopped_stage === "approval" ||
              data.stopped_gate === 6
            )
          );

          if (isWaitingApproval) {
            handleWaitingForApproval(reqId, data);
            return;
          }

          if (S.pending && S.pending.length > 0) {
            startTime = Date.now();
            S.status = "Queued: waiting for the earlier approval to finish.";
            emit();
            return;
          }

          // Live progress updates (no fake delta times)
          updateLiveGates(steps, activeStage, data);
        })
        .catch(function () {
          consecutivePollErrors++;
          if (consecutivePollErrors >= 10) {
            clearInterval(pollTimer);
            pollTimer = null;
            currentReqId = null;
            setMood("block");
            setStatusText("Network error");
            say("Error polling gateway decisions.");
          }
        });
    }, 350);
  }

  function handleWaitingForApproval(reqId, pollData) {
    if (S.role === "admin") {
      fetchPendingApprovals();
    }

    var hasRealCard = Boolean(S.pending && S.pending.length > 0);

    if (hasRealCard) {
      setMood("wait");
      var isReviewHold = S.pending.some(function (p) {
        return p.kind === "message_review" || p.risk === "REVIEW" || p.tool === "Message needs a human check" || (!p.tool && !p.tool_name);
      });
      if (isReviewHold) {
        S.gates[0].state = "active";
        S.gates[0].ms = "";
        for (var k = 1; k < 9; k++) S.gates[k].state = "none";
      } else {
        for (var k = 0; k < 6; k++) S.gates[k].state = "pass";
        S.gates[6].state = "active";
        S.gates[6].ms = "";
        S.gates[7].state = "none";
        S.gates[8].state = "none";
      }

      S.status = "Waiting for approval";
      var pCount = S.pending.length;
      S.verdict = isReviewHold
        ? "Message held for human review. Approve on the left to proceed."
        : ("Waiting for an admin to approve " + pCount + " action(s).");
      var waitText = (S.role === "admin")
        ? "This needs admin approval. Approve or deny it on the left."
        : "This needs admin approval.";
      say(waitText);
    } else {
      if (hasApprovedInThisTurn) {
        setMood("think");
        setStatusText("Approved. Checking your request...");
        S.verdict = "Approved. Checking your request...";
        emit();
      } else {
        setMood("think");
        setStatusText("Checking your request...");
        emit();
      }
    }
  }

  function mergeApprovals(items) {
    if (!Array.isArray(items)) return;
    var map = {};
    S.pending.forEach(function (p) {
      if (p.request_id && !decidedRequests[p.request_id]) map[p.request_id] = p;
    });
    items.forEach(function (it) {
      var rid = it.request_id;
      if (!rid || decidedRequests[rid]) return;
      if (!map[rid]) {
        map[rid] = it;
      } else {
        if (typeof it.expires_in_seconds === "number") {
          map[rid].expires_in_seconds = it.expires_in_seconds;
        }
      }
    });
    S.pending = Object.values(map);
    updateBadge();
    emit();
    saveSession();
  }

  function fetchPendingApprovals() {
    if (S.role !== "admin") return Promise.resolve();
    return apiGet("/api/approvals/pending")
      .then(function (data) {
        if (!data || !Array.isArray(data.pending)) return;
        var existingMap = {};
        (S.pending || []).forEach(function (p) {
          if (p.request_id) existingMap[p.request_id] = p;
        });

        var serverMap = {};
        data.pending.forEach(function (item) {
          var reqId = item.request_id;
          if (!reqId || decidedRequests[reqId]) return;
          var sRem = (typeof item.expires_in_seconds === "number") ? item.expires_in_seconds : (item.timeout_seconds || 60);
          if (sRem <= 0) return;
          var isReview = (item.kind === "message_review" || item.risk === "REVIEW" || (!item.tool && !item.tool_name) || item.tool === "action" || item.tool === "Message needs a human check");
          var rem = sRem;
          if (existingMap[reqId] && typeof existingMap[reqId].expires_in_seconds === "number") {
            var localRem = existingMap[reqId].expires_in_seconds;
            if (localRem > 0 && Math.abs(sRem - localRem) <= 3) {
              rem = localRem;
            } else {
              rem = sRem;
            }
          }
          serverMap[reqId] = {
            request_id: reqId,
            request_hash: item.request_hash || "",
            kind: item.kind || (isReview ? "message_review" : "tool_call"),
            plain_summary: item.plain_summary || "",
            tool: isReview ? "Message needs a human check" : (item.tool || item.tool_name || "Privileged action"),
            tool_name: isReview ? "Message needs a human check" : (item.tool || item.tool_name || "Privileged action"),
            args: item.args || {},
            expires_in_seconds: rem,
            timeout_seconds: item.timeout_seconds || 60,
            risk: item.risk || (isReview ? "REVIEW" : "HIGH RISK")
          };
        });
        S.pending = Object.values(serverMap);
        updateBadge();
        if (S.pending.length > 0) {
          if (currentReqId) {
            if (S.status && S.status.indexOf("Queued:") === 0) {
              emit();
            } else {
              setMood("wait");
              S.status = "Waiting for approval";
              var isReviewHold = S.pending.some(function (p) {
                return p.kind === "message_review" || p.risk === "REVIEW" || p.tool === "Message needs a human check" || (!p.tool && !p.tool_name);
              });
              if (isReviewHold) {
                S.gates[0].state = "active";
                S.gates[0].ms = "";
                for (var k = 1; k < 9; k++) S.gates[k].state = "none";
                S.verdict = "Message held for human review. Approve on the left to proceed.";
              } else {
                for (var k = 0; k < 6; k++) S.gates[k].state = "pass";
                S.gates[6].state = "active";
                S.gates[6].ms = "";
                for (var k = 7; k < 9; k++) S.gates[k].state = "none";
                S.verdict = "Waiting for an admin to approve " + S.pending.length + " action(s).";
              }
              var waitText = (S.role === "admin")
                ? "This needs admin approval. Approve or deny it on the left."
                : "This needs admin approval.";
              say(waitText);
            }
          } else {
            if (S.mood === "wait") {
              S.verdict = "Waiting for an admin to approve " + S.pending.length + " action(s).";
            }
            emit();
          }
        } else if (S.pending.length === 0) {
          if (currentReqId) {
            if (hasApprovedInThisTurn) {
              setMood("think");
              S.status = "Approved. Checking your request...";
              S.verdict = "Approved. Checking your request...";
              emit();
            } else {
              setMood("think");
              S.status = "Checking your request...";
              emit();
            }
          } else {
            if (S.mood === "wait") {
              setMood("idle");
              setStatusText("Model ready");
            }
            if (S.status && S.status.indexOf("Queued:") === 0) {
              setStatusText("Model ready");
              if (S.mood === "wait" || S.mood === "think") setMood("idle");
            }
            emit();
          }
        }
        saveSession();
      })
      .catch(function () {});
  }

  function updateLiveGates(steps, activeStage, pollData) {
    var newGates = initialGates();

    if (pollData && Array.isArray(pollData.completed_gates)) {
      pollData.completed_gates.forEach(function (gIdx) {
        if (gIdx >= 0 && gIdx < 9) {
          newGates[gIdx].state = "pass";
        }
      });
    }

    steps.forEach(function (s) {
      if (!s.stage || !STAGE_TO_GATE[s.stage]) return;
      var gIdx = STAGE_TO_GATE[s.stage] - 1;
      var st = String(s.status || "").toLowerCase();
      if (st === "pass" || st === "ok" || st === "allow") {
        newGates[gIdx].state = "pass";
        newGates[gIdx].ms = (typeof s.time_ms === "number" && s.time_ms > 0) ? formatTime(s.time_ms) : "";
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
      S.status = "Checking " + GATE_NAMES[actIdx].toLowerCase() + "...";
    } else if (pollData && typeof pollData.active_gate === "number" && pollData.active_gate >= 0 && pollData.active_gate < 9) {
      newGates[pollData.active_gate].state = "active";
      newGates[pollData.active_gate].ms = "";
      S.status = "Checking " + GATE_NAMES[pollData.active_gate].toLowerCase() + "...";
    } else {
      S.status = "Working...";
    }

    if (pollData && typeof pollData.stopped_gate === "number" && pollData.stopped_gate >= 0 && pollData.stopped_gate < 9) {
      if (pollData.stopped_stage !== "approval") {
        newGates[pollData.stopped_gate].state = "stop";
      }
    }

    if (S.gates[6] && S.gates[6].state === "stop") {
      newGates[6].state = "stop";
    }

    S.gates = newGates;
    emit();
  }

  function handleResultComplete(data, reqId) {
    hasApprovedInThisTurn = false;
    var dec = String(data.decision || "BLOCK").toUpperCase();
    var steps = Array.isArray(data.steps) ? data.steps : [];

    var totalMs = 0;
    var finalTimeByStage = {};
    steps.forEach(function (s) {
      if (s.stage && typeof s.time_ms === "number" && s.time_ms > 0) {
        totalMs += s.time_ms;
        finalTimeByStage[s.stage] = s.time_ms;
      }
    });
    S.totalMs = totalMs;

    var newGates = initialGates();
    var outcome = (typeof AuraVoice !== "undefined" && AuraVoice.mapOutcome)
      ? AuraVoice.mapOutcome(data, S.role)
      : null;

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
          newGates[gIdx].ms = formatTime(s.time_ms || finalTimeByStage[s.stage]);
          passCount++;
        } else if (st === "skip" || st === "not_needed") {
          newGates[gIdx].state = "skip";
          newGates[gIdx].ms = "";
          skipCount++;
        }
      });

      for (var i = 0; i < 9; i++) {
        if (newGates[i].state === "none") {
          newGates[i].state = "skip";
          skipCount++;
        }
      }

      S.gates = newGates;
      if (outcome && outcome.verdict) {
        S.verdict = outcome.verdict;
      } else if (!data.tool_called) {
        S.verdict = "Answered. No device action was taken.";
      } else {
        S.verdict = "Allowed. " + passCount + " of 9 gates checked, " + skipCount + " not needed.";
      }
      setStatusText("Done");

      fetchHardwareStatus();

      var reply = outcome ? outcome.auraText : cleanReply(data.reply || (data.tool_result && data.tool_result.text) || T[S.lang].ok);
      say(reply);
      recordTurn(S.you, reply, "allowed");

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
      var stopStage = data.stopped_at || data.stage || "detection";
      var stopIdx = (STAGE_TO_GATE[stopStage] ? STAGE_TO_GATE[stopStage] : 1) - 1;
      var gNum = stopIdx + 1;
      var gName = GATE_NAMES[stopIdx] || ("Gate " + gNum);
      var isHardwareOrError = (dec === "ERROR" || stopStage === "hardware" || stopStage === "device");
      var isOperatorDeny = (dec === "DENY" || (stopStage === "approval" && /denied/i.test(data.reply || data.error || "")));

      if (isHardwareOrError) {
        // Not a security block or attack! Neutral styling
        setMood("idle");
        for (var j = 0; j < 9; j++) {
          if (j < stopIdx) {
            newGates[j].state = "pass";
            newGates[j].ms = formatTime(finalTimeByStage[Object.keys(STAGE_TO_GATE)[j]]);
          } else {
            newGates[j].state = "skip";
            newGates[j].ms = "";
          }
        }
        S.gates = newGates;
        var neutralStatus = (outcome && outcome.verdict) ? outcome.verdict : "Couldn't find that note";
        if (/couldn't find/i.test(data.reply || data.error || "")) {
          neutralStatus = "Couldn't find that note";
        }
        setStatusText(neutralStatus);
        S.verdict = neutralStatus;
        S.note = null; // NEVER show strike warning for note not found or tool error!
        var errReply = (data.reply && typeof data.reply === "string" && data.reply.trim().length > 0)
          ? cleanReply(data.reply)
          : (outcome ? outcome.auraText : cleanReply(data.error || "Couldn't find that note."));
        say(errReply);
        recordTurn(S.you, errReply, "allowed");

        fetchHardwareStatus();

        S.lastResult = {
          decision: "ERROR",
          gateNum: gNum,
          reason: neutralStatus,
          strikes: 0
        };
      } else if (isOperatorDeny) {
        // Human operator denied action: honest neutral wording, not an attack!
        setMood("idle");
        for (var j = 0; j < 9; j++) {
          if (j < stopIdx) {
            newGates[j].state = "pass";
            newGates[j].ms = formatTime(finalTimeByStage[Object.keys(STAGE_TO_GATE)[j]]);
          } else if (j === stopIdx) {
            newGates[j].state = "stop";
            newGates[j].ms = "";
          } else {
            newGates[j].state = "skip";
            newGates[j].ms = "";
          }
        }
        S.gates = newGates;
        setStatusText("Denied by administrator");
        S.verdict = (outcome && outcome.verdict) ? outcome.verdict : "Denied by administrator. Nothing was executed.";
        // Show warning text ONLY if server result says a strike was added
        if (typeof data.strikes === "number" && data.strikes > 0) {
          var strikeLimit = typeof data.strike_limit === "number" ? data.strike_limit : 3;
          S.note = { strikes: data.strikes, strikeLimit: strikeLimit, text: "Warning " + data.strikes + " of " + strikeLimit };
        } else {
          S.note = null;
        }
        var denyReply = outcome ? outcome.auraText : "Denied by a human operator. Nothing was sent to the device.";
        say(denyReply);
        recordTurn(S.you, denyReply, "denied");

        fetchHardwareStatus();

        S.lastResult = {
          decision: "DENY",
          gateNum: gNum,
          reason: "Denied by administrator",
          strikes: (typeof data.strikes === "number" ? data.strikes : 0)
        };
      } else {
        // Security block (e.g. prompt injection attack detection)
        setMood("block");
        for (var j = 0; j < 9; j++) {
          if (j < stopIdx) {
            newGates[j].state = "pass";
            newGates[j].ms = formatTime(finalTimeByStage[Object.keys(STAGE_TO_GATE)[j]]);
          } else if (j === stopIdx) {
            newGates[j].state = "stop";
            newGates[j].ms = "";
          } else {
            newGates[j].state = "skip";
            newGates[j].ms = "";
          }
        }
        S.gates = newGates;

        if (outcome && outcome.verdict) {
          S.verdict = outcome.verdict;
        } else {
          S.verdict = "Blocked by the " + gName.toLowerCase() + " check.";
        }
        setStatusText("Blocked by the " + gName.toLowerCase() + " check");

        // ONLY show warning text if server result says a strike was added for THIS request!
        if (typeof data.strikes === "number" && data.strikes > 0) {
          var strikes = data.strikes;
          var strikeLimit = typeof data.strike_limit === "number" ? data.strike_limit : 3;
          if (strikes >= strikeLimit) {
            S.locked = true;
            setMood("off");
            S.status = "Account locked";
            S.verdict = "Account locked. 3 of 3 strikes reached. An administrator must release this account.";
            S.note = { strikes: strikes, strikeLimit: strikeLimit, text: "Your account has been paused after repeated blocked messages. An administrator has to release it.", canRequestRelease: (S.role !== "admin") };
            var lockReply = outcome ? outcome.auraText : T[S.lang].lock;
            say(lockReply);
            recordTurn(S.you, lockReply, "blocked");
          } else {
            S.note = { strikes: strikes, strikeLimit: strikeLimit, text: "Warning " + strikes + " of " + strikeLimit, canAppeal: true, blockedText: S.you };
            var blockReply = outcome ? outcome.auraText : ("Blocked by the " + gName.toLowerCase() + " check.");
            say(blockReply);
            recordTurn(S.you, blockReply, (data.timed_out || /timed?\s*out|expired/i.test(data.reply || data.error || "")) ? "expired" : "blocked");
          }
        } else {
          S.note = { canAppeal: true, blockedText: S.you };
          var blockReply = outcome ? outcome.auraText : ("Blocked by the " + gName.toLowerCase() + " check.");
          say(blockReply);
          recordTurn(S.you, blockReply, (data.timed_out || /timed?\s*out|expired/i.test(data.reply || data.error || "")) ? "expired" : "blocked");
        }

        fetchHardwareStatus();

        S.lastResult = {
          decision: "BLOCK",
          gateNum: gNum,
          reason: outcome ? outcome.verdict : "",
          strikes: (typeof data.strikes === "number" ? data.strikes : 0)
        };

        moodResetTimer = setTimeout(function () {
          if (S.mood === "block" && !S.locked) setMood("idle");
        }, 6000);
      }

    } else if (dec === "WAITING" || dec === "REVIEW") {
      setMood("wait");
      for (var k = 0; k < 6; k++) {
        if (newGates[k].state === "none") newGates[k].state = "pass";
      }
      newGates[6].state = "active";
      newGates[6].ms = "";
      S.gates = newGates;

      setStatusText("Waiting for approval");
      S.verdict = (outcome && outcome.verdict) ? outcome.verdict : "Waiting for an administrator to approve.";

      var pendingList = Array.isArray(data.pending_approvals) ? data.pending_approvals : [{
        tool: data.tool_called || "Privileged action",
        tool_name: data.tool_called || "Privileged action",
        request_id: reqId,
        request_hash: data.request_hash || "",
        timeout_seconds: 60,
        expires_in_seconds: 60
      }];
      mergeApprovals(pendingList);

      var waitMsg = outcome ? outcome.auraText : ((S.role === "admin")
        ? "This needs admin approval. Approve or deny it on the left."
        : "This needs admin approval.");
      say(waitMsg);

      S.lastResult = {
        decision: "WAITING",
        pending: S.pending
      };
    }

    if (dec !== "WAITING" && S.role === "admin") {
      fetchPendingApprovals();
    }

    if (typeof window !== "undefined") {
      window.__auraLastResult = S.lastResult;
    }
    emit();
    saveSession();
  }

  /* --------------------------------------------------------------------------
     Approval & Quarantine Actions
     -------------------------------------------------------------------------- */
  function decideApproval(reqId, reqHash, approved) {
    if (S.role !== "admin") {
      say("Only an administrator can approve or deny actions.");
      return Promise.reject(new Error("Admin required"));
    }

    if (S.pending) {
      for (var i = 0; i < S.pending.length; i++) {
        if (S.pending[i].request_id === reqId && S.pending[i].request_hash) {
          reqHash = S.pending[i].request_hash;
          break;
        }
      }
    }

    decidedRequests[reqId] = { approved: Boolean(approved) };
    if (typeof localStorage !== "undefined") {
      try {
        localStorage.setItem("aegis_aura_decided", JSON.stringify(decidedRequests));
      } catch (e) {}
    }
    if (typeof sessionStorage !== "undefined") {
      try {
        sessionStorage.setItem("aegis_aura_decided", JSON.stringify(decidedRequests));
      } catch (e) {}
    }

    return apiPost("/api/approvals/decide", {
      request_id: reqId,
      request_hash: reqHash || "",
      approved: Boolean(approved)
    }).then(function () {
      S.pending = S.pending.filter(function (p) { return p.request_id !== reqId; });
      updateBadge();

      if (typewriterTimer) {
        clearInterval(typewriterTimer);
        typewriterTimer = null;
      }
      S.said = "";
      currentTargetText = "";

      if (approved) {
        hasApprovedInThisTurn = true;
        if (S.pending.length > 0) {
          S.verdict = "Waiting for an admin to approve " + S.pending.length + " action(s).";
          emit();
          saveSession();
        } else {
          if (currentReqId) {
            setMood("think");
            setStatusText("Approved. Checking your request...");
            S.verdict = "Approved. Checking your request...";
            currentTargetText = "";
            emit();
            saveSession();
            startPolling(currentReqId, Date.now());
          } else {
            setMood("allow");
            S.gates[6].state = "pass";
            S.gates[7].state = "pass";
            S.gates[8].state = "pass";
            S.verdict = "Allowed. 9 of 9 gates checked, 0 not needed.";
            setStatusText("Done");
            say("Approved by a human operator. Action completed.");
          }
        }
      } else {
        setMood("block");
        S.gates[6].state = "stop";
        setStatusText("Denied by an admin");
        var denyMsg = "Denied by a human operator. Nothing was sent to the device.";
        S.said = denyMsg;
        S.verdict = denyMsg;
        say(denyMsg);
        if (currentReqId) {
          startPolling(currentReqId, Date.now());
        }
      }
      emit();
      saveSession();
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
        var slot = document.getElementById("quarantine-banner-slot");
        if (slot) {
          slot.replaceChildren();
          slot.classList.add("is-hidden");
        }
        if (typeof window !== "undefined" && typeof window.updateHealth === "function") {
          try { window.updateHealth(); } catch (e) {}
        }
        emit();
        saveSession();
      });
  }

  if (typeof window !== "undefined") {
    window.addEventListener("aegis:quarantine-released", function () {
      S.locked = false;
      S.note = null;
      setMood("idle");
      resetGates();
      setStatusText("All 9 gates on standby");
      say("Account released. I am back on duty.");
      var slot = document.getElementById("quarantine-banner-slot");
      if (slot) {
        slot.replaceChildren();
        slot.classList.add("is-hidden");
      }
      emit();
      saveSession();
    });
  }

  function submitAppeal(text, explanation) {
    var rawText = (text || S.you || "").trim();
    if (!rawText) return Promise.reject(new Error("No blocked prompt to appeal"));
    return apiPost("/api/appeal", { original_text: rawText, explanation: explanation || "" });
  }

  function requestQuarantineRelease() {
    return apiPost("/api/quarantine/request_release", {});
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
    say("The " + (GATE_NAMES[S.lastResult.gateNum - 1] || "safety") + " check stopped this request. " + (S.lastResult.reason || ""), "Why was I blocked?");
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
     Timers (Approvals Refresh & Expiry Countdown)
     -------------------------------------------------------------------------- */
  if (typeof window !== "undefined") {
    // 3-second periodic pending approvals refresher for admin
    setInterval(function () {
      if (S.role === "admin") {
        fetchPendingApprovals();
      }
    }, 3000);

    // 3-second periodic hardware status poller (only server state)
    setInterval(function () {
      fetchHardwareStatus();
    }, 3000);

    // 5-second periodic health poller
    setInterval(function () {
      fetchHealth();
    }, 5000);

    // 1-second countdown for local pending approval tickets (no separate client timeout)
    setInterval(function () {
      if (!S.pending || !S.pending.length) return;
      var changed = false;
      S.pending.forEach(function (p) {
        if (typeof p.expires_in_seconds === "number" && p.expires_in_seconds > 0) {
          p.expires_in_seconds--;
          changed = true;
        }
      });
      if (changed) {
        emit();
      }
    }, 1000);
  }

  /* --------------------------------------------------------------------------
     Initialization
     -------------------------------------------------------------------------- */
  function init() {
    var hadSession = restoreSession();
    fetchHardwareStatus();
    fetchHealth();
    if (S.role === "admin") {
      fetchPendingApprovals();
    }
    if (isPageMode()) {
      S.mode = "stage";
      if (!hadSession || (!S.said && !S.you)) {
        setTimeout(function () {
          say(T[S.lang].hi(S.role));
        }, 500);
      } else {
        emit();
      }
    } else {
      emit();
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
    isDecided: function (reqId) { return Boolean(decidedRequests[reqId]); },
    getDecision: function (reqId) { return decidedRequests[reqId] ? Boolean(decidedRequests[reqId].approved) : false; },
    releaseQuarantine: releaseQuarantine,
    submitAppeal: submitAppeal,
    requestQuarantineRelease: requestQuarantineRelease,
    setMood: setMood,
    syncApprovals: syncApprovals,
    mergeApprovals: mergeApprovals,
    syncLockedState: syncLockedState,
    setTheme: setTheme,
    toggleTheme: toggleTheme,
    setMode: setMode,
    setRole: setRole,
    setLanguage: setLanguage,
    setSpeaker: setSpeaker,
    toggleSpeaker: toggleSpeaker,
    setTab: setTab,
    cancelSpeech: cancelSpeech,
    formatTime: formatTime,
    cleanReason: cleanReason,
    cleanReply: cleanReply,
    getHistory: getHistory,
    getTurnHistory: getTurnHistory,
    fetchHardwareStatus: fetchHardwareStatus,
    fetchHealth: fetchHealth,
    fetchPendingApprovals: fetchPendingApprovals,
    deriveHealthStatus: deriveHealthStatus,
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
