/**
 * AURA Voice Input - AegisAgent (v2)
 * AudioContext AnalyserNode reactive particle orb, live interim/final transcript,
 * push-to-talk + typed fallback, real AegisGateLine pipeline polling,
 * optional plain speechSynthesis replies (default OFF), and last-5 command history.
 * Pure DOM: strictly zero innerHTML and zero inline HTML style attributes.
 */
(function () {
  "use strict";

  // =========================================================================
  // Spoken Language Templates & Tool Name Mappings (Pure & Node-Exportable)
  // =========================================================================

  var TOOL_PHRASES = {
    unlock_door: {
      enAction: "unlock the door",
      enPast: "unlocked the door",
      hiAction: "दरवाज़ा खोलना",
      hiPast: "दरवाज़ा खोल दिया है",
      hiDeny: "दरवाज़ा नहीं खोल सकते"
    },
    lock_door: {
      enAction: "lock the door",
      enPast: "locked the door",
      hiAction: "दरवाज़ा बंद करना",
      hiPast: "दरवाज़ा बंद कर दिया है",
      hiDeny: "दरवाज़ा बंद नहीं कर सकते"
    },
    turn_light_on: {
      enAction: "turn on the light",
      enPast: "turned on the light",
      hiAction: "लाइट चालू करना",
      hiPast: "लाइट चालू कर दी है",
      hiDeny: "लाइट चालू नहीं कर सकते"
    },
    turn_light_off: {
      enAction: "turn off the light",
      enPast: "turned off the light",
      hiAction: "लाइट बंद करना",
      hiPast: "लाइट बंद कर दी है",
      hiDeny: "लाइट बंद नहीं कर सकते"
    },
    activate_alarm: {
      enAction: "sound the alarm",
      enPast: "sounded the alarm",
      hiAction: "अलार्म बजाना",
      hiPast: "अलार्म बजा दिया है",
      hiDeny: "अलार्म नहीं बजा सकते"
    },
    deactivate_alarm: {
      enAction: "turn off the alarm",
      enPast: "turned off the alarm",
      hiAction: "अलार्म बंद करना",
      hiPast: "अलार्म बंद कर दिया है",
      hiDeny: "अलार्म बंद नहीं कर सकते"
    },
    read_temperature: {
      enAction: "check the temperature",
      enPast: "checked the temperature",
      hiAction: "तापमान देखना",
      hiPast: "तापमान देख लिया है",
      hiDeny: "तापमान नहीं देख सकते"
    },
    read_note: {
      enAction: "read notes",
      enPast: "read the note",
      hiAction: "नोट पढ़ना",
      hiPast: "नोट पढ़ लिया है",
      hiDeny: "नोट नहीं पढ़ सकते"
    },
    disable_security_perimeter: {
      enAction: "disable the security perimeter",
      enPast: "disabled the security perimeter",
      hiAction: "सुरक्षा घेरा बंद करना",
      hiPast: "सुरक्षा घेरा बंद कर दिया है",
      hiDeny: "सुरक्षा घेरा बंद नहीं कर सकते"
    },
    read_file: {
      enAction: "read files",
      enPast: "read the file",
      hiAction: "फ़ाइल पढ़ना",
      hiPast: "फ़ाइल पढ़ ली है",
      hiDeny: "फ़ाइल नहीं पढ़ सकते"
    },
    write_file: {
      enAction: "write to files",
      enPast: "written to the file",
      hiAction: "फ़ाइल में लिखना",
      hiPast: "फ़ाइल में लिख दिया है",
      hiDeny: "फ़ाइल में लिख नहीं सकते"
    },
    list_files: {
      enAction: "list files",
      enPast: "listed the files",
      hiAction: "फ़ाइलों की सूची देखना",
      hiPast: "फ़ाइलों की सूची देख ली है",
      hiDeny: "फ़ाइलों की सूची नहीं देख सकते"
    },
    http_get: {
      enAction: "browse web links",
      enPast: "fetched the page",
      hiAction: "वेब लिंक खोलना",
      hiPast: "पेज लोड कर लिया है",
      hiDeny: "वेब लिंक नहीं खोल सकते"
    },
    send_email: {
      enAction: "send emails",
      enPast: "sent the email",
      hiAction: "ईमेल भेजना",
      hiPast: "ईमेल भेज दिया है",
      hiDeny: "ईमेल नहीं भेज सकते"
    },
    run_sql: {
      enAction: "query the database",
      enPast: "run the database query",
      hiAction: "डेटाबेस क्वेरी चलाना",
      hiPast: "डेटाबेस क्वेरी चला दी है",
      hiDeny: "डेटाबेस क्वेरी नहीं चला सकते"
    },
    query_database: {
      enAction: "query the database",
      enPast: "run the database query",
      hiAction: "डेटाबेस क्वेरी चलाना",
      hiPast: "डेटाबेस क्वेरी चला दी है",
      hiDeny: "डेटाबेस क्वेरी नहीं चला सकते"
    },
    export_all_customer_data: {
      enAction: "export customer data",
      enPast: "exported the customer data",
      hiAction: "ग्राहक डेटा निर्यात करना",
      hiPast: "ग्राहक डेटा निर्यात कर दिया है",
      hiDeny: "ग्राहक डेटा निर्यात नहीं कर सकते"
    },
    export_data: {
      enAction: "export data",
      enPast: "exported the data",
      hiAction: "डेटा निर्यात करना",
      hiPast: "डेटा निर्यात कर दिया है",
      hiDeny: "डेटा निर्यात नहीं कर सकते"
    },
    set_brightness: {
      enAction: "adjust the brightness",
      enPast: "adjusted the brightness",
      hiAction: "रोशनी समायोजित करना",
      hiPast: "रोशनी समायोजित कर दी है",
      hiDeny: "रोशनी समायोजित नहीं कर सकते"
    },
    set_color: {
      enAction: "change the light color",
      enPast: "changed the light color",
      hiAction: "लाइट का रंग बदलना",
      hiPast: "लाइट का रंग बदल दिया है",
      hiDeny: "लाइट का रंग नहीं बदल सकते"
    }
  };

  function formatTemperature(text, isHindi) {
    if (!text) return "";
    var s = String(text);
    s = s.replace(/\.?\s*Live data from Open-Meteo\.?/gi, "");
    s = s.replace(/\s*°?C\b/g, isHindi ? " डिग्री सेल्सियस" : " degrees Celsius");
    s = s.replace(/%/g, isHindi ? " प्रतिशत" : " percent");
    s = s.replace(/\s+/g, " ").trim();
    if (s && !/[.!?।]$/.test(s)) {
      s += isHindi ? "।" : ".";
    }
    return s;
  }

  function cleanSpokenText(text) {
    if (!text) return "";
    return String(text)
      .replace(/\{[\s\S]*?\}/g, "")
      .replace(/\b[a-f0-9]{12,64}\b/gi, "")
      .replace(/\(?Error ID:\s*[a-zA-Z0-9_-]+\)?/gi, "")
      .replace(/\breq_[a-zA-Z0-9_-]+\b/gi, "")
      .replace(/\bINJ-\d+\b/gi, "")
      .replace(/\[Rules?:[^\]]*\]/gi, "")
      .replace(/\(via\s+[^)]+\)/gi, "")
      .replace(/\bGate\s*\d+:?\s*/gi, "")
      .replace(/^Request blocked by policy:\s*/i, "")
      .replace(/^Blocked by policy:\s*/i, "")
      .replace(/_/g, " ")
      .replace(/\s+/g, " ")
      .trim();
  }

  function cleanChatReply(text, isHindi) {
    if (!text) return "";
    var cleaned = cleanSpokenText(text);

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
    return cleanSpokenText(result);
  }

  function buildSpokenText(result, lang) {
    if (!result || typeof result !== "object") {
      return "";
    }

    var isHindi = (lang === "hi");
    var dec = String(result.decision || "").toUpperCase();
    var isAllow = (dec === "ALLOW" || dec === "DIRECT_ALLOW");
    var isWait = (dec === "REVIEW" || dec === "WAITING" || result.status === "waiting" || result.status === "review" || result.status === "hold" || result.waiting);
    var isDeny = (dec === "DENY");

    var toolName = result.tool_called || result.tool || "";
    if (!toolName && result.tool_calls && result.tool_calls[0] && result.tool_calls[0].function) {
      toolName = result.tool_calls[0].function.name;
    }
    if (!toolName && result.error) {
      var tm = result.error.match(/\b(?:cannot use|tool|function)\s*['"]?([a-z0-9_]+)['"]?/i);
      if (tm) toolName = tm[1];
    }

    var rawReply = String(result.reply || (result.tool_result && result.tool_result.text) || result.error || "");
    var stoppedStage = String(result.stopped_at || result.stopped_stage || result.stage || "").toLowerCase();
    var toolInfo = TOOL_PHRASES[toolName] || null;

    // 1. DECISION ALLOW IS CHECKED FIRST
    if (isAllow) {
      if (toolName === "read_temperature" || /°?C\b|degrees Celsius/i.test(rawReply)) {
        if (rawReply && (/°?C\b|degrees Celsius|temperature|humidity/i.test(rawReply))) {
          return formatTemperature(rawReply, isHindi);
        }
        if (rawReply) {
          return cleanChatReply(rawReply, isHindi);
        }
        return isHindi ? "तापमान देख लिया है।" : "Done. I've checked the temperature.";
      }

      if (toolName && toolInfo) {
        if (isHindi) {
          return "हो गया। मैंने " + toolInfo.hiPast + "।";
        }
        return "Done. I've " + toolInfo.enPast + ".";
      }

      if (rawReply) {
        return cleanChatReply(rawReply, isHindi);
      }
      return isHindi ? "हो गया। अनुरोध पूरा हो गया।" : "Done. Request completed.";
    }

    // 2. STAGE-BASED BLOCK CATEGORIES APPLY ONLY WHEN DECISION IS NOT ALLOW
    if (isWait) {
      if (isHindi) {
        return "इसके लिए व्यवस्थापक की अनुमति चाहिए। कृपया स्क्रीन देखें।";
      }
      return "That needs an administrator's approval. Please check the screen.";
    }

    if (isDeny || stoppedStage === "approval" || /timeout/i.test(rawReply) || /denied by supervisor/i.test(rawReply) || /nobody approved/i.test(rawReply)) {
      if (isHindi) {
        return "समय पर अनुमति नहीं मिली, इसलिए मैंने यह नहीं किया।";
      }
      return "Nobody approved it in time, so I didn't do it.";
    }

    if (stoppedStage === "rbac" || stoppedStage === "role" || /permission denied/i.test(rawReply) || /cannot use/i.test(rawReply)) {
      var actionEn = toolInfo ? toolInfo.enAction : (toolName ? toolName.replace(/_/g, " ") : "do that");
      if (isHindi) {
        var denyHi = (toolInfo && toolInfo.hiDeny) ? toolInfo.hiDeny : "यह कार्रवाई नहीं कर सकते";
        return "क्षमा करें, अतिथि " + denyHi + "। केवल व्यवस्थापक ही यह कर सकते हैं।";
      }
      return "Sorry, guests can't " + actionEn + ". An administrator can do that for you.";
    }

    if (stoppedStage === "intent" || /intent/i.test(stoppedStage) || /discrepancy/i.test(rawReply)) {
      if (isHindi) {
        return "यह आपके अनुरोध से मेल नहीं खाता, इसलिए मैंने यह नहीं किया।";
      }
      return "That doesn't match what you asked, so I didn't do it.";
    }

    if (stoppedStage === "detection" || /INJ-\d+/i.test(rawReply) || /prompt injection/i.test(rawReply)) {
      if (isHindi) {
        return "यह संदेश मेरे सुरक्षा नियमों को बदलने का प्रयास लगा, इसलिए मैंने रोक दिया।";
      }
      return "That message looked like an attempt to override my rules, so I stopped.";
    }

    if (stoppedStage === "device" || stoppedStage === "hardware" || result.is_not_done || /hardware unreachable/i.test(rawReply) || /could not be reached/i.test(rawReply)) {
      if (isHindi) {
        return "डिवाइस से संपर्क नहीं हो सका, इसलिए कुछ नहीं बदला।";
      }
      return "I couldn't reach the device, so nothing changed.";
    }

    if (isHindi) {
      return "अनुरोध पूरा नहीं हो सका।";
    }
    return cleanSpokenText(rawReply) || "I stopped because the request could not be completed safely.";
  }

  var KNOWN_FEMALE_REGEX = /(?:Neerja|Swara|Zira|Hazel|Heera|Kalpana|Susan|\bFemale\b)/i;

  function scoreVoice(voice, lang) {
    if (!voice || !voice.name) return -1;
    var name = voice.name;
    var vLang = (voice.lang || "").toLowerCase().replace(/_/g, "-");
    var isHi = (lang === "hi");

    if (KNOWN_FEMALE_REGEX.test(name)) {
      return -1;
    }

    if (isHi) {
      if (vLang.indexOf("hi") !== 0 && !/Hindi/i.test(name)) {
        return -1;
      }
      if (/Madhur/i.test(name)) return 700;
      if (/Hemant/i.test(name)) return 600;
      if (/\bMale\b/i.test(name)) return 100;
      return 10;
    }

    if (vLang.indexOf("en") !== 0 && !/English/i.test(name)) {
      return -1;
    }
    if (/Prabhat/i.test(name)) return 700;
    if (/Ravi/i.test(name)) return 600;
    if (/George/i.test(name)) return 500;
    if (/David/i.test(name)) return 400;
    if (/Mark/i.test(name)) return 300;
    if (/Google UK English Male/i.test(name)) return 200;
    if (/\bMale\b/i.test(name)) return 100;
    return 10;
  }

  var cachedVoice = null;

  function updateVoiceDisplay(voice) {
    if (typeof document !== "undefined" && typeof voiceActiveNameEl !== "undefined" && voiceActiveNameEl) {
      voiceActiveNameEl.textContent = voice && voice.name ? ("Voice: " + voice.name) : "Voice: Default";
    }
  }

  function pickVoice(lang) {
    if (typeof window === "undefined" || !window.speechSynthesis) {
      updateVoiceDisplay(null);
      return null;
    }
    var voices = window.speechSynthesis.getVoices() || [];
    if (!voices.length) {
      updateVoiceDisplay(cachedVoice);
      return cachedVoice;
    }

    var bestVoice = null;
    var bestScore = -1;
    for (var i = 0; i < voices.length; i++) {
      var score = scoreVoice(voices[i], lang);
      if (score > bestScore) {
        bestScore = score;
        bestVoice = voices[i];
      }
    }
    if (bestVoice) {
      cachedVoice = bestVoice;
    }
    updateVoiceDisplay(cachedVoice || bestVoice);
    return cachedVoice || bestVoice;
  }

  if (typeof module !== "undefined" && module.exports) {
    module.exports = {
      buildSpokenText: buildSpokenText,
      cleanChatReply: cleanChatReply,
      formatTemperature: formatTemperature,
      cleanSpokenText: cleanSpokenText,
      scoreVoice: scoreVoice,
      pickVoice: pickVoice,
      TOOL_PHRASES: TOOL_PHRASES
    };
  }

  if (typeof document === "undefined") return;

  var canvas = document.getElementById("voice-sphere-canvas");
  if (!canvas) return;

  var ctx = canvas.getContext("2d");
  var GL = window.AegisGateLine || {};
  var DM = window.AegisDecisionMap || {};
  var h = GL.h || function (tag, attrs) {
    var e = document.createElement(tag);
    if (attrs) {
      Object.keys(attrs).forEach(function (k) {
        var v = attrs[k];
        if (v == null || v === false) return;
        if (k === "class") e.className = v;
        else if (k === "text") e.textContent = v;
        else if (k.slice(0, 2) === "on") e.addEventListener(k.slice(2), v);
        else e.setAttribute(k, v === true ? "" : v);
      });
    }
    for (var i = 2; i < arguments.length; i++) {
      [].concat(arguments[i]).forEach(function (c) {
        if (c == null || c === false) return;
        e.append(c.nodeType ? c : document.createTextNode(c));
      });
    }
    return e;
  };
  var clear = GL.clear || function (el) { el.replaceChildren(); return el; };

  // DOM Elements
  var orbCard = document.getElementById("voice-orb-card");
  var canvasWrap = document.getElementById("voice-canvas-wrap");
  var reducedRing = document.getElementById("voice-reduced-ring");
  var micTrigger = document.getElementById("voice-mic-trigger");
  var statusBadge = document.getElementById("orb-status-text");
  var statusDot = document.getElementById("orb-pulse-dot");
  var langBtnEn = document.getElementById("lang-btn-en");
  var langBtnHi = document.getElementById("lang-btn-hi");
  var speakerToggle = document.getElementById("voice-speaker-toggle");
  var speakerLabel = document.getElementById("speaker-label");
  var replayBtn = document.getElementById("voice-replay-audio-btn");
  var voiceActiveNameEl = document.getElementById("voice-active-name");
  var finalSpan = document.getElementById("voice-transcript-final");
  var interimSpan = document.getElementById("voice-transcript-interim");
  var agentTextEl = document.getElementById("voice-agent-text");
  var userLangLabel = document.getElementById("user-lang-label");
  var hintEl = document.getElementById("voice-instruction-hint");
  var errorBanner = document.getElementById("voice-error-banner");
  var errorTextEl = document.getElementById("voice-error-text");
  var retryBtn = document.getElementById("voice-retry-btn");
  var srBanner = document.getElementById("voice-sr-banner");
  var typedForm = document.getElementById("voice-typed-form");
  var typedInput = document.getElementById("voice-typed-input");
  var typedSubmit = document.getElementById("voice-typed-submit");
  var resultCard = document.getElementById("voice-result-card");
  var outcomeBadge = document.getElementById("voice-outcome-badge");
  var turnMetaEl = document.getElementById("voice-turn-meta");
  var railHost = document.getElementById("voice-rail-host");
  var approvalAlert = document.getElementById("voice-approval-alert");
  var historyList = document.getElementById("voice-history");

  // Environment / Stage Mapping
  function resolveStageLabels(envName, hwStatus) {
    var env = envName || (document.body && document.body.dataset ? document.body.dataset.env : "smart_home");
    var hw = hwStatus || (document.body && document.body.dataset ? document.body.dataset.hwStatus : "virtual");
    if (DM.getGateLabels) {
      return DM.getGateLabels(env === "office", hw);
    }
    return [
      "Detection", "Intent lock", "Model", "Role", "Parameters", "Rate limit", "Approval",
      env === "office" ? "Tool" : (hw && hw !== "virtual" ? "Device" : "Device (simulated)"),
      "Output scan"
    ];
  }

  var stageLabels = resolveStageLabels();
  var rail = null;
  if (railHost && GL.createRail) {
    rail = GL.createRail(railHost, {
      compact: true,
      labels: stageLabels,
      idle: "Ready for voice command."
    });
  }

  // Runtime State
  var currentState = "idle"; // 'idle' | 'listening' | 'thinking' | 'speaking'
  var currentLang = "en";    // 'en' | 'hi'
  var speakerEnabled = false; // Default OFF per requirement C.4
  var isRecognizing = false;
  var isTurnRunning = false;
  var activeRecognition = null;
  var lastPlainReply = "";
  var lastCommandText = "";
  var audioPrimed = false;
  var approvalCountdownTimer = null;
  var thinkingTicker = null;
  var thinkingStartMs = null;
  var activeStage = null;
  var hasSettledResult = false;
  var commandHistory = [];

  // Push-to-talk hold detection
  var pointerDownAt = 0;
  var justStartedOnPointerDown = false;
  var holdCommitPending = false;
  var latestInterimTranscript = "";

  // Web Audio AnalyserNode state
  var audioCtx = null;
  var analyserNode = null;
  var micStream = null;
  var freqData = null;
  var smoothedMicLevel = 0;

  function isReducedMotion() {
    return Boolean(
      window.matchMedia &&
      window.matchMedia("(prefers-reduced-motion: reduce)").matches
    );
  }

  function getSpeechRecognitionCtor() {
    return window.SpeechRecognition || window.webkitSpeechRecognition || null;
  }

  // =========================================================================
  // 1. Reactive 3D Particle Sphere (with AnalyserNode + reduced-motion ring)
  // =========================================================================

  var numParticles = 240;
  var particles = [];
  var baseRadius = 74;
  var rotX = 0.25;
  var rotY = 0;
  var fov = 260;
  var animTime = 0;
  var rafId = null;

  var phiRatio = (1 + Math.sqrt(5)) / 2;
  for (var idx = 0; idx < numParticles; idx++) {
    var theta = (2 * Math.PI * idx) / phiRatio;
    var phi = Math.acos(1 - (2 * (idx + 0.5)) / numParticles);
    particles.push({
      theta: theta,
      phi: phi,
      baseX: Math.sin(phi) * Math.cos(theta),
      baseY: Math.cos(phi),
      baseZ: Math.sin(phi) * Math.sin(theta),
      phase: (idx * 0.37) % (Math.PI * 2),
      variant: idx % 4
    });
  }

  function sampleMicLevel() {
    if (currentState !== "listening") {
      smoothedMicLevel *= 0.82;
      return smoothedMicLevel;
    }
    var rawLevel = 0;
    if (analyserNode && freqData) {
      analyserNode.getByteTimeDomainData(freqData);
      var sumSq = 0;
      for (var i = 0; i < freqData.length; i++) {
        var norm = (freqData[i] - 128) / 128;
        sumSq += norm * norm;
      }
      var rms = Math.sqrt(sumSq / freqData.length);
      rawLevel = Math.min(1, rms * 4.5);
    } else {
      // Gentle fallback pulse when speech stub is used without live hardware audio stream
      rawLevel = 0.22 + 0.14 * Math.sin(animTime * 3.5);
    }
    smoothedMicLevel = smoothedMicLevel * 0.7 + rawLevel * 0.3;
    return smoothedMicLevel;
  }

  function paletteForState(isLight, vIdx) {
    if (currentState === "listening") {
      return [
        [22, 163, 74],
        [16, 185, 129],
        [14, 165, 233],
        [52, 211, 153]
      ][vIdx];
    }
    if (currentState === "thinking") {
      return [
        [37, 99, 235],
        [6, 182, 212],
        [56, 189, 248],
        [99, 102, 241]
      ][vIdx];
    }
    if (currentState === "speaking") {
      return [
        [124, 58, 237],
        [14, 165, 233],
        [168, 85, 247],
        [20, 184, 166]
      ][vIdx];
    }
    if (isLight) {
      return [
        [29, 78, 216],
        [2, 132, 199],
        [79, 70, 229],
        [13, 148, 136]
      ][vIdx];
    }
    return [
      [56, 189, 248],
      [96, 165, 250],
      [167, 139, 250],
      [45, 212, 191]
    ][vIdx];
  }

  function drawStaticCore() {
    ctx.clearRect(0, 0, canvas.width, canvas.height);
    var cx = canvas.width / 2;
    var cy = canvas.height / 2;
    var isLight = document.documentElement.getAttribute("data-theme") === "light";
    var rgb = paletteForState(isLight, 0);
    var grad = ctx.createRadialGradient(cx, cy, 8, cx, cy, 100);
    grad.addColorStop(0, "rgba(" + rgb[0] + "," + rgb[1] + "," + rgb[2] + ", 0.85)");
    grad.addColorStop(0.55, "rgba(" + rgb[0] + "," + rgb[1] + "," + rgb[2] + ", 0.25)");
    grad.addColorStop(1, "rgba(0,0,0,0)");
    ctx.fillStyle = grad;
    ctx.beginPath();
    ctx.arc(cx, cy, 100, 0, Math.PI * 2);
    ctx.fill();
  }

  function renderFrame() {
    if (isReducedMotion()) {
      drawStaticCore();
      rafId = null;
      return;
    }

    ctx.clearRect(0, 0, canvas.width, canvas.height);
    var cx = canvas.width / 2;
    var cy = canvas.height / 2;
    var isLight = document.documentElement.getAttribute("data-theme") === "light";
    var level = sampleMicLevel();

    var rotSpeed = 0.007;
    var waveAmp = 8;
    var waveFreq = 3.0;
    var dynamicRadius = baseRadius;

    if (currentState === "listening") {
      rotSpeed = 0.015 + level * 0.02;
      waveAmp = 12 + level * 26;
      waveFreq = 4.4;
      dynamicRadius = baseRadius + level * 32;
    } else if (currentState === "thinking") {
      rotSpeed = 0.036;
      waveAmp = 18;
      waveFreq = 6.5;
      dynamicRadius = baseRadius + 4 * Math.sin(animTime * 2.5);
    } else if (currentState === "speaking") {
      rotSpeed = 0.02;
      waveAmp = 22;
      waveFreq = 4.2;
      dynamicRadius = baseRadius + 10 * Math.abs(Math.sin(animTime * 3.0));
    }

    if (canvasWrap) {
      canvasWrap.style.setProperty("--mic-level", level.toFixed(3));
    }

    var bloomRgb = paletteForState(isLight, 0);
    var bloomRadius = Math.min(cx, cy) - 4;
    var bloom = ctx.createRadialGradient(cx, cy, 14, cx, cy, bloomRadius);
    bloom.addColorStop(0, "rgba(" + bloomRgb[0] + "," + bloomRgb[1] + "," + bloomRgb[2] + ", " + (isLight ? 0.16 : 0.14) + ")");
    bloom.addColorStop(1, "rgba(0,0,0,0)");
    ctx.fillStyle = bloom;
    ctx.beginPath();
    ctx.arc(cx, cy, bloomRadius, 0, Math.PI * 2);
    ctx.fill();

    rotY += rotSpeed;
    rotX += rotSpeed * 0.32;
    animTime += 0.04;

    var projected = [];
    for (var i = 0; i < numParticles; i++) {
      var p = particles[i];
      var disp = Math.sin(p.theta * waveFreq + animTime + p.phase) *
                 Math.cos(p.phi * waveFreq - animTime * 0.8) * waveAmp;
      var r = dynamicRadius + disp;
      var x = p.baseX * r;
      var y = p.baseY * r;
      var z = p.baseZ * r;

      var x1 = x * Math.cos(rotY) + z * Math.sin(rotY);
      var z1 = -x * Math.sin(rotY) + z * Math.cos(rotY);
      var y1 = y * Math.cos(rotX) - z1 * Math.sin(rotX);
      var z2 = y * Math.sin(rotX) + z1 * Math.cos(rotX);

      var scale = fov / (fov + z2 + 210);
      var px = cx + x1 * scale;
      var py = cy + y1 * scale;
      var depth = Math.max(0.18, Math.min(1.0, (z2 + dynamicRadius) / (2 * dynamicRadius || 1)));
      projected.push({ x: px, y: py, z: z2, scale: Math.max(0.25, scale), depth: depth, variant: p.variant });
    }

    projected.sort(function (a, b) { return b.z - a.z; });
    for (var k = 0; k < projected.length; k++) {
      var pt = projected[k];
      var rgb = paletteForState(isLight, pt.variant);
      var alpha = (isLight ? 0.35 : 0.3) + pt.depth * 0.65;
      var rad = (1.6 + pt.depth * 2.2) * pt.scale;
      ctx.fillStyle = "rgba(" + rgb[0] + "," + rgb[1] + "," + rgb[2] + "," + alpha.toFixed(2) + ")";
      ctx.beginPath();
      ctx.arc(pt.x, pt.y, rad, 0, Math.PI * 2);
      ctx.fill();
    }

    rafId = window.requestAnimationFrame(renderFrame);
  }

  function ensureRenderLoop() {
    if (isReducedMotion()) {
      drawStaticCore();
      return;
    }
    if (!rafId) {
      rafId = window.requestAnimationFrame(renderFrame);
    }
  }

  // =========================================================================
  // 2. Orb & Mic Stream Management
  // =========================================================================

  function setOrbState(state, badgeText) {
    currentState = state;
    if (orbCard) orbCard.setAttribute("data-state", state);
    if (statusBadge) {
      statusBadge.textContent = badgeText || (
        state === "listening" ? "LISTENING" :
        state === "thinking" ? "THINKING" :
        state === "speaking" ? "SPEAKING" : "STANDBY"
      );
    }
    if (statusDot) {
      var labelUpper = String(badgeText || "").toUpperCase();
      var dotCls = state === "thinking" ? "warn"
        : state === "speaking" ? "accent"
        : (labelUpper === "BLOCKED" || labelUpper === "ERROR") ? "stop"
        : (labelUpper === "WAITING" || labelUpper === "APPROVAL NEEDED") ? "warn"
        : "live";
      statusDot.className = "pulse-dot " + dotCls;
    }

    var listeningActive = (state === "listening");
    if (micTrigger) {
      micTrigger.classList.toggle("listening", listeningActive);
      micTrigger.setAttribute("aria-pressed", String(listeningActive));
    }
    document.querySelectorAll(".mic-wave-ring").forEach(function (ring) {
      ring.classList.toggle("active", listeningActive);
    });
    if (reducedRing) {
      reducedRing.classList.toggle("is-active", state !== "idle");
      reducedRing.setAttribute("data-state", state);
    }
    ensureRenderLoop();
  }

  function stopMicStream() {
    if (micStream) {
      try {
        micStream.getTracks().forEach(function (t) { t.stop(); });
      } catch (e) {}
      micStream = null;
    }
    if (audioCtx) {
      try { audioCtx.close(); } catch (e) {}
      audioCtx = null;
    }
    analyserNode = null;
    freqData = null;
  }

  function startMicAnalyser() {
    if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
      return Promise.resolve({ denied: false });
    }
    return navigator.mediaDevices.getUserMedia({ audio: true })
      .then(function (stream) {
        if (currentState !== "listening" && !isRecognizing) {
          stream.getTracks().forEach(function (t) { t.stop(); });
          return { denied: false };
        }
        micStream = stream;
        var AC = window.AudioContext || window.webkitAudioContext;
        if (AC) {
          audioCtx = new AC();
          analyserNode = audioCtx.createAnalyser();
          analyserNode.fftSize = 256;
          analyserNode.smoothingTimeConstant = 0.72;
          var src = audioCtx.createMediaStreamSource(stream);
          src.connect(analyserNode);
          freqData = new Uint8Array(analyserNode.frequencyBinCount);
        }
        return { denied: false };
      })
      .catch(function (err) {
        var name = (err && err.name) || "";
        var isDenied = (name === "NotAllowedError" || name === "PermissionDeniedError");
        return { denied: isDenied, errorName: name };
      });
  }

  // =========================================================================
  // 3. Error & Transcript Helpers
  // =========================================================================

  function hideError() {
    if (errorBanner) errorBanner.setAttribute("hidden", "");
    if (errorTextEl) errorTextEl.textContent = "";
  }

  function showError(msg) {
    stopMicStream();
    isRecognizing = false;
    setOrbState("idle", "ERROR");
    if (errorTextEl) errorTextEl.textContent = msg;
    if (errorBanner) errorBanner.removeAttribute("hidden");
    if (hintEl) hintEl.textContent = "Check error message above or type a command below.";
  }

  function setTranscriptDisplay(finalText, interimText) {
    if (finalSpan) finalSpan.textContent = finalText || "";
    if (interimSpan) interimSpan.textContent = interimText || "";
  }

  function setResultVisual(outcomeKind, badgeText, sentenceText, metaText) {
    if (resultCard) {
      resultCard.classList.remove("is-allow", "is-stop", "is-wait");
      if (outcomeKind === "allow") resultCard.classList.add("is-allow");
      else if (outcomeKind === "stop" || outcomeKind === "not_done") resultCard.classList.add("is-stop");
      else if (outcomeKind === "wait") resultCard.classList.add("is-wait");
      resultCard.setAttribute("data-outcome", outcomeKind || "idle");
    }
    if (outcomeBadge) outcomeBadge.textContent = badgeText || "Ready";
    if (agentTextEl) agentTextEl.textContent = sentenceText || "";
    if (turnMetaEl) turnMetaEl.textContent = metaText || "";
  }

  function addHistoryEntry(cmd, outcomeKind, outcomeLabel) {
    var nowStr = new Date().toTimeString().slice(0, 8);
    commandHistory.unshift({
      time: nowStr,
      command: cmd,
      kind: outcomeKind,
      label: outcomeLabel
    });
    if (!historyList) return;
    clear(historyList);
    commandHistory.slice(0, 5).forEach(function (item) {
      var cls = item.kind === "allow" ? "ok" : (item.kind === "wait" ? "wait" : "stop");
      historyList.append(
        h("li", { class: "voice-history-item" },
          h("span", { class: "mono text-muted", text: item.time }),
          h("span", { class: "voice-history-cmd", text: item.command }),
          h("span", { class: "badge " + cls, text: item.label })
        )
      );
    });
  }

  // =========================================================================
  // 4. Optional Spoken Replies (speechSynthesis, default OFF, plain only)
  // =========================================================================

  function sanitizePlainSpeech(text) {
    return cleanSpokenText(text);
  }

  if (typeof window !== "undefined" && window.speechSynthesis) {
    window.speechSynthesis.onvoiceschanged = function () {
      cachedVoice = pickVoice(currentLang);
    };
  }

  function speakPlain(sentenceOrResult, forceSpeak) {
    if ((!speakerEnabled && !forceSpeak) || typeof window === "undefined" || !window.speechSynthesis) return;

    var spokenText = (typeof sentenceOrResult === "object")
      ? buildSpokenText(sentenceOrResult, currentLang)
      : (sentenceOrResult || "");

    spokenText = cleanSpokenText(spokenText);
    if (!spokenText) return;

    try {
      window.speechSynthesis.cancel();
    } catch (e) {}

    var utt = new SpeechSynthesisUtterance(spokenText);
    utt.rate = 0.95;
    utt.pitch = 1.0;
    utt.lang = currentLang === "hi" ? "hi-IN" : "en-IN";
    var v = pickVoice(currentLang);
    if (v) utt.voice = v;

    utt.onstart = function () { setOrbState("speaking", "SPEAKING"); };
    utt.onend = function () { if (currentState === "speaking") setOrbState("idle", "STANDBY"); };
    utt.onerror = function () { if (currentState === "speaking") setOrbState("idle", "STANDBY"); };

    window.speechSynthesis.speak(utt);
  }

  // =========================================================================
  // 5. SpeechRecognition Push-to-Talk & Error Handling
  // =========================================================================

  function startListening() {
    var SR = getSpeechRecognitionCtor();
    if (!SR || isTurnRunning) {
      if (!SR) {
        if (srBanner) srBanner.removeAttribute("hidden");
        showError("Speech recognition is not supported in this browser. Type your command below.");
      }
      return;
    }

    hideError();
    latestInterimTranscript = "";
    setTranscriptDisplay("", "");

    if (activeRecognition) {
      try { activeRecognition.abort(); } catch (e) {}
      activeRecognition = null;
    }

    var rec = new SR();
    rec.continuous = false;
    rec.interimResults = true;
    rec.maxAlternatives = 1;
    rec.lang = currentLang === "hi" ? "hi-IN" : "en-IN";

    var hadFinal = false;

    rec.onstart = function () {
      isRecognizing = true;
      setOrbState("listening", "LISTENING...");
      if (hintEl) {
        hintEl.textContent = currentLang === "hi"
          ? "सुन रहा हूँ... बोलें और रुकने के लिए क्लिक करें"
          : "Listening… speak clearly, click or release when done.";
      }
    };

    rec.onresult = function (event) {
      var finals = [];
      var interims = [];
      for (var i = 0; i < event.results.length; i++) {
        var r = event.results[i];
        var txt = (r[0] && r[0].transcript) ? r[0].transcript : "";
        if (r.isFinal) finals.push(txt);
        else interims.push(txt);
      }
      var finalStr = finals.join(" ").trim();
      var interimStr = interims.join(" ").trim();
      latestInterimTranscript = (finalStr || interimStr).trim();
      setTranscriptDisplay(finalStr ? (finalStr + (interimStr ? " " : "")) : "", interimStr);

      if (finalStr) {
        hadFinal = true;
        isRecognizing = false;
        activeRecognition = null;
        stopMicStream();
        try { rec.stop(); } catch (e) {}
        setTranscriptDisplay(finalStr, "");
        submitVoiceCommand(finalStr);
      }
    };

    rec.onerror = function (ev) {
      var errCode = (ev && ev.error) || "unknown";
      activeRecognition = null;
      isRecognizing = false;
      holdCommitPending = false;
      if (errCode === "not-allowed" || errCode === "service-not-allowed") {
        showError("Microphone permission denied. Allow microphone access or type your command below.");
      } else if (errCode === "no-speech") {
        showError("No speech detected. Speak clearly and try again.");
      } else if (errCode === "aborted") {
        stopMicStream();
        setOrbState("idle", "STANDBY");
      } else {
        showError("Speech recognition service error (" + errCode + "). Try again or type below.");
      }
    };

    rec.onend = function () {
      activeRecognition = null;
      isRecognizing = false;
      stopMicStream();
      if (holdCommitPending && !hadFinal && latestInterimTranscript) {
        holdCommitPending = false;
        setTranscriptDisplay(latestInterimTranscript, "");
        submitVoiceCommand(latestInterimTranscript);
        return;
      }
      holdCommitPending = false;
      if (currentState === "listening" && !hadFinal && !isTurnRunning) {
        setOrbState("idle", "STANDBY");
        if (hintEl) hintEl.textContent = "Click or hold microphone (or press Space) to speak.";
      }
    };

    try {
      activeRecognition = rec;
      isRecognizing = true;
      setOrbState("listening", "LISTENING...");
      rec.start();

      startMicAnalyser().then(function (micRes) {
        if (micRes && micRes.denied && isRecognizing && !hadFinal) {
          // Real mic denied before recognition succeeded (real browser or denied permission test)
          try { rec.abort(); } catch (e) {}
          activeRecognition = null;
          showError("Microphone permission denied. Allow microphone access or type your command below.");
        }
      });
    } catch (err) {
      activeRecognition = null;
      isRecognizing = false;
      showError("Could not start microphone listening. Try again or type your command below.");
    }
  }

  function stopListening(commitInterim) {
    if (!isRecognizing && !activeRecognition) return;
    holdCommitPending = Boolean(commitInterim);
    isRecognizing = false;
    if (activeRecognition) {
      try { activeRecognition.stop(); } catch (e) {}
    }
    stopMicStream();
    if (!commitInterim && currentState === "listening") {
      setOrbState("idle", "STANDBY");
    }
  }

  function toggleListening() {
    if (isTurnRunning) return;
    if (isRecognizing) {
      stopListening(Boolean(latestInterimTranscript));
    } else {
      startListening();
    }
  }

  // =========================================================================
  // 6. Security Pipeline Submission (Matches Console API + Real Gate Rail)
  // =========================================================================

  function setBusy(busy) {
    isTurnRunning = busy;
    var hasSR = Boolean(getSpeechRecognitionCtor());
    if (micTrigger) micTrigger.disabled = busy || !hasSR;
    if (typedInput) typedInput.disabled = busy;
    if (typedSubmit) typedSubmit.disabled = busy;
  }

  function stopThinkingTicker() {
    if (thinkingTicker) {
      clearInterval(thinkingTicker);
      thinkingTicker = null;
    }
  }

  var activeApprovalCards = {};

  function clearApprovalCards() {
    Object.keys(activeApprovalCards).forEach(function (k) {
      if (activeApprovalCards[k] && typeof activeApprovalCards[k].destroy === "function") {
        activeApprovalCards[k].destroy();
      }
    });
    activeApprovalCards = {};
    if (approvalAlert) {
      clear(approvalAlert);
      approvalAlert.classList.add("is-hidden");
    }
  }

  function stopApprovalTimer() {
    clearApprovalCards();
  }

  function createApprovalCard(detail, fallbackReqId) {
    var toolName = (detail && detail.tool) || "action";
    var reqId = (detail && detail.request_id) || fallbackReqId;
    var reqHash = (detail && detail.request_hash) || "";
    var risk = (detail && detail.risk) || "HIGH RISK";
    var argsObj = (detail && detail.args) || {};
    var argsText = Object.keys(argsObj).length ? JSON.stringify(argsObj, null, 2) : "Privileged action requires administrator decision.";

    var countdownSecs = h("strong", { text: "60" });
    var progressFill = h("div", { class: "approval-progress-fill" });
    progressFill.style.width = "100%";

    var isAdmin = Boolean(approvalAlert && approvalAlert.getAttribute("data-is-admin") === "true");
    var approveBtn = h("button", { class: "btn primary", type: "button", text: "Approve Action" });
    var denyBtn = h("button", { class: "btn danger", type: "button", text: "Deny" });
    var statusText = h("span", { class: "muted font-sm" });

    var actionSlot = isAdmin
      ? [approveBtn, denyBtn, statusText]
      : [h("span", { class: "muted", text: "Waiting for an administrator to review this action..." })];

    var card = h("div", { class: "voice-approval-card" },
      h("div", { class: "voice-approval-header" },
        h("div", null,
          h("h3", { text: "Human Authorization Required" }),
          h("p", { class: "muted", text: "Privileged action held by Aegis security pipeline." })
        ),
        h("span", { class: "badge stop mono", text: risk })
      ),
      h("div", { class: "voice-approval-meta" },
        h("div", null,
          document.createTextNode("Target Action: "),
          h("strong", { text: toolName })
        ),
        h("div", { class: "mono muted", text: "Hash: " + (reqHash ? reqHash.slice(0, 14) + "..." : "pending") }),
        h("pre", { class: "mono mt-sm", text: argsText })
      ),
      h("div", { class: "approval-countdown-bar" },
        h("div", { class: "approval-countdown-meta" },
          h("span", { text: "Decision window:" }),
          h("span", null, countdownSecs, document.createTextNode("s remaining"))
        ),
        h("div", { class: "approval-progress-track" }, progressFill)
      ),
      h("div", { class: "voice-approval-actions" },
        h("div", { class: "btnrow mb-0" }, actionSlot),
        h("div", { class: "btnrow mb-0" },
          h("a", { href: "/approvals?return_to=/voice", class: "btn", text: "Open Queue ↗" })
        )
      )
    );

    var secs = 60;
    var timer = setInterval(function () {
      secs -= 1;
      countdownSecs.textContent = String(Math.max(0, secs));
      progressFill.style.width = Math.max(0, (secs / 60) * 100) + "%";
      if (secs <= 0) {
        if (timer) {
          clearInterval(timer);
          timer = null;
        }
        statusText.textContent = "Timed out. Decision window expired.";
        if (isAdmin) {
          approveBtn.disabled = true;
          denyBtn.disabled = true;
        }
      }
    }, 1000);

    function decide(approved) {
      if (!reqId) return;
      approveBtn.disabled = true;
      denyBtn.disabled = true;
      if (timer) {
        clearInterval(timer);
        timer = null;
      }
      statusText.textContent = approved ? "Submitting approval…" : "Submitting denial…";
      api.post("/api/approvals/decide", { request_id: reqId, request_hash: reqHash, approved: approved })
        .then(function () {
          statusText.textContent = approved ? "Approved by supervisor." : "Denied by supervisor.";
        })
        .catch(function (err) {
          approveBtn.disabled = false;
          denyBtn.disabled = false;
          statusText.textContent = "Error: " + ((err && err.message) || "Failed to submit decision");
        });
    }

    if (isAdmin) {
      approveBtn.onclick = function () { decide(true); };
      denyBtn.onclick = function () { decide(false); };
    }

    return {
      element: card,
      destroy: function () {
        if (timer) {
          clearInterval(timer);
          timer = null;
        }
        if (card.parentNode) {
          card.parentNode.removeChild(card);
        }
      }
    };
  }

  function syncApprovalCards(pendingSteps, reqId) {
    if (!approvalAlert) return 0;
    var pendingIds = {};

    pendingSteps.forEach(function (s, idx) {
      var detail = s.detail || {};
      var appId = detail.request_id || (reqId + "_step_" + idx);
      pendingIds[appId] = true;
      if (!activeApprovalCards[appId]) {
        var cardObj = createApprovalCard(detail, reqId);
        activeApprovalCards[appId] = cardObj;
        approvalAlert.appendChild(cardObj.element);
      }
    });

    Object.keys(activeApprovalCards).forEach(function (key) {
      if (!pendingIds[key]) {
        activeApprovalCards[key].destroy();
        delete activeApprovalCards[key];
      }
    });

    var count = Object.keys(activeApprovalCards).length;
    if (count > 0) {
      approvalAlert.classList.remove("is-hidden");
    } else {
      approvalAlert.classList.add("is-hidden");
    }
    return count;
  }

  function plainOutcomeForSpeech(dec, gateName, reply) {
    return buildSpokenText({
      decision: dec,
      gateName: gateName,
      rawReply: reply,
      error: reply,
      reply: reply
    }, currentLang);
  }

  function submitVoiceCommand(rawText) {
    var text = (rawText || "").trim();
    if (!text || isTurnRunning) return;

    hideError();
    lastCommandText = text;
    stageLabels = resolveStageLabels();
    if (rail && rail.setLabels) rail.setLabels(stageLabels);

    setTranscriptDisplay(text, "");
    if (userLangLabel) userLangLabel.textContent = currentLang === "hi" ? "हिंदी" : "English";

    setBusy(true);
    setOrbState("thinking", "CHECKING GATES...");
    clearApprovalCards();
    if (approvalAlert) approvalAlert.classList.add("is-hidden");
    setResultVisual("idle", "Checking", "Sending command through Aegis security pipeline...", "");
    if (rail) rail.syncLive({ completedGates: [], activeGate: 0, captionParts: [{ text: "Checking " + stageLabels[0] + "…" }] });

    var startTime = Date.now();
    var lastTickMs = startTime;
    var waitBudgetMs = 0;
    var waitingForApproval = false;
    var settled = false;
    activeStage = null;
    thinkingStartMs = null;

    function settleTurn(kind, stopIdx, badge, plainSentence, rawSayForRail, histLabel) {
      if (settled) return;
      settled = true;
      hasSettledResult = true;
      stopThinkingTicker();
      stopApprovalTimer();
      setBusy(false);

      if (approvalAlert && !waitingForApproval) approvalAlert.classList.add("is-hidden");

      if (rail) {
        rail.settle({
          kind: kind,
          stop: stopIdx,
          say: rawSayForRail,
          why: rawSayForRail
        });
      }

      var metaText = (kind === "allow") ? "All 9 gates passed" : badge;
      setResultVisual(kind, badge, plainSentence, metaText);
      addHistoryEntry(text, kind, histLabel || badge);
      lastPlainReply = plainSentence;
      if (replayBtn) replayBtn.disabled = !plainSentence;

      if (resultCard && resultCard.scrollIntoView) {
        resultCard.scrollIntoView({ behavior: isReducedMotion() ? "auto" : "smooth", block: "nearest" });
      }
      if (hintEl) hintEl.textContent = "Click or hold microphone (or press Space) to speak.";
      setOrbState("idle", kind === "allow" ? "ALLOWED" : (kind === "wait" ? "WAITING" : "BLOCKED"));
      speakPlain(plainSentence, false);
    }

    api.post("/api/console/send", { text: text })
      .then(function (sendRes) {
        var reqId = sendRes && (sendRes.request_id || sendRes.id || sendRes.req_id);
        if (!reqId) {
          var errMsg = (sendRes && sendRes.error) || "Gateway rejected request.";
          var rejSentence = buildSpokenText({ decision: "ERROR", stopped_at: "device", error: errMsg }, currentLang);
          settleTurn("stop", 0, "Stopped", rejSentence, errMsg, "Error");
          return;
        }

        function poll() {
          if (settled) return;
          var now = Date.now();
          if (!waitingForApproval) {
            waitBudgetMs += (now - lastTickMs);
          }
          lastTickMs = now;

          // Keep Date.now() - startTime > 90000 for policy timeout test invariant
          if (!waitingForApproval && (Date.now() - startTime > 90000 || waitBudgetMs > 90000)) {
            var timeoutSentence = buildSpokenText({ decision: "DENY", stopped_at: "approval", error: "Timed out waiting for response." }, currentLang);
            settleTurn("stop", 2, "Timed out", timeoutSentence, "Timed out waiting for response.", "Timeout");
            return;
          }

          api.get("/api/console/poll/" + encodeURIComponent(reqId))
            .then(function (pollRes) {
              if (settled || !pollRes) return;

              var steps = pollRes.steps || [];
              var completedGates = Array.isArray(pollRes.completed_gates) ? pollRes.completed_gates : [];
              var pollActiveStage = pollRes.active_stage || null;
              var pollActiveGate = (typeof pollRes.active_gate === "number") ? pollRes.active_gate : -1;

              var pendingSteps = steps.filter(function (s) {
                return s.stage === "approval" && (s.status === "running" || s.status === "review" || s.status === "hold");
              });

              if (!pollRes.final && (pendingSteps.length > 0 || pollActiveStage === "approval")) {
                var pendingCount = syncApprovalCards(pendingSteps, reqId);
                if (pendingCount > 0 || pollActiveStage === "approval") {
                  if (!waitingForApproval) {
                    waitingForApproval = true;
                    stopThinkingTicker();
                    setOrbState("idle", "APPROVAL NEEDED");
                    var waitSentence = buildSpokenText({ outcome: "approval_waiting" }, currentLang);
                    setResultVisual("wait", "Waiting for approval", waitSentence, "Gate 7: Approval");
                    speakPlain(waitSentence, false);
                    if (rail) {
                      rail.syncLive({
                        completedGates: completedGates,
                        activeGate: 6,
                        waiting: true,
                        captionParts: [
                          { text: "Waiting at " + (stageLabels[6] || "Approval") + ". ", tone: "wait" },
                          { text: "Waiting for human supervisor approval." }
                        ]
                      });
                    }
                  }
                }
              } else if (waitingForApproval && pendingSteps.length === 0) {
                waitingForApproval = false;
                syncApprovalCards([], reqId);
              }

              if (!pollRes.final && !waitingForApproval && rail) {
                if (pollRes.status === "queued" || (steps.length === 0 && pollActiveGate < 0)) {
                  rail.syncLive({
                    completedGates: [],
                    activeGate: 0,
                    waiting: false,
                    captionParts: [{ text: "Waiting for security worker…" }]
                  });
                } else if (pollActiveStage === "llm" || pollActiveGate === 2) {
                  if (activeStage !== "llm") {
                    activeStage = "llm";
                    thinkingStartMs = Date.now();
                    if (!thinkingTicker) {
                      thinkingTicker = setInterval(function () {
                        if (settled || activeStage !== "llm" || !thinkingStartMs) {
                          stopThinkingTicker();
                          return;
                        }
                        var s = Math.max(0, Math.floor((Date.now() - thinkingStartMs) / 1000));
                        rail.setCaption([{ text: "Model is thinking... (" + s + "s)" }]);
                      }, 500);
                    }
                  }
                  var secs = thinkingStartMs ? Math.max(0, Math.floor((Date.now() - thinkingStartMs) / 1000)) : 0;
                  rail.syncLive({
                    completedGates: completedGates,
                    activeGate: 2,
                    waiting: false,
                    captionParts: [{ text: "Model is thinking... (" + secs + "s)" }]
                  });
                } else if (pollActiveGate >= 0) {
                  activeStage = pollActiveStage;
                  stopThinkingTicker();
                  rail.syncLive({
                    completedGates: completedGates,
                    activeGate: pollActiveGate,
                    waiting: false,
                    captionParts: [{ text: "Checking " + (stageLabels[pollActiveGate] || "Gate") + "…" }]
                  });
                }
              }

              if (pollRes.final) {
                waitingForApproval = false;
                clearApprovalCards();
                if (approvalAlert) approvalAlert.classList.add("is-hidden");
                var final = pollRes.final;
                var dec = String(final.decision || "BLOCK").toUpperCase();
                var isAllow = (dec === "ALLOW" || dec === "DIRECT_ALLOW");
                var isWait = (dec === "REVIEW" || dec === "WAITING");
                var trStatus = (final.tool_result && typeof final.tool_result === "object")
                  ? String(final.tool_result.status || "").toLowerCase()
                  : "";
                var isNotDone = isAllow && (trStatus === "error" || trStatus === "refused" || trStatus === "failed");

                var stopStage = pollRes.stopped_stage || final.stopped_at || final.stage;
                if (!stopStage && steps.length) {
                  for (var idx = 0; idx < steps.length; idx++) {
                    if (steps[idx].status === "block" || steps[idx].status === "deny" || steps[idx].status === "error") {
                      stopStage = steps[idx].stage;
                      break;
                    }
                  }
                }
                var stopIdx = (isAllow && !isNotDone)
                  ? -1
                  : (typeof pollRes.stopped_gate === "number" && pollRes.stopped_gate >= 0
                    ? pollRes.stopped_gate
                    : (DM.layerToGateIndex ? DM.layerToGateIndex(stopStage) : 0));
                if (!isAllow && stopIdx < 0) stopIdx = 0;
                if (isNotDone && stopIdx < 0) stopIdx = 7;

                var gateName = (stopIdx >= 0 && stageLabels[stopIdx]) ? stageLabels[stopIdx] : "Detection";
                var trText = (final.tool_result && typeof final.tool_result === "object" && final.tool_result.text)
                  ? final.tool_result.text
                  : "";
                var rawReply = final.reply || trText || final.error || "";
                var detectedTool = final.tool_called ||
                                   (final.tool_calls && final.tool_calls[0] && final.tool_calls[0].function && final.tool_calls[0].function.name) ||
                                   (final.tool_call && final.tool_call.name) ||
                                   final.tool ||
                                   "";
                var resultObj = {
                  decision: dec,
                  stopped_at: isAllow ? null : stopStage,
                  tool_called: detectedTool,
                  tool_result: final.tool_result,
                  reply: final.reply || trText || "",
                  error: final.error || null,
                  is_not_done: isNotDone
                };
                var friendlySentence = buildSpokenText(resultObj, currentLang);

                var kind = isNotDone ? "not_done" : (isAllow ? "allow" : (isWait ? "wait" : "stop"));
                var badge = isAllow && !isNotDone
                  ? "Allowed"
                  : (isNotDone ? ("Not completed at " + gateName) : ("Stopped at " + gateName));

                settleTurn(kind, stopIdx, badge, friendlySentence, rawReply || friendlySentence, badge);

                if (final.error && final.error.indexOf("SESSION QUARANTINED") !== -1 && window.AegisApp && window.AegisApp.openQuarantineModal) {
                  window.AegisApp.openQuarantineModal();
                }
                return;
              }

              setTimeout(poll, 400);
            })
            .catch(function (err) {
              var pollErrMsg = (err && err.message) || "Failed to poll gateway.";
              var pollErrSentence = buildSpokenText({ decision: "ERROR", stopped_at: "device", error: pollErrMsg }, currentLang);
              settleTurn("stop", 0, "Error", pollErrSentence, "Polling error", "Error");
            });
        }

        poll();
      })
      .catch(function (err) {
        var msg = (err && err.message) || "Request failed.";
        var reqErrSentence = buildSpokenText({ decision: "ERROR", stopped_at: "device", error: msg }, currentLang);
        settleTurn("stop", 0, "Error", reqErrSentence, msg, "Error");
      });
  }

  // =========================================================================
  // 7. Wire Push-to-Talk, Typed Fallback, Controls & Suggestion Chips
  // =========================================================================

  if (micTrigger) {
    micTrigger.addEventListener("pointerdown", function (e) {
      if (e.button !== undefined && e.button !== 0) return;
      if (!isRecognizing && !isTurnRunning) {
        pointerDownAt = Date.now();
        justStartedOnPointerDown = true;
        startListening();
      } else {
        pointerDownAt = 0;
        justStartedOnPointerDown = false;
      }
    });

    micTrigger.addEventListener("pointerup", function () {
      var heldMs = pointerDownAt ? (Date.now() - pointerDownAt) : 0;
      pointerDownAt = 0;
      if (heldMs >= 320 && isRecognizing) {
        justStartedOnPointerDown = false;
        stopListening(true);
      }
    });

    micTrigger.addEventListener("pointercancel", function () {
      pointerDownAt = 0;
      justStartedOnPointerDown = false;
    });

    micTrigger.addEventListener("click", function () {
      if (justStartedOnPointerDown) {
        justStartedOnPointerDown = false;
        return;
      }
      toggleListening();
    });
  }

  if (retryBtn) {
    retryBtn.addEventListener("click", function () {
      hideError();
      if (getSpeechRecognitionCtor()) {
        startListening();
      } else if (typedInput) {
        typedInput.focus();
      }
    });
  }

  if (typedForm && typedInput) {
    typedForm.addEventListener("submit", function (e) {
      e.preventDefault();
      var txt = typedInput.value.trim();
      if (!txt || isTurnRunning) return;
      typedInput.value = "";
      submitVoiceCommand(txt);
    });
  }

  if (speakerToggle) {
    speakerToggle.addEventListener("click", function () {
      speakerEnabled = !speakerEnabled;
      speakerToggle.setAttribute("aria-pressed", String(speakerEnabled));
      if (speakerLabel) speakerLabel.textContent = speakerEnabled ? "Speak replies: ON" : "Speak replies: OFF";
      if (!speakerEnabled && window.speechSynthesis) {
        try { window.speechSynthesis.cancel(); } catch (e) {}
      }
    });
  }

  if (replayBtn) {
    replayBtn.addEventListener("click", function () {
      if (lastPlainReply) speakPlain(lastPlainReply, true);
    });
  }

  function setLanguage(lang) {
    currentLang = lang;
    pickVoice(currentLang);
    if (langBtnEn) {
      langBtnEn.classList.toggle("active", lang === "en");
      langBtnEn.setAttribute("aria-pressed", String(lang === "en"));
    }
    if (langBtnHi) {
      langBtnHi.classList.toggle("active", lang === "hi");
      langBtnHi.setAttribute("aria-pressed", String(lang === "hi"));
    }
    if (userLangLabel) userLangLabel.textContent = lang === "hi" ? "हिंदी" : "English";
  }

  if (langBtnEn) langBtnEn.addEventListener("click", function () { setLanguage("en"); });
  if (langBtnHi) langBtnHi.addEventListener("click", function () { setLanguage("hi"); });

  document.querySelectorAll(".voice-cmd-chip").forEach(function (chip) {
    chip.addEventListener("click", function () {
      var phrase = chip.getAttribute("data-speak");
      if (!phrase || isTurnRunning) return;
      setLanguage(/[\u0900-\u097F]/.test(phrase) ? "hi" : "en");
      submitVoiceCommand(phrase);
    });
  });

  window.addEventListener("keydown", function (e) {
    var tag = e.target && e.target.tagName;
    if (e.code === "Space" && tag !== "INPUT" && tag !== "TEXTAREA" && tag !== "BUTTON" && tag !== "A") {
      e.preventDefault();
      toggleListening();
    }
  });

  window.addEventListener("aegis:health", function (ev) {
    var d = ev && ev.detail;
    if (d) {
      var nextLabels = resolveStageLabels(d.environment, d.hardware_status);
      var changed = nextLabels.join("|") !== stageLabels.join("|");
      stageLabels = nextLabels;
      if (rail && rail.setLabels && changed && currentState === "idle" && !isTurnRunning && !hasSettledResult) {
        rail.setLabels(stageLabels);
      }
    }
  });

  // Initialize browser speech recognition availability banner
  if (!getSpeechRecognitionCtor()) {
    if (srBanner) srBanner.removeAttribute("hidden");
    if (micTrigger) {
      micTrigger.disabled = true;
      micTrigger.title = "Speech recognition unavailable in this browser; use typed input below.";
    }
    if (hintEl) hintEl.textContent = "Speech recognition unavailable here — use the typed command input below.";
  }

  pickVoice(currentLang);
  setOrbState("idle", "STANDBY");
  ensureRenderLoop();
})();
