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
    var outcome = String(result.outcome || "").toLowerCase();
    var isAllow = (dec === "ALLOW" || dec === "DIRECT_ALLOW");
    var isWait = (dec === "REVIEW" || dec === "WAITING" || outcome === "approval_waiting" || outcome === "wait" || result.status === "waiting" || result.status === "review" || result.status === "hold" || Boolean(result.waiting));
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

    // Human denied
    if (/denied by human operator/i.test(rawReply) || /denied by supervisor/i.test(rawReply) || (stoppedStage === "approval" && isDeny && !/timed?\s*out|timeout|nobody approved/i.test(rawReply))) {
      if (isHindi) {
        return "व्यवस्थापक ने इसे अस्वीकार कर दिया, इसलिए मैंने यह नहीं किया।";
      }
      return "Okay, the administrator declined it, so I didn't do it.";
    }

    // Approval timeout
    if ((stoppedStage === "approval" || /approval/i.test(stoppedStage)) && (/timed?\s*out|timeout/i.test(rawReply) || /nobody approved/i.test(rawReply))) {
      if (isHindi) {
        return "समय पर अनुमति नहीं मिली, इसलिए मैंने यह नहीं किया।";
      }
      return "Nobody approved it in time, so I didn't do it.";
    }

    // Model timeout
    if (stoppedStage === "llm" || stoppedStage === "model" || /timed?\s*out waiting for response/i.test(rawReply) || ((stoppedStage === "llm" || stoppedStage === "model") && /timed?\s*out|timeout/i.test(rawReply))) {
      if (isHindi) {
        return "मॉडल ने बहुत अधिक समय लिया, इसलिए कुछ नहीं किया गया। कृपया पुनः प्रयास करें।";
      }
      return "The model took too long, so nothing was done. Please try again.";
    }

    if (isDeny || /nobody approved/i.test(rawReply)) {
      if (isHindi) {
        return "व्यवस्थापक ने इसे अस्वीकार कर दिया, इसलिए मैंने यह नहीं किया।";
      }
      return "Okay, the administrator declined it, so I didn't do it.";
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

  var KNOWN_FEMALE_REGEX = /(?:Neerja|Swara|Zira|Hazel|Heera|Kalpana|Susan|Jenny|Aria|Sonia|Mia|Libby|Maisie|Natasha|Clara|Emma|Samantha|Victoria|Karen|Moira|Tessa|Veena|Lekha|Aditi|Ava|Michelle|\bAna\b|Elsie|Hollie|\bFemale\b|\bWoman\b|\bGirl\b)/i;

  function scoreVoice(voice, lang) {
    if (!voice || !voice.name) return -1;
    var name = voice.name;
    var vLang = (voice.lang || "").toLowerCase().replace(/_/g, "-");
    var isHi = (lang === "hi");

    if (KNOWN_FEMALE_REGEX.test(name)) {
      return -1;
    }

    var isNatural = /(?:Natural|Neural|Online)/i.test(name);

    if (isHi) {
      if (vLang.indexOf("hi") !== 0 && !/Hindi/i.test(name)) {
        return -1;
      }
      if (/Madhur/i.test(name)) return isNatural ? 950 : 750;
      if (/Hemant/i.test(name)) return isNatural ? 900 : 700;
      if (isNatural) return 500;
      if (/\bMale\b/i.test(name)) return 200;
      return 10;
    }

    // English check
    if (vLang.indexOf("en") !== 0 && !/English/i.test(name)) {
      return -1;
    }

    // Never pick a voice whose lang starts with en-IN unless no other English voice exists (score 1)
    if (vLang.indexOf("en-in") === 0) {
      return 1;
    }

    var isUsOrGb = (vLang.indexOf("en-us") === 0 || vLang.indexOf("en-gb") === 0);

    // Rank high to low: Guy, Christopher, Ryan, Eric, Andrew, Brian, Roger, Steffan (Natural/Online, en-US or en-GB)
    if (/\bGuy\b/i.test(name)) return (isNatural && isUsOrGb) ? 1000 : (isNatural ? 950 : 890);
    if (/\bChristopher\b/i.test(name)) return (isNatural && isUsOrGb) ? 990 : (isNatural ? 940 : 880);
    if (/\bRyan\b/i.test(name)) return (isNatural && isUsOrGb) ? 980 : (isNatural ? 930 : 870);
    if (/\bEric\b/i.test(name)) return (isNatural && isUsOrGb) ? 970 : (isNatural ? 920 : 860);
    if (/\bAndrew\b/i.test(name)) return (isNatural && isUsOrGb) ? 960 : (isNatural ? 910 : 850);
    if (/\bBrian\b/i.test(name)) return (isNatural && isUsOrGb) ? 950 : (isNatural ? 900 : 840);
    if (/\bRoger\b/i.test(name)) return (isNatural && isUsOrGb) ? 940 : (isNatural ? 890 : 830);
    if (/\bSteffan\b/i.test(name)) return (isNatural && isUsOrGb) ? 930 : (isNatural ? 880 : 820);

    // Then "Google UK English Male"
    if (/Google UK English Male/i.test(name)) {
      return 800;
    }

    // Then David, Mark, George
    if (/\bDavid\b/i.test(name)) return isNatural ? 770 : 750;
    if (/\bMark\b/i.test(name)) return isNatural ? 740 : 720;
    if (/\bGeorge\b/i.test(name)) return isNatural ? 710 : 690;

    // Then any other male-named English voice
    if (/\b(?:Male|Daniel|Oliver|Arthur|James|Thomas|William|Michael|Paul|Richard|Charles|Edward|Henry|Jack|Harry|Jacob|Alfie|Noah|Leo|Oscar|Archie|Logan|Lucas|Ethan|Mason|Harrison|Freddie|Isaac|Jameson)\b/i.test(name)) {
      return isNatural ? 600 : 500;
    }

    if (isNatural) return 300;
    return 50;
  }

  var cachedVoice = null;
  var STORAGE_KEY_VOICE = "aegis_aura_voice";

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

  function updateVoiceDisplay(voice) {
    if (typeof document !== "undefined" && typeof voiceActiveNameEl !== "undefined" && voiceActiveNameEl) {
      voiceActiveNameEl.textContent = voice && voice.name ? ("Voice: " + voice.name) : "Voice: Default";
    }
  }

  function rebuildVoicePicker(voices, selectedVoice) {
    if (typeof document === "undefined" || typeof voicePickerEl === "undefined" || !voicePickerEl) return;
    if (currentLang !== "en") {
      voicePickerEl.hidden = true;
      return;
    }
    voicePickerEl.hidden = false;

    while (voicePickerEl.firstChild) {
      voicePickerEl.removeChild(voicePickerEl.firstChild);
    }

    var enVoices = [];
    for (var i = 0; i < voices.length; i++) {
      var v = voices[i];
      var sc = scoreVoice(v, "en");
      if (sc > 0) {
        enVoices.push({ voice: v, score: sc });
      }
    }

    enVoices.sort(function (a, b) {
      return b.score - a.score;
    });

    for (var j = 0; j < enVoices.length; j++) {
      var opt = document.createElement("option");
      opt.value = enVoices[j].voice.name;
      opt.textContent = enVoices[j].voice.name;
      if (selectedVoice && enVoices[j].voice.name === selectedVoice.name) {
        opt.selected = true;
      }
      voicePickerEl.appendChild(opt);
    }

    if (selectedVoice) {
      voicePickerEl.value = selectedVoice.name;
    }
  }

  function pickVoice(lang, optVoices) {
    var voices = optVoices || ((typeof window !== "undefined" && window.speechSynthesis) ? (window.speechSynthesis.getVoices() || []) : []);
    if (!voices.length) {
      updateVoiceDisplay(cachedVoice);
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
    }

    if (chosenVoice) {
      cachedVoice = chosenVoice;
    }

    updateVoiceDisplay(cachedVoice || chosenVoice);
    if (!optVoices) {
      rebuildVoicePicker(voices, cachedVoice || chosenVoice);
    }
    return cachedVoice || chosenVoice;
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
  var ringCaption = document.getElementById("voice-ring-caption");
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
  var voicePickerEl = document.getElementById("voice-picker");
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
  // 1. Aegis Ring 2D Visualizer (Center Core + 9 Pipeline Gate Arc Segments)
  // =========================================================================

  var animTime = 0;
  var rafId = null;
  var baseCoreRadius = 60;
  var ringRadius = 146;
  var outerHairlineRadius = 173;
  var numRadius = 161;
  var ringLineWidth = 9;
  var gapAngle = 0.08; // gap between segments in radians (~4.5 deg)
  var totalGapAngle = 9 * gapAngle;
  var segSweep = (Math.PI * 2 - totalGapAngle) / 9;

  // Pipeline tracking state for the 9 gates
  var currentCompletedGates = [];
  var currentActiveGate = -1;
  var isWaitingApproval = false;
  var settledKind = null; // 'allow' | 'stop' | 'wait' | 'not_done' | null
  var stoppedGateIdx = -1;
  var isRingNeutralIdle = false;
  var ringResetTimer = null;

  // Interactive pointer tracking
  var coreLeanX = 0;
  var coreLeanY = 0;
  var targetLeanX = 0;
  var targetLeanY = 0;
  var hoveredSegment = -1;

  // Dynamic animation triggers
  var speakingPulse = 0;
  var shakeTimer = 0;
  var shakeX = 0;
  var shakeY = 0;
  var allowedRippleProgress = 0;
  var micRipples = [];
  var lastMicRippleTime = 0;

  function triggerSpeakingBoundaryPulse() {
    speakingPulse = 1.0;
  }

  function triggerBlockedShake() {
    shakeTimer = 0.55;
  }

  function triggerAllowedRipple() {
    allowedRippleProgress = 0.01;
  }

  function hexToRgba(hexOrCss, alpha) {
    if (!hexOrCss) return "rgba(128, 128, 128, " + alpha + ")";
    var str = hexOrCss.trim();
    if (str.indexOf("rgb") === 0) {
      return str.replace(/rgba?\(([^)]+)\)/, function (_, vals) {
        var parts = vals.split(",");
        return "rgba(" + parts[0].trim() + ", " + parts[1].trim() + ", " + parts[2].trim() + ", " + alpha + ")";
      });
    }
    if (str.indexOf("#") === 0) {
      var hex = str.slice(1);
      if (hex.length === 3) {
        hex = hex[0] + hex[0] + hex[1] + hex[1] + hex[2] + hex[2];
      }
      var r = parseInt(hex.slice(0, 2), 16) || 0;
      var g = parseInt(hex.slice(2, 4), 16) || 0;
      var b = parseInt(hex.slice(4, 6), 16) || 0;
      return "rgba(" + r + ", " + g + ", " + b + ", " + alpha + ")";
    }
    return str;
  }

  function getThemeColors() {
    var style = window.getComputedStyle(document.documentElement);
    var isLight = document.documentElement.getAttribute("data-theme") === "light";
    return {
      isLight: isLight,
      accent: style.getPropertyValue("--accent").trim() || "#2A55E5",
      ok: style.getPropertyValue("--ok").trim() || "#0D684A",
      stop: style.getPropertyValue("--stop").trim() || "#B91C1C",
      wait: style.getPropertyValue("--wait").trim() || "#9A5A00",
      line: style.getPropertyValue("--line").trim() || (isLight ? "#D9DEE7" : "#222B3B"),
      ink: style.getPropertyValue("--ink").trim() || (isLight ? "#111827" : "#F5F7FA"),
      inkMuted: style.getPropertyValue("--ink-3").trim() || (isLight ? "#5F6A7C" : "#8894A8")
    };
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
      rawLevel = 0.22 + 0.14 * Math.sin(animTime * 3.5);
    }
    smoothedMicLevel = smoothedMicLevel * 0.7 + rawLevel * 0.3;
    return smoothedMicLevel;
  }

  function updateRingCaption() {
    if (!ringCaption) return;
    if (hoveredSegment >= 0 && hoveredSegment < 9) {
      var sIdx = hoveredSegment;
      var label = (stageLabels && stageLabels[sIdx]) ? stageLabels[sIdx] : ("Gate " + (sIdx + 1));
      var statusText = "";
      if (stoppedGateIdx === sIdx && (settledKind === "stop" || settledKind === "not_done")) {
        statusText = "Stopped";
      } else if (isWaitingApproval && sIdx === 6) {
        statusText = "Waiting for approval";
      } else if (settledKind === "allow" || currentCompletedGates.indexOf(sIdx) !== -1) {
        statusText = "Passed";
      } else if (currentActiveGate === sIdx) {
        statusText = "Active";
      }
      ringCaption.textContent = "Gate " + (sIdx + 1) + ": " + label + (statusText ? " (" + statusText + ")" : "");
      return;
    }

    if (currentState === "listening") {
      ringCaption.textContent = currentLang === "hi" ? "सुन रहा हूँ… टैप करके पूरा करें" : "Listening… tap core to finish";
    } else if (currentState === "thinking") {
      ringCaption.textContent = currentLang === "hi" ? "सुरक्षा गेट्स का सत्यापन जारी है…" : "Verifying security gates…";
    } else if (currentState === "speaking") {
      ringCaption.textContent = currentLang === "hi" ? "ऑरा बोल रहा है…" : "Aura is speaking…";
    } else {
      ringCaption.textContent = currentLang === "hi" ? "बोलने के लिए टैप करें" : "Tap to talk";
    }
  }

  function syncCanvasDPR() {
    var dpr = Math.min(window.devicePixelRatio || 1, 2);
    var rect = canvas.getBoundingClientRect();
    var cssW = rect.width || 440;
    var cssH = rect.height || 440;
    var targetW = Math.round(cssW * dpr);
    var targetH = Math.round(cssH * dpr);
    if (canvas.width !== targetW || canvas.height !== targetH) {
      canvas.width = targetW;
      canvas.height = targetH;
    }
  }

  function getSegmentColor(idx, colors, nowSec) {
    if (isRingNeutralIdle) {
      return hexToRgba(colors.inkMuted, 0.45);
    }
    if (stoppedGateIdx === idx && (settledKind === "stop" || settledKind === "not_done")) {
      return colors.stop;
    }
    if (isWaitingApproval && idx === 6) {
      var pulseA = 0.55 + 0.45 * Math.sin(nowSec * 6.0);
      return hexToRgba(colors.wait, pulseA);
    }
    if (settledKind === "allow" || currentCompletedGates.indexOf(idx) !== -1) {
      return colors.ok;
    }
    if (currentActiveGate === idx && !isWaitingApproval) {
      var actA = 0.65 + 0.35 * Math.sin(nowSec * 5.0);
      return hexToRgba(colors.accent, actA);
    }
    if (currentState === "thinking") {
      var sweepPos = (animTime * 3.2) % 9;
      var d = Math.abs(idx - sweepPos);
      if (d > 4.5) d = 9 - d;
      var intensity = Math.max(0, 1 - d * 0.9);
      if (intensity > 0) {
        return hexToRgba(colors.accent, 0.35 + intensity * 0.65);
      }
    }
    return hexToRgba(colors.inkMuted, 0.45);
  }

  function drawStaticFrame() {
    syncCanvasDPR();
    ctx.clearRect(0, 0, canvas.width, canvas.height);
    ctx.save();
    ctx.scale(canvas.width / 440, canvas.height / 440);

    var cx = 220;
    var cy = 220;
    var colors = getThemeColors();

    // Outer hairline ring
    ctx.beginPath();
    ctx.arc(cx, cy, outerHairlineRadius, 0, Math.PI * 2);
    ctx.strokeStyle = hexToRgba(colors.line, colors.isLight ? 0.6 : 0.35);
    ctx.lineWidth = 1.0;
    ctx.stroke();

    // 9 Arc Segments + Gate numbers
    ctx.font = "600 10px monospace";
    ctx.textAlign = "center";
    ctx.textBaseline = "middle";

    for (var i = 0; i < 9; i++) {
      var segStart = -Math.PI / 2 + (gapAngle / 2) + i * (segSweep + gapAngle);
      var segEnd = segStart + segSweep;
      var segColor = getSegmentColor(i, colors, 0);

      ctx.beginPath();
      ctx.arc(cx, cy, ringRadius, segStart, segEnd);
      ctx.strokeStyle = segColor;
      ctx.lineWidth = ringLineWidth;
      ctx.lineCap = "round";
      ctx.stroke();

      var midAngle = segStart + segSweep / 2;
      var numX = cx + Math.cos(midAngle) * numRadius;
      var numY = cy + Math.sin(midAngle) * numRadius;
      var numColor = isRingNeutralIdle
        ? hexToRgba(colors.inkMuted, 0.7)
        : (stoppedGateIdx === i && (settledKind === "stop" || settledKind === "not_done"))
        ? colors.stop
        : (isWaitingApproval && i === 6)
        ? colors.wait
        : (settledKind === "allow" || currentCompletedGates.indexOf(i) !== -1)
        ? colors.ok
        : (currentActiveGate === i)
        ? colors.accent
        : hexToRgba(colors.inkMuted, 0.7);

      ctx.fillStyle = numColor;
      ctx.fillText(String(i + 1), numX, numY);
    }

    // Static Soft Core (flat soft radial gradient, no gleam)
    var coreColor = colors.accent;
    if (!isRingNeutralIdle) {
      if (settledKind === "stop" || settledKind === "not_done") {
        coreColor = colors.stop;
      } else if (settledKind === "allow") {
        coreColor = colors.ok;
      } else if (currentState === "listening") {
        coreColor = colors.ok;
      } else if (currentState === "speaking") {
        coreColor = colors.accent;
      }
    }

    var r = baseCoreRadius;
    var halo = ctx.createRadialGradient(cx, cy, r * 0.7, cx, cy, r * 1.35);
    halo.addColorStop(0, hexToRgba(coreColor, 0.22));
    halo.addColorStop(1, hexToRgba(coreColor, 0));
    ctx.fillStyle = halo;
    ctx.beginPath();
    ctx.arc(cx, cy, r * 1.35, 0, Math.PI * 2);
    ctx.fill();

    var body = ctx.createRadialGradient(cx, cy, 0, cx, cy, r);
    body.addColorStop(0, hexToRgba(coreColor, 0.95));
    body.addColorStop(0.8, hexToRgba(coreColor, 0.82));
    body.addColorStop(1, hexToRgba(coreColor, 0.35));
    ctx.fillStyle = body;
    ctx.beginPath();
    ctx.arc(cx, cy, r, 0, Math.PI * 2);
    ctx.fill();

    ctx.restore();
  }

  function renderFrame() {
    if (isReducedMotion()) {
      drawStaticFrame();
      rafId = null;
      return;
    }

    syncCanvasDPR();
    ctx.clearRect(0, 0, canvas.width, canvas.height);
    ctx.save();
    ctx.scale(canvas.width / 440, canvas.height / 440);

    var cx = 220;
    var cy = 220;
    var colors = getThemeColors();
    var now = Date.now();
    animTime += 0.035;

    // Smooth pointer lean toward mouse
    coreLeanX += (targetLeanX - coreLeanX) * 0.12;
    coreLeanY += (targetLeanY - coreLeanY) * 0.12;

    // Shake timer update
    if (shakeTimer > 0) {
      shakeTimer -= 0.025;
      shakeX = Math.sin(shakeTimer * 50) * (shakeTimer * 12);
      shakeY = Math.cos(shakeTimer * 40) * (shakeTimer * 5);
      if (shakeTimer <= 0) {
        shakeTimer = 0;
        shakeX = 0;
        shakeY = 0;
      }
    } else {
      shakeX = 0;
      shakeY = 0;
    }

    // Speaking boundary pulse decay
    if (speakingPulse > 0.01) {
      speakingPulse *= 0.90;
    } else {
      speakingPulse = 0;
    }

    var micLevel = sampleMicLevel();

    // 1. Outer hairline ring
    ctx.beginPath();
    ctx.arc(cx, cy, outerHairlineRadius, 0, Math.PI * 2);
    ctx.strokeStyle = hexToRgba(colors.line, colors.isLight ? 0.6 : 0.35);
    ctx.lineWidth = 1.0;
    ctx.stroke();

    // 2. Draw 9 Arc Segments + Gate numbers
    ctx.font = "600 10px monospace";
    ctx.textAlign = "center";
    ctx.textBaseline = "middle";

    for (var i = 0; i < 9; i++) {
      var segStart = -Math.PI / 2 + (gapAngle / 2) + i * (segSweep + gapAngle);
      var segEnd = segStart + segSweep;
      var segColor = getSegmentColor(i, colors, animTime);
      var isHover = (hoveredSegment === i);

      if (isHover) {
        ctx.beginPath();
        ctx.arc(cx, cy, ringRadius, segStart, segEnd);
        ctx.strokeStyle = hexToRgba(segColor, 0.25);
        ctx.lineWidth = ringLineWidth + 6;
        ctx.lineCap = "round";
        ctx.stroke();
      }

      ctx.beginPath();
      ctx.arc(cx, cy, ringRadius, segStart, segEnd);
      ctx.strokeStyle = segColor;
      ctx.lineWidth = isHover ? (ringLineWidth + 2) : ringLineWidth;
      ctx.lineCap = "round";
      ctx.stroke();

      // Tiny gate number outside segment center
      var midAngle = segStart + segSweep / 2;
      var numX = cx + Math.cos(midAngle) * numRadius;
      var numY = cy + Math.sin(midAngle) * numRadius;
      var numColor = isRingNeutralIdle
        ? hexToRgba(colors.inkMuted, 0.7)
        : (stoppedGateIdx === i && (settledKind === "stop" || settledKind === "not_done"))
        ? colors.stop
        : (isWaitingApproval && i === 6)
        ? colors.wait
        : (settledKind === "allow" || currentCompletedGates.indexOf(i) !== -1)
        ? colors.ok
        : (currentActiveGate === i)
        ? colors.accent
        : hexToRgba(colors.inkMuted, 0.7);

      ctx.fillStyle = numColor;
      ctx.fillText(String(i + 1), numX, numY);
    }

    // 3. Allowed Green Ripple (when settleTurn allow fires)
    if (allowedRippleProgress > 0) {
      allowedRippleProgress += 0.024;
      var ripR = baseCoreRadius + (ringRadius + 30 - baseCoreRadius) * allowedRippleProgress;
      var ripA = Math.max(0, (1 - allowedRippleProgress) * 0.85);
      ctx.beginPath();
      ctx.arc(cx, cy, ripR, 0, Math.PI * 2);
      ctx.strokeStyle = hexToRgba(colors.ok, ripA);
      ctx.lineWidth = 2.5;
      ctx.stroke();
      if (allowedRippleProgress >= 1) {
        allowedRippleProgress = 0;
      }
    }

    // 4. Listening Mic Ripples
    var effCenterX = cx + coreLeanX + shakeX;
    var effCenterY = cy + coreLeanY + shakeY;

    if (currentState === "listening") {
      if (micLevel > 0.12 && (now - lastMicRippleTime > 200)) {
        micRipples.push({
          r: baseCoreRadius + 2,
          maxR: ringRadius - 6,
          alpha: Math.min(0.65, micLevel * 1.3),
          growth: 1.8 + micLevel * 2.8
        });
        lastMicRippleTime = now;
      }
    }

    for (var m = micRipples.length - 1; m >= 0; m--) {
      var mr = micRipples[m];
      mr.r += mr.growth;
      mr.alpha *= 0.94;
      if (mr.r >= mr.maxR || mr.alpha < 0.02) {
        micRipples.splice(m, 1);
        continue;
      }
      ctx.beginPath();
      ctx.arc(effCenterX, effCenterY, mr.r, 0, Math.PI * 2);
      ctx.strokeStyle = hexToRgba(colors.ok, mr.alpha);
      ctx.lineWidth = 1.6;
      ctx.stroke();
    }

    // 5. Center Soft Solid Core (flat soft radial gradient, no gleam)
    var coreRadius = baseCoreRadius;
    var coreColor = colors.accent;

    if (shakeTimer > 0) {
      coreColor = colors.stop;
      coreRadius = baseCoreRadius + 3.0;
    } else if (allowedRippleProgress > 0) {
      coreColor = colors.ok;
      coreRadius = baseCoreRadius + 2.5;
    } else if (currentState === "listening") {
      coreColor = colors.ok;
      coreRadius = baseCoreRadius + micLevel * 16.0;
    } else if (currentState === "thinking") {
      coreColor = colors.accent;
      coreRadius = baseCoreRadius + Math.sin(animTime * 4.5) * 4.0;
    } else if (currentState === "speaking") {
      coreColor = colors.accent; // Accent (lighter pulse), NOT amber!
      coreRadius = baseCoreRadius + speakingPulse * 16.0 + Math.sin(animTime * 4.0) * 4.0;
    } else {
      // Idle slow breathing
      if (!isRingNeutralIdle && settledKind === "allow") {
        coreColor = colors.ok;
      } else if (!isRingNeutralIdle && (settledKind === "stop" || settledKind === "not_done")) {
        coreColor = colors.stop;
      } else {
        coreColor = colors.accent;
      }
      coreRadius = baseCoreRadius + Math.sin(animTime * 2.0) * 2.5;
    }

    // Soft outer halo
    var haloGrad = ctx.createRadialGradient(effCenterX, effCenterY, coreRadius * 0.7, effCenterX, effCenterY, coreRadius * 1.35);
    haloGrad.addColorStop(0, hexToRgba(coreColor, 0.22));
    haloGrad.addColorStop(1, hexToRgba(coreColor, 0));
    ctx.fillStyle = haloGrad;
    ctx.beginPath();
    ctx.arc(effCenterX, effCenterY, coreRadius * 1.35, 0, Math.PI * 2);
    ctx.fill();

    // Solid soft core body (flat soft gradient, no specular gleam)
    var bodyGrad = ctx.createRadialGradient(effCenterX, effCenterY, 0, effCenterX, effCenterY, coreRadius);
    bodyGrad.addColorStop(0, hexToRgba(coreColor, 0.95));
    bodyGrad.addColorStop(0.8, hexToRgba(coreColor, 0.82));
    bodyGrad.addColorStop(1, hexToRgba(coreColor, 0.35));
    ctx.fillStyle = bodyGrad;
    ctx.beginPath();
    ctx.arc(effCenterX, effCenterY, coreRadius, 0, Math.PI * 2);
    ctx.fill();

    ctx.restore();
    rafId = window.requestAnimationFrame(renderFrame);
  }

  function ensureRenderLoop() {
    if (isReducedMotion()) {
      drawStaticFrame();
      return;
    }
    if (!rafId && !document.hidden) {
      rafId = window.requestAnimationFrame(renderFrame);
    }
  }

  function getCanvasPointerPos(e) {
    var rect = canvas.getBoundingClientRect();
    var x = ((e.clientX - rect.left) / (rect.width || 1)) * 440;
    var y = ((e.clientY - rect.top) / (rect.height || 1)) * 440;
    return { x: x, y: y };
  }

  // Pointer & Touch Interaction
  canvas.addEventListener("pointermove", function (e) {
    var pos = getCanvasPointerPos(e);
    var dx = pos.x - 220;
    var dy = pos.y - 220;
    var dist = Math.sqrt(dx * dx + dy * dy);

    // Lean core toward pointer
    var maxLean = 10;
    targetLeanX = (dist > 0) ? (dx / dist) * Math.min(dist * 0.08, maxLean) : 0;
    targetLeanY = (dist > 0) ? (dy / dist) * Math.min(dist * 0.08, maxLean) : 0;

    // Detect hovered ring segment
    if (Math.abs(dist - ringRadius) <= 18) {
      var angle = Math.atan2(dy, dx);
      var normAngle = angle - (-Math.PI / 2);
      while (normAngle < 0) normAngle += Math.PI * 2;
      while (normAngle >= Math.PI * 2) normAngle -= Math.PI * 2;

      var foundSeg = -1;
      for (var s = 0; s < 9; s++) {
        var sStart = (gapAngle / 2) + s * (segSweep + gapAngle);
        var sEnd = sStart + segSweep;
        if (normAngle >= sStart && normAngle <= sEnd) {
          foundSeg = s;
          break;
        }
      }
      hoveredSegment = foundSeg;
    } else {
      hoveredSegment = -1;
    }
    updateRingCaption();
  });

  canvas.addEventListener("pointerleave", function () {
    targetLeanX = 0;
    targetLeanY = 0;
    hoveredSegment = -1;
    updateRingCaption();
  });

  canvas.addEventListener("click", function (e) {
    var pos = getCanvasPointerPos(e);
    var dx = pos.x - 220;
    var dy = pos.y - 220;
    var dist = Math.sqrt(dx * dx + dy * dy);
    // Tap or click core area toggles listening
    if (dist <= ringRadius - 10) {
      toggleListening();
    }
  });

  canvas.addEventListener("keydown", function (e) {
    if (e.code === "Space" || e.code === "Enter") {
      e.preventDefault();
      toggleListening();
    }
  });

  document.addEventListener("visibilitychange", function () {
    if (document.hidden) {
      if (rafId) {
        window.cancelAnimationFrame(rafId);
        rafId = null;
      }
    } else {
      ensureRenderLoop();
    }
  });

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
    updateRingCaption();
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
    var v = pickVoice(currentLang);
    if (v) utt.voice = v;
    utt.rate = 1.0;
    utt.pitch = 1.0;
    utt.lang = (v && v.lang) ? v.lang : (currentLang === "hi" ? "hi-IN" : "en-US");

    utt.onboundary = function () {
      triggerSpeakingBoundaryPulse();
    };
    utt.onstart = function () { setOrbState("speaking", "SPEAKING"); };
    utt.onend = function () {
      speakingPulse = 0;
      if (currentState === "speaking") setOrbState("idle", "STANDBY");
    };
    utt.onerror = function () {
      speakingPulse = 0;
      if (currentState === "speaking") setOrbState("idle", "STANDBY");
    };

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

    // Sync Aegis ring pipeline state
    if (ringResetTimer) {
      clearTimeout(ringResetTimer);
      ringResetTimer = null;
    }
    isRingNeutralIdle = false;
    currentCompletedGates = [];
    currentActiveGate = 0;
    isWaitingApproval = false;
    settledKind = null;
    stoppedGateIdx = -1;
    updateRingCaption();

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

      settledKind = kind;
      stoppedGateIdx = (typeof stopIdx === "number") ? stopIdx : -1;
      isWaitingApproval = (kind === "wait");
      if (kind === "allow") {
        currentCompletedGates = [0, 1, 2, 3, 4, 5, 6, 7, 8];
        currentActiveGate = -1;
        triggerAllowedRipple();
      } else if (kind === "stop" || kind === "not_done") {
        triggerBlockedShake();
      }
      updateRingCaption();

      if (approvalAlert && !waitingForApproval) approvalAlert.classList.add("is-hidden");

      if (ringResetTimer) {
        clearTimeout(ringResetTimer);
        ringResetTimer = null;
      }
      isRingNeutralIdle = false;

      // 5 s after a settled result, return ring and core to the neutral idle look (accent core, dim segments) unless a new turn has started
      ringResetTimer = setTimeout(function () {
        if (!isTurnRunning) {
          isRingNeutralIdle = true;
          if (currentState === "idle") {
            setOrbState("idle", "STANDBY");
          }
          if (isReducedMotion()) {
            drawStaticFrame();
          }
        }
      }, 5000);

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
            var timeoutSentence = buildSpokenText({ decision: "STOP", stopped_at: "llm", error: "Timed out waiting for response." }, currentLang);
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

              currentCompletedGates = completedGates;
              currentActiveGate = (waitingForApproval ? 6 : (pollActiveStage === "llm" || pollActiveGate === 2 ? 2 : pollActiveGate));
              isWaitingApproval = waitingForApproval;
              updateRingCaption();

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
                    var waitSentence = buildSpokenText({ decision: "WAITING", outcome: "approval_waiting" }, currentLang);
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

  if (voicePickerEl) {
    voicePickerEl.addEventListener("change", function () {
      var chosenName = voicePickerEl.value;
      if (!chosenName || typeof window === "undefined" || !window.speechSynthesis) return;
      var voices = window.speechSynthesis.getVoices() || [];
      var chosen = null;
      for (var i = 0; i < voices.length; i++) {
        if (voices[i].name === chosenName) {
          chosen = voices[i];
          break;
        }
      }
      if (chosen) {
        cachedVoice = chosen;
        saveVoiceName(chosen.name);
        updateVoiceDisplay(chosen);

        try {
          window.speechSynthesis.cancel();
          var testUtt = new SpeechSynthesisUtterance("Hello, I'm Aura.");
          testUtt.voice = chosen;
          testUtt.lang = chosen.lang || "en-US";
          testUtt.rate = 1.0;
          testUtt.pitch = 1.0;
          testUtt.onboundary = function () {
            triggerSpeakingBoundaryPulse();
          };
          testUtt.onstart = function () { setOrbState("speaking", "SPEAKING"); };
          testUtt.onend = function () {
            speakingPulse = 0;
            if (currentState === "speaking") setOrbState("idle", "STANDBY");
          };
          testUtt.onerror = function () {
            speakingPulse = 0;
            if (currentState === "speaking") setOrbState("idle", "STANDBY");
          };
          window.speechSynthesis.speak(testUtt);
        } catch (e) {}
      }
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
    updateRingCaption();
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

  function updateModelWarmNotice(healthData) {
    var noticeEl = document.getElementById("model-warm-notice");
    if (!noticeEl) return;
    var worker = (healthData && healthData.worker) || null;
    if (worker && worker.model_warm === false) {
      noticeEl.textContent = "Model is loading. The first reply can take up to 2 minutes.";
    } else if (worker && worker.model_warm === true) {
      noticeEl.textContent = "";
    }
  }

  window.addEventListener("aegis:health", function (ev) {
    var d = ev && ev.detail;
    if (d) {
      var nextLabels = resolveStageLabels(d.environment, d.hardware_status);
      var changed = nextLabels.join("|") !== stageLabels.join("|");
      stageLabels = nextLabels;
      if (rail && rail.setLabels && changed && currentState === "idle" && !isTurnRunning && !hasSettledResult) {
        rail.setLabels(stageLabels);
      }
      updateModelWarmNotice(d);
    }
  });

  if (window.__aegisLastHealth) {
    updateModelWarmNotice(window.__aegisLastHealth);
  }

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
