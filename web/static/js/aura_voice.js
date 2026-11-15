/* web/static/js/aura_voice.js - Shared voice selection and clean reply utilities */
(function () {
  var KNOWN_FEMALE_REGEX = /(?:Neerja|Swara|Zira|Hazel|Heera|Kalpana|Susan|Jenny|Aria|Sonia|Mia|Libby|Maisie|Natasha|Clara|Emma|Samantha|Victoria|Karen|Moira|Tessa|Veena|Lekha|Aditi|Ava|Michelle|\bAna\b|Elsie|Hollie|\bFemale\b|\bWoman\b|\bGirl\b)/i;
  var STORAGE_KEY_VOICE = "aegis_aura_voice";
  var cachedVoice = null;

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

  function speakPlain(text, onEnd) {
    if (!text || typeof window === "undefined" || !window.speechSynthesis) return;
    try {
      window.speechSynthesis.cancel();
      var clean = cleanSpokenText(text);
      if (!clean) return;
      var utt = new SpeechSynthesisUtterance(clean);
      var v = pickVoice("en");
      if (v) utt.voice = v;
      utt.rate = 1.0;
      utt.pitch = 1.0;
      if (typeof onEnd === "function") {
        utt.onend = onEnd;
        utt.onerror = onEnd;
      }
      window.speechSynthesis.speak(utt);
    } catch (e) {}
  }

  var VoiceAPI = {
    KNOWN_FEMALE_REGEX: KNOWN_FEMALE_REGEX,
    STORAGE_KEY_VOICE: STORAGE_KEY_VOICE,
    scoreVoice: scoreVoice,
    pickVoice: pickVoice,
    getSavedVoiceName: getSavedVoiceName,
    saveVoiceName: saveVoiceName,
    cleanSpokenText: cleanSpokenText,
    cleanChatReply: cleanChatReply,
    speakPlain: speakPlain
  };

  if (typeof window !== "undefined") {
    window.AuraVoice = VoiceAPI;
  }
  if (typeof module !== "undefined" && module.exports) {
    module.exports = VoiceAPI;
  }
})();

