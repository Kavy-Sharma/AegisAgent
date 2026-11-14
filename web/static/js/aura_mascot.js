/* web/static/js/aura_mascot.js - class toggling only, strictly zero DOM injection/inline styles */
(function(){
  var STATES = ["is-listening", "is-thinking", "is-allow", "is-block", "is-wait", "is-off"];
  var resetTimer = null;
  var replayTimers = [];
  var isHovering = false;
  var savedCaptionText = null;

  var STAGE_TO_GATE = {
    "detection": 1,
    "injection": 1,
    "quarantine": 1,
    "intent": 2,
    "intent_lock": 2,
    "scope": 2,
    "llm": 3,
    "model": 3,
    "rbac": 4,
    "role": 4,
    "param_guard": 5,
    "parameters": 5,
    "parameter": 5,
    "params": 5,
    "rate_limit": 6,
    "rate": 6,
    "approval": 7,
    "human": 7,
    "hardware": 8,
    "device": 8,
    "tool": 8,
    "output_scan": 9,
    "output": 9
  };

  var GATE_INFO = {
    1: { name: "Injection scan", desc: "Checks whether the prompt contains prompt injection or jailbreak patterns." },
    2: { name: "Intent lock", desc: "Checks whether the requested action is on the allowed list for this system." },
    3: { name: "Model reasoning", desc: "Runs the local AI model to choose a tool and arguments." },
    4: { name: "Role check", desc: "Checks whether your user role is allowed to call the chosen tool." },
    5: { name: "Parameter check", desc: "Validates all arguments against safe types and allowed ranges." },
    6: { name: "Rate limit", desc: "Prevents too many commands from running in a short time." },
    7: { name: "Human approval", desc: "Asks an administrator before high-risk actions can run." },
    8: { name: "Device action", desc: "Executes the action on the real or simulated hardware." },
    9: { name: "Output scan", desc: "Checks the reply for leaked secrets, keys, or dangerous data." }
  };

  var lastOutcomes = {
    1: "no request yet",
    2: "no request yet",
    3: "no request yet",
    4: "no request yet",
    5: "no request yet",
    6: "no request yet",
    7: "no request yet",
    8: "no request yet",
    9: "no request yet"
  };

  function el() {
    return typeof document !== "undefined" ? document.getElementById("aura-mascot") : null;
  }

  function captionEl() {
    return typeof document !== "undefined" ? document.getElementById("voice-ring-caption") : null;
  }

  function isReducedMotion() {
    if (typeof window === "undefined" || !window.matchMedia) return false;
    return window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  }

  function stageToGate(stage) {
    if (!stage) return 0;
    var s = String(stage).toLowerCase().trim();
    return STAGE_TO_GATE[s] || 0;
  }

  function clearMascotClasses(s) {
    if (!s) return;
    STATES.forEach(function(c) { s.classList.remove(c); });
    for (var i = 1; i <= 9; i++) {
      s.classList.remove("stop-" + i);
    }
  }

  function clearGateClasses() {
    var mascot = el();
    if (!mascot) return;
    for (var i = 1; i <= 9; i++) {
      var gPath = mascot.querySelector(".gate.g" + i);
      if (gPath) {
        gPath.classList.remove("is-pass", "is-stop", "is-active", "is-skip");
      }
    }
  }

  function cancelReplay() {
    while (replayTimers.length > 0) {
      clearTimeout(replayTimers.pop());
    }
  }

  function updateTitles() {
    var mascot = el();
    if (!mascot) return;
    for (var g = 1; g <= 9; g++) {
      var info = GATE_INFO[g];
      var outcome = lastOutcomes[g] || "no request yet";
      var titleText = "Gate " + g + " - " + info.name + ": " + info.desc + " - " + outcome;
      var grp = mascot.querySelector('.gate-group[data-gate="' + g + '"]');
      if (grp) {
        var tEl = grp.querySelector("title");
        if (tEl) {
          tEl.textContent = titleText;
        }
      }
    }
  }

  function showGateInfo(gateNum) {
    var cap = captionEl();
    if (!cap) return;
    if (!isHovering) {
      savedCaptionText = cap.textContent;
      isHovering = true;
    }
    var info = GATE_INFO[gateNum];
    if (!info) return;
    var outcome = lastOutcomes[gateNum] || "no request yet";
    cap.textContent = "Gate " + gateNum + " - " + info.name + ": " + info.desc + " - " + outcome;
  }

  function hideGateInfo() {
    var cap = captionEl();
    if (!cap || !isHovering) return;
    if (savedCaptionText !== null) {
      cap.textContent = savedCaptionText;
    }
    isHovering = false;
    savedCaptionText = null;
  }

  function set(state, stopGate) {
    var s = el();
    if (!s) return;
    clearTimeout(resetTimer);
    cancelReplay();
    clearMascotClasses(s);
    if (state === "idle" || state === "listening" || state === "thinking" || state === "off") {
      clearGateClasses();
    }
    if (state && state !== "idle") {
      s.classList.add("is-" + state);
    }
    if (typeof stopGate === "number" && stopGate >= 1 && stopGate <= 9) {
      s.classList.add("stop-" + stopGate);
    }
    if (state === "allow" || state === "block") {
      resetTimer = setTimeout(function() {
        set("idle");
      }, 6000);
    }
  }

  function computeGateOutcomes(steps, finalState, optStopGate) {
    var outcomes = {};
    var passedGates = {};
    var stoppedGate = 0;
    var isWaiting = (finalState === "wait");

    if (Array.isArray(steps) && steps.length > 0) {
      steps.forEach(function(s) {
        var g = stageToGate(s.stage || s.name || s.id);
        if (g >= 1 && g <= 9) {
          var st = String(s.status || "").toLowerCase();
          if (st === "pass" || st === "ok" || st === "allow" || st === "allowed") {
            passedGates[g] = true;
          } else if (st === "block" || st === "deny" || st === "denied" || st === "stop" || st === "stopped" || st === "error" || st === "failed") {
            if (!stoppedGate || g < stoppedGate) {
              stoppedGate = g;
            }
          } else if (st === "waiting" || st === "review" || st === "hold") {
            isWaiting = true;
          }
        }
      });
    }

    if (!stoppedGate && typeof optStopGate === "number" && optStopGate >= 1 && optStopGate <= 9) {
      if (finalState !== "allow" && !isWaiting) {
        stoppedGate = optStopGate;
      }
    }

    for (var i = 1; i <= 9; i++) {
      if (finalState === "allow") {
        if (passedGates[i]) {
          outcomes[i] = "passed";
        } else {
          outcomes[i] = "not needed for this request";
        }
      } else if (isWaiting) {
        if (i < 7) {
          outcomes[i] = passedGates[i] ? "passed" : "not needed for this request";
        } else if (i === 7) {
          outcomes[i] = "waiting for admin approval";
        } else {
          outcomes[i] = "not reached (an earlier gate stopped the request)";
        }
      } else {
        var sGate = stoppedGate || 1;
        if (i < sGate) {
          outcomes[i] = passedGates[i] ? "passed" : "not needed for this request";
        } else if (i === sGate) {
          outcomes[i] = "stopped here";
        } else {
          outcomes[i] = "not reached (an earlier gate stopped the request)";
        }
      }
    }

    return outcomes;
  }

  function live(activeStageName, steps) {
    var mascot = el();
    var cap = captionEl();
    clearTimeout(resetTimer);
    cancelReplay();

    if (mascot) {
      clearMascotClasses(mascot);
      mascot.classList.add("is-thinking");
    }

    var activeGate = stageToGate(activeStageName);
    var passedGates = {};
    if (Array.isArray(steps)) {
      steps.forEach(function(s) {
        var g = stageToGate(s.stage || s.name || s.id);
        if (g >= 1 && g <= 9) {
          var st = String(s.status || "").toLowerCase();
          if (st === "pass" || st === "ok" || st === "allow" || st === "allowed") {
            passedGates[g] = true;
          }
        }
      });
    }

    for (var i = 1; i <= 9; i++) {
      if (mascot) {
        var gPath = mascot.querySelector(".gate.g" + i);
        if (gPath) {
          gPath.classList.remove("is-pass", "is-stop", "is-active", "is-skip");
          if (i === activeGate) {
            gPath.classList.add("is-active");
          } else if (passedGates[i]) {
            gPath.classList.add("is-pass");
          }
        }
      }
    }

    var liveCaption = "";
    if (activeGate === 3) {
      liveCaption = "Gate 3 - Model: the local AI is thinking (the first request can take over a minute)";
    } else if (activeGate >= 1 && activeGate <= 9) {
      var info = GATE_INFO[activeGate];
      liveCaption = "Gate " + activeGate + " - " + info.name + ": working...";
    } else {
      liveCaption = "Checking...";
    }

    savedCaptionText = liveCaption;
    if (cap && !isHovering) {
      cap.textContent = liveCaption;
    }
  }

  function settleDirect(steps, finalState, optStopGate) {
    var mascot = el();
    var cap = captionEl();
    clearTimeout(resetTimer);
    cancelReplay();

    if (mascot) {
      clearMascotClasses(mascot);
      var stateClass = (finalState === "allow") ? "is-allow" :
                       (finalState === "wait") ? "is-wait" : "is-block";
      mascot.classList.add(stateClass);
    }

    var outcomes = computeGateOutcomes(steps, finalState, optStopGate);

    for (var g = 1; g <= 9; g++) {
      lastOutcomes[g] = outcomes[g];
      if (mascot) {
        var gPath = mascot.querySelector(".gate.g" + g);
        if (gPath) {
          gPath.classList.remove("is-pass", "is-stop", "is-active", "is-skip");
          if (outcomes[g] === "passed") {
            gPath.classList.add("is-pass");
          } else if (outcomes[g] === "stopped here") {
            gPath.classList.add("is-stop");
          } else if (outcomes[g] === "waiting for admin approval") {
            gPath.classList.add("is-active");
          } else {
            gPath.classList.add("is-skip");
          }
        }
      }
    }
    updateTitles();

    var finalCap = "";
    if (finalState === "allow") {
      finalCap = "All 9 gates passed";
    } else if (finalState === "wait") {
      finalCap = "Gate 7 - Human approval: waiting for admin approval";
    } else {
      var stoppedAtGate = 1;
      for (var chk = 1; chk <= 9; chk++) {
        if (outcomes[chk] === "stopped here") {
          stoppedAtGate = chk;
          break;
        }
      }
      finalCap = "Gate " + stoppedAtGate + " - " + GATE_INFO[stoppedAtGate].name + ": stopped here";
    }

    savedCaptionText = finalCap;
    if (cap && !isHovering) {
      cap.textContent = finalCap;
    }

    if (finalState === "allow" || finalState === "block" || finalState === "stop" || finalState === "not_done") {
      resetTimer = setTimeout(function() {
        set("idle");
      }, 6000);
    }
  }

  function replay(steps, finalState, optStopGate) {
    var mascot = el();
    var cap = captionEl();
    clearTimeout(resetTimer);
    cancelReplay();

    if (mascot) {
      clearMascotClasses(mascot);
      clearGateClasses();
      var stateClass = (finalState === "allow") ? "is-allow" :
                       (finalState === "wait") ? "is-wait" : "is-block";
      mascot.classList.add(stateClass);
    }

    var outcomes = computeGateOutcomes(steps, finalState, optStopGate);

    for (var g = 1; g <= 9; g++) {
      lastOutcomes[g] = outcomes[g];
    }
    updateTitles();

    var stopReplayAfter = 9;
    for (var chk = 1; chk <= 9; chk++) {
      if (outcomes[chk] === "stopped here" || outcomes[chk] === "waiting for admin approval") {
        stopReplayAfter = chk;
        break;
      }
    }

    function applyGateOutcome(gateNum) {
      if (!mascot) return;
      var gPath = mascot.querySelector(".gate.g" + gateNum);
      var oc = outcomes[gateNum];
      if (gPath) {
        gPath.classList.remove("is-pass", "is-stop", "is-active", "is-skip");
        if (oc === "passed") {
          gPath.classList.add("is-pass");
        } else if (oc === "stopped here") {
          gPath.classList.add("is-stop");
        } else if (oc === "waiting for admin approval") {
          gPath.classList.add("is-active");
        } else {
          gPath.classList.add("is-skip");
        }
      }

      var info = GATE_INFO[gateNum];
      var replayCaption = "Gate " + gateNum + " - " + info.name + ": " + oc + " (replay of the real checks)";

      savedCaptionText = replayCaption;
      if (cap && !isHovering) {
        cap.textContent = replayCaption;
      }
    }

    for (var rem = stopReplayAfter + 1; rem <= 9; rem++) {
      if (mascot) {
        var remPath = mascot.querySelector(".gate.g" + rem);
        if (remPath) {
          remPath.classList.remove("is-pass", "is-stop", "is-active");
          remPath.classList.add("is-skip");
        }
      }
    }

    if (isReducedMotion()) {
      for (var k = 1; k <= stopReplayAfter; k++) {
        applyGateOutcome(k);
      }
      if (finalState === "allow" || finalState === "block" || finalState === "stop" || finalState === "not_done") {
        resetTimer = setTimeout(function() {
          set("idle");
        }, 6000);
      }
      return;
    }

    var delayStepMs = 250;
    var stepIndex = 0;

    function scheduleGate(gateNum, delay) {
      var tid = setTimeout(function() {
        applyGateOutcome(gateNum);
      }, delay);
      replayTimers.push(tid);
    }

    for (var currentGate = 1; currentGate <= stopReplayAfter; currentGate++) {
      scheduleGate(currentGate, stepIndex * delayStepMs);
      stepIndex++;
    }

    if (finalState === "allow" || finalState === "block" || finalState === "stop" || finalState === "not_done") {
      var finalDelay = (stepIndex * delayStepMs) + 6000;
      resetTimer = setTimeout(function() {
        set("idle");
      }, finalDelay);
    }
  }

  function initInteractions() {
    var mascot = el();
    if (!mascot) return;

    var gateGroups = mascot.querySelectorAll(".gate-group");
    gateGroups.forEach(function(grp) {
      var gateAttr = grp.getAttribute("data-gate");
      var gateNum = parseInt(gateAttr, 10);
      if (!gateNum || gateNum < 1 || gateNum > 9) return;

      grp.addEventListener("pointerenter", function() {
        showGateInfo(gateNum);
      });
      grp.addEventListener("pointerleave", function() {
        hideGateInfo();
      });
      grp.addEventListener("focus", function() {
        showGateInfo(gateNum);
      });
      grp.addEventListener("blur", function() {
        hideGateInfo();
      });
      grp.addEventListener("touchstart", function() {
        showGateInfo(gateNum);
      }, { passive: true });
    });

    updateTitles();
  }

  if (typeof document !== "undefined") {
    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", initInteractions);
    } else {
      initInteractions();
    }
  }

  var MascotAPI = {
    set: set,
    live: live,
    settleDirect: settleDirect,
    replay: replay,
    cancelReplay: cancelReplay,
    stageToGate: stageToGate,
    STAGE_TO_GATE: STAGE_TO_GATE,
    GATE_INFO: GATE_INFO,
    lastOutcomes: lastOutcomes,
    computeGateOutcomes: computeGateOutcomes
  };

  if (typeof window !== "undefined") {
    window.AuraMascot = MascotAPI;
  }
  if (typeof module !== "undefined" && module.exports) {
    module.exports = MascotAPI;
  }
})();
