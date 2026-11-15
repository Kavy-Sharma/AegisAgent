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

  var GATE_NAMES = {
    1: "Detection",
    2: "Intent lock",
    3: "Model",
    4: "Role",
    5: "Parameters",
    6: "Rate limit",
    7: "Approval",
    8: "Device",
    9: "Output scan"
  };

  var GATE_INFO = {
    1: { name: "Detection", desc: "Checks whether the prompt contains prompt injection or jailbreak patterns." },
    2: { name: "Intent lock", desc: "Checks whether the requested action is on the allowed list for this system." },
    3: { name: "Model", desc: "Runs the local AI model to choose a tool and arguments." },
    4: { name: "Role check", desc: "Checks whether your user role is allowed to call the chosen tool." },
    5: { name: "Parameters", desc: "Validates all arguments against safe types and allowed ranges." },
    6: { name: "Rate limit", desc: "Prevents too many commands from running in a short time." },
    7: { name: "Approval", desc: "Asks an administrator before high-risk actions can run." },
    8: { name: "Device", desc: "Executes the action on the real or simulated hardware." },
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

  function getCaptionEls() {
    if (typeof document === "undefined") return [];
    var list = [];
    var c1 = document.getElementById("voice-ring-caption");
    if (c1) list.push(c1);
    var c2 = document.getElementById("aura-studio-caption");
    if (c2) list.push(c2);
    var c3 = document.getElementById("aura-stage-status");
    if (c3) list.push(c3);
    return list;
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

  function resolveTargets(target) {
    if (target) {
      if (typeof target === "string") {
        if (typeof document !== "undefined" && document.querySelectorAll) {
          return Array.prototype.slice.call(document.querySelectorAll(target));
        }
        return [];
      }
      if (Array.isArray(target)) {
        return target.filter(Boolean);
      }
      if (typeof NodeList !== "undefined" && target instanceof NodeList) {
        return Array.prototype.slice.call(target).filter(Boolean);
      }
      if (typeof target === "object") {
        return [target];
      }
      return [];
    }
    if (typeof document === "undefined") return [];
    var list = [];
    var def = el();
    if (def) list.push(def);
    var stage = document.getElementById("aura-mascot-stage");
    if (stage) list.push(stage);
    var studio = document.getElementById("aura-mascot-studio");
    if (studio) list.push(studio);
    var strip = document.getElementById("aura-pipeline-strip");
    if (strip) list.push(strip);
    var launcher = document.getElementById("aura-buddy-launcher");
    if (launcher) list.push(launcher);
    var panel = document.getElementById("aura-buddy-panel");
    if (panel) list.push(panel);
    return list;
  }

  function getGateEl(container, gateNum) {
    if (!container) return null;
    if (container.classList && (container.classList.contains("g" + gateNum) || container.classList.contains("step-" + gateNum))) {
      return container;
    }
    if (container.querySelector) {
      return container.querySelector(".gate.g" + gateNum + ", .pipeline-step.g" + gateNum + ", .step-" + gateNum);
    }
    return null;
  }

  function getGateLabelEl(container, gateNum) {
    if (!container || !container.querySelector) return null;
    return container.querySelector(".gate-label.gl" + gateNum + ", .gate-label[data-gate='" + gateNum + "']");
  }

  function clearMascotClasses(s) {
    if (!s || !s.classList) return;
    STATES.forEach(function(c) { s.classList.remove(c); });
    for (var i = 1; i <= 9; i++) {
      s.classList.remove("stop-" + i);
    }
  }

  function clearGateClasses(mascot) {
    if (!mascot) return;
    for (var i = 1; i <= 9; i++) {
      var gPath = getGateEl(mascot, i);
      if (gPath && gPath.classList) {
        gPath.classList.remove("is-pass", "is-stop", "is-active", "is-skip");
      }
      var gLbl = getGateLabelEl(mascot, i);
      if (gLbl && gLbl.classList) {
        gLbl.classList.remove("is-pass", "is-stop", "is-active", "is-skip");
      }
    }
  }

  function cancelReplay() {
    while (replayTimers.length > 0) {
      clearTimeout(replayTimers.pop());
    }
  }

  function updateTitles(optRoot) {
    var roots = [];
    if (optRoot) {
      roots = [optRoot];
    } else if (typeof document !== "undefined" && document.querySelectorAll) {
      var def = el();
      if (def) roots.push(def);
      var studioMascot = document.getElementById("aura-mascot-studio");
      if (studioMascot) roots.push(studioMascot);
      var strip = document.getElementById("aura-pipeline-strip");
      if (strip) roots.push(strip);
    }

    roots.forEach(function(root) {
      if (!root || !root.querySelector) return;
      for (var g = 1; g <= 9; g++) {
        var info = GATE_INFO[g];
        var outcome = lastOutcomes[g] || "no request yet";
        var titleText = "Gate " + g + " - " + info.name + ": " + info.desc + " - " + outcome;
        var grp = root.querySelector('.gate-group[data-gate="' + g + '"], .pipeline-step[data-gate="' + g + '"]');
        if (grp) {
          var tEl = grp.querySelector("title");
          if (tEl) {
            tEl.textContent = titleText;
          } else if (grp.setAttribute) {
            grp.setAttribute("title", titleText);
          }
        }
      }
    });
  }

  function showGateInfo(gateNum) {
    var caps = getCaptionEls();
    if (!isHovering && caps.length > 0) {
      savedCaptionText = caps[0].textContent;
      isHovering = true;
    }
    var info = GATE_INFO[gateNum];
    if (!info) return;
    var outcome = lastOutcomes[gateNum] || "no request yet";
    var text = "Gate " + gateNum + " - " + info.name + ": " + info.desc + " - " + outcome;
    caps.forEach(function(cap) {
      cap.textContent = text;
    });
    var pipeInfo = typeof document !== "undefined" ? document.getElementById("aura-pipeline-info") : null;
    if (pipeInfo) {
      pipeInfo.textContent = text;
    }
  }

  function hideGateInfo() {
    var caps = getCaptionEls();
    if (isHovering && savedCaptionText !== null) {
      caps.forEach(function(cap) {
        cap.textContent = savedCaptionText;
      });
    }
    isHovering = false;
    savedCaptionText = null;
    var pipeInfo = typeof document !== "undefined" ? document.getElementById("aura-pipeline-info") : null;
    if (pipeInfo) {
      pipeInfo.textContent = "Hover or focus a gate to learn more";
    }
  }

  function set(state, stopGate, optTarget) {
    var targets = resolveTargets(optTarget);
    if (targets.length === 0) return;
    clearTimeout(resetTimer);
    cancelReplay();
    targets.forEach(function(s) {
      clearMascotClasses(s);
      if (state === "idle" || state === "listening" || state === "thinking" || state === "off") {
        clearGateClasses(s);
      }
      if (state && state !== "idle" && s.classList) {
        s.classList.add("is-" + state);
      }
      if (typeof stopGate === "number" && stopGate >= 1 && stopGate <= 9 && s.classList) {
        s.classList.add("stop-" + stopGate);
      }
    });
    if (state === "allow" || state === "block") {
      resetTimer = setTimeout(function() {
        set("idle", null, optTarget);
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

  function live(activeStageName, steps, optTarget) {
    var targets = resolveTargets(optTarget);
    var caps = getCaptionEls();
    clearTimeout(resetTimer);
    cancelReplay();

    targets.forEach(function(mascot) {
      clearMascotClasses(mascot);
      if (mascot.classList) {
        mascot.classList.add("is-thinking");
      }
    });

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

    targets.forEach(function(mascot) {
      for (var i = 1; i <= 9; i++) {
        var gPath = getGateEl(mascot, i);
        var gLbl = getGateLabelEl(mascot, i);
        var cls = "";
        if (i === activeGate) {
          cls = "is-active";
        } else if (passedGates[i]) {
          cls = "is-pass";
        }
        if (gPath && gPath.classList) {
          gPath.classList.remove("is-pass", "is-stop", "is-active", "is-skip");
          if (cls) gPath.classList.add(cls);
        }
        if (gLbl && gLbl.classList) {
          gLbl.classList.remove("is-pass", "is-stop", "is-active", "is-skip");
          if (cls) gLbl.classList.add(cls);
        }
      }
    });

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
    if (!isHovering) {
      caps.forEach(function(cap) {
        cap.textContent = liveCaption;
      });
    }
  }

  function settleDirect(steps, finalState, optStopGate, optTarget) {
    var targets = resolveTargets(optTarget);
    var caps = getCaptionEls();
    clearTimeout(resetTimer);
    cancelReplay();

    var stateClass = (finalState === "allow") ? "is-allow" :
                     (finalState === "wait") ? "is-wait" : "is-block";

    targets.forEach(function(mascot) {
      clearMascotClasses(mascot);
      if (mascot.classList) {
        mascot.classList.add(stateClass);
      }
    });

    var outcomes = computeGateOutcomes(steps, finalState, optStopGate);

    for (var g = 1; g <= 9; g++) {
      lastOutcomes[g] = outcomes[g];
      var cls = (outcomes[g] === "passed") ? "is-pass" :
                (outcomes[g] === "stopped here") ? "is-stop" :
                (outcomes[g] === "waiting for admin approval") ? "is-active" : "is-skip";
      targets.forEach(function(mascot) {
        var gPath = getGateEl(mascot, g);
        if (gPath && gPath.classList) {
          gPath.classList.remove("is-pass", "is-stop", "is-active", "is-skip");
          gPath.classList.add(cls);
        }
        var gLbl = getGateLabelEl(mascot, g);
        if (gLbl && gLbl.classList) {
          gLbl.classList.remove("is-pass", "is-stop", "is-active", "is-skip");
          gLbl.classList.add(cls);
        }
      });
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
    if (!isHovering) {
      caps.forEach(function(cap) {
        cap.textContent = finalCap;
      });
    }

    if (finalState === "allow" || finalState === "block" || finalState === "stop" || finalState === "not_done") {
      resetTimer = setTimeout(function() {
        set("idle", null, optTarget);
      }, 6000);
    }
  }

  function replay(steps, finalState, optStopGate, optTarget) {
    var targets = resolveTargets(optTarget);
    var caps = getCaptionEls();
    clearTimeout(resetTimer);
    cancelReplay();

    var stateClass = (finalState === "allow") ? "is-allow" :
                     (finalState === "wait") ? "is-wait" : "is-block";

    targets.forEach(function(mascot) {
      clearMascotClasses(mascot);
      clearGateClasses(mascot);
      if (mascot.classList) {
        mascot.classList.add(stateClass);
      }
    });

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
      var oc = outcomes[gateNum];
      var cls = (oc === "passed") ? "is-pass" :
                (oc === "stopped here") ? "is-stop" :
                (oc === "waiting for admin approval") ? "is-active" : "is-skip";
      targets.forEach(function(mascot) {
        var gPath = getGateEl(mascot, gateNum);
        if (gPath && gPath.classList) {
          gPath.classList.remove("is-pass", "is-stop", "is-active", "is-skip");
          gPath.classList.add(cls);
        }
        var gLbl = getGateLabelEl(mascot, gateNum);
        if (gLbl && gLbl.classList) {
          gLbl.classList.remove("is-pass", "is-stop", "is-active", "is-skip");
          gLbl.classList.add(cls);
        }
      });

      var info = GATE_INFO[gateNum];
      var replayCaption = "Gate " + gateNum + " - " + info.name + ": " + oc + " (replay of the real checks)";

      savedCaptionText = replayCaption;
      if (!isHovering) {
        caps.forEach(function(cap) {
          cap.textContent = replayCaption;
        });
      }
    }

    for (var rem = stopReplayAfter + 1; rem <= 9; rem++) {
      targets.forEach(function(mascot) {
        var remPath = getGateEl(mascot, rem);
        if (remPath && remPath.classList) {
          remPath.classList.remove("is-pass", "is-stop", "is-active");
          remPath.classList.add("is-skip");
        }
        var remLbl = getGateLabelEl(mascot, rem);
        if (remLbl && remLbl.classList) {
          remLbl.classList.remove("is-pass", "is-stop", "is-active");
          remLbl.classList.add("is-skip");
        }
      });
    }

    if (isReducedMotion()) {
      for (var k = 1; k <= stopReplayAfter; k++) {
        applyGateOutcome(k);
      }
      if (finalState === "allow" || finalState === "block" || finalState === "stop" || finalState === "not_done") {
        resetTimer = setTimeout(function() {
          set("idle", null, optTarget);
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
        set("idle", null, optTarget);
      }, finalDelay);
    }
  }

  function initInteractions(optRoot) {
    var root = optRoot || (typeof document !== "undefined" ? document : null);
    if (!root || !root.querySelectorAll) return;

    var gateGroups = root.querySelectorAll(".gate-group, .pipeline-step, .gate-label-grp, .gate-label");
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

    updateTitles(root);
  }

  if (typeof document !== "undefined") {
    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", function() { initInteractions(); });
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
    GATE_NAMES: GATE_NAMES,
    lastOutcomes: lastOutcomes,
    computeGateOutcomes: computeGateOutcomes,
    initInteractions: initInteractions,
    showGateInfo: showGateInfo,
    hideGateInfo: hideGateInfo,
    updateTitles: updateTitles,
    resolveTargets: resolveTargets
  };

  if (typeof window !== "undefined") {
    window.AuraMascot = MascotAPI;
  }
  if (typeof module !== "undefined" && module.exports) {
    module.exports = MascotAPI;
  }
})();
