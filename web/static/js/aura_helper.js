/**
 * Aura Helper: Companion Pod & Launcher Controller (web/static/js/aura_helper.js)
 * Pure renderer subscribing to AuraCore.
 * Replaces the old corner chat panel with the 92px Dotface Launcher and 150px Pod.
 */
(function () {
  "use strict";

  if (typeof window !== "undefined" && window.__auraHelperLoaded) {
    return;
  }
  if (typeof window !== "undefined") {
    window.__auraHelperLoaded = true;
  }

  var MOOD_NAMES = {
    idle: "Calm",
    think: "Thinking",
    allow: "Pleased",
    block: "Alert",
    wait: "Waiting",
    off: "Resting"
  };

  var dom = {};
  var stageCloned = false;

  function $(id) {
    return document.getElementById(id);
  }

  function query(sel, root) {
    return (root || document).querySelector(sel);
  }

  function queryAll(sel, root) {
    return [].slice.call((root || document).querySelectorAll(sel));
  }

  function cacheDom() {
    dom.launcher = $("aura-launcher");
    dom.launcherBadge = $("aura-launcher-badge");
    dom.launcherFace = $("aura-launcher-face");
    dom.pod = $("aura-pod");
    dom.podPillText = $("aura-pod-pill-text");
    dom.podThemeBtn = $("aura-pod-theme");
    dom.podExpandBtn = $("aura-pod-expand");
    dom.podCloseBtn = $("aura-pod-close");
    dom.podFace = $("aura-pod-face");
    dom.podMood = $("aura-pod-mood");
    dom.podYou = $("aura-pod-you");
    dom.podSaid = $("aura-pod-said");
    dom.podPg = $("aura-pod-pg");
    dom.podPv = $("aura-pod-pv");
    dom.podAppr = $("aura-pod-appr");
    dom.podChips = $("aura-pod-chips");
    dom.podForm = $("aura-pod-form");
    dom.podMic = $("aura-pod-mic");
    dom.podInp = $("aura-pod-inp");
    dom.podSend = $("aura-pod-send");
    dom.overlay = $("aura-stage-overlay");
    dom.template = $("aura-stage-template");
  }

  function isVoicePage() {
    return Boolean(
      (window.location && window.location.pathname === "/voice") ||
      document.getElementById("view-voice") ||
      document.querySelector('[data-page-mode="true"]')
    );
  }

  /* --------------------------------------------------------------------------
     Face Gate Dots & Eyes/Mouth Updater
     -------------------------------------------------------------------------- */
  function updateDotFace(svg, mood, gates) {
    if (!svg) return;

    // 1. Gates
    if (gates && gates.length) {
      for (var i = 0; i < 9; i++) {
        var g = gates[i] || { state: "none" };
        var dot = query(".as-g" + (i + 1), svg);
        if (dot) {
          dot.classList.remove("is-pass", "is-active", "is-stop");
          if (g.state === "pass") dot.classList.add("is-pass");
          else if (g.state === "active") dot.classList.add("is-active");
          else if (g.state === "stop") dot.classList.add("is-stop");
        }
      }
    }

    // 2. Eyes
    var eyeModes = {
      idle: "open",
      think: "open",
      allow: "happy",
      block: "block",
      wait: "wait",
      off: "off"
    };
    var activeEye = eyeModes[mood] || "open";

    ["open", "happy", "block", "wait", "off"].forEach(function (name) {
      var eset = query(".as-e-" + name, svg);
      if (eset) {
        eset.classList.toggle("as-show", name === activeEye);
      }
    });

    // 3. Mouth
    var mouth = query(".as-mouth", svg);
    if (mouth) {
      var dMap = {
        allow: "M108 172q22 20 44 0",
        block: "M114 178h32",
        wait: "M118 176h24",
        off: "M118 176h24"
      };
      mouth.setAttribute("d", dMap[mood] || "M112 172q18 12 36 0");
    }
  }

  /* --------------------------------------------------------------------------
     Pod Approvals Rendering
     -------------------------------------------------------------------------- */
  function renderPodApprovals(state) {
    if (!dom.podAppr) return;
    dom.podAppr.textContent = "";

    if (!state.pending || !state.pending.length) {
      return;
    }

    state.pending.forEach(function (item) {
      var card = document.createElement("div");
      card.className = "as-ap";

      var row = document.createElement("div");
      row.className = "as-r";

      var title = document.createElement("b");
      title.textContent = item.tool_name || "Privileged action";

      var time = document.createElement("em");
      time.textContent = (item.timeout_seconds || 60) + " s";

      row.appendChild(title);
      row.appendChild(time);

      var bar = document.createElement("div");
      bar.className = "as-bar";
      var barInner = document.createElement("i");
      bar.appendChild(barInner);

      card.appendChild(row);
      card.appendChild(bar);

      if (state.role === "admin") {
        var btns = document.createElement("div");
        btns.className = "as-btns";

        var approveBtn = document.createElement("button");
        approveBtn.type = "button";
        approveBtn.className = "as-btn as-go";
        approveBtn.textContent = "Approve";
        approveBtn.addEventListener("click", function () {
          AuraCore.decideApproval(item.request_id, item.request_hash, true);
        });

        var denyBtn = document.createElement("button");
        denyBtn.type = "button";
        denyBtn.className = "as-btn";
        denyBtn.textContent = "Deny";
        denyBtn.addEventListener("click", function () {
          AuraCore.decideApproval(item.request_id, item.request_hash, false);
        });

        btns.appendChild(approveBtn);
        btns.appendChild(denyBtn);
        card.appendChild(btns);
      } else {
        var guestNotice = document.createElement("div");
        guestNotice.className = "as-muted";
        guestNotice.textContent = "Only an admin can decide.";
        card.appendChild(guestNotice);
      }

      dom.podAppr.appendChild(card);
    });
  }

  /* --------------------------------------------------------------------------
     Overlay Stage Host (Grow / Shrink)
     -------------------------------------------------------------------------- */
  function syncOverlay(mode) {
    if (isVoicePage() || !dom.overlay) return;

    if (mode === "stage") {
      if (!stageCloned && dom.template) {
        var clone = dom.template.content ? dom.template.content.cloneNode(true) : dom.template.cloneNode(true);
        dom.overlay.textContent = "";
        dom.overlay.appendChild(clone);
        stageCloned = true;

        if (typeof AuraStage !== "undefined" && AuraStage.init) {
          AuraStage.init();
        }
      }
      dom.overlay.hidden = false;
      document.body.classList.add("aura-stage-open");
    } else {
      dom.overlay.hidden = true;
      document.body.classList.remove("aura-stage-open");
    }
  }

  /* --------------------------------------------------------------------------
     Master Render Function
     -------------------------------------------------------------------------- */
  function render(state) {
    if (!dom.pod || !dom.launcher) {
      cacheDom();
      if (!dom.pod || !dom.launcher) return;
    }

    if (isVoicePage()) {
      dom.launcher.hidden = true;
      dom.pod.hidden = true;
      return;
    }

    // 1. Mode Visibility: Launcher vs Pod vs Overlay Stage
    if (state.mode === "launch") {
      dom.launcher.hidden = false;
      dom.pod.hidden = true;
      syncOverlay("launch");
    } else if (state.mode === "pod") {
      dom.launcher.hidden = true;
      dom.pod.hidden = false;
      syncOverlay("pod");
    } else if (state.mode === "stage") {
      dom.launcher.hidden = true;
      dom.pod.hidden = true;
      syncOverlay("stage");
    }

    // 2. Mood Classes (Always in sync)
    ["idle", "think", "allow", "block", "wait", "off"].forEach(function (m) {
      dom.launcher.classList.remove("as-m-" + m);
      dom.pod.classList.remove("as-m-" + m);
    });
    dom.launcher.classList.add("as-m-" + state.mood);
    dom.pod.classList.add("as-m-" + state.mood);

    // 3. Launcher State
    if (dom.launcher) {
      // Badge count (admin only)
      if (dom.launcherBadge) {
        if (state.role === "admin" && state.badge > 0) {
          dom.launcherBadge.hidden = false;
          dom.launcherBadge.textContent = state.badge;
        } else {
          dom.launcherBadge.hidden = true;
        }
      }
      updateDotFace(dom.launcherFace, state.mood, state.gates);
    }

    // 4. Pod State
    if (dom.pod) {

      // Status Pill
      if (dom.podPillText) {
        dom.podPillText.textContent = state.status || "Model ready";
      }

      // Theme Button
      if (dom.podThemeBtn) {
        dom.podThemeBtn.classList.toggle("light", state.theme === "light");
      }

      // Dotface
      updateDotFace(dom.podFace, state.mood, state.gates);

      // Mood Chip Text
      if (dom.podMood) {
        dom.podMood.textContent = MOOD_NAMES[state.mood] || "Calm";
      }

      // Subtitles
      if (dom.podYou) dom.podYou.textContent = state.you || "";
      if (dom.podSaid) dom.podSaid.textContent = state.said || "";

      // 9-Segment Progress Bar
      if (dom.podPg) {
        var segments = queryAll("i", dom.podPg);
        for (var i = 0; i < 9; i++) {
          if (segments[i]) {
            var g = state.gates[i] || { state: "none" };
            segments[i].dataset.s = g.state;
          }
        }
      }

      // Verdict
      if (dom.podPv) {
        dom.podPv.textContent = state.verdict || "";
      }

      // Approvals
      renderPodApprovals(state);

      // Chips Disabled State
      if (dom.podChips) {
        var chips = queryAll(".as-chip", dom.podChips);
        chips.forEach(function (c) {
          c.disabled = Boolean(state.locked);
        });
      }

      // Input Form State
      if (dom.podInp) {
        dom.podInp.disabled = Boolean(state.locked);
        dom.podInp.placeholder = state.locked
          ? "Locked. An admin must release this account."
          : "Ask Aura, or tell her what to do...";
      }
      if (dom.podSend) dom.podSend.disabled = Boolean(state.locked);
      if (dom.podMic) dom.podMic.disabled = Boolean(state.locked);
    }
  }

  /* --------------------------------------------------------------------------
     Event Wiring
     -------------------------------------------------------------------------- */
  function wireEvents() {
    if (dom.launcher) {
      dom.launcher.addEventListener("click", function () {
        AuraCore.setMode("pod");
        if (dom.podInp) {
          setTimeout(function () {
            try { dom.podInp.focus(); } catch (e) {}
          }, 150);
        }
      });
    }

    if (dom.podCloseBtn) {
      dom.podCloseBtn.addEventListener("click", function () {
        AuraCore.setMode("launch");
        if (dom.launcher) {
          try { dom.launcher.focus(); } catch (e) {}
        }
      });
    }

    if (dom.podExpandBtn) {
      dom.podExpandBtn.addEventListener("click", function () {
        AuraCore.setMode("stage");
      });
    }

    if (dom.podThemeBtn) {
      dom.podThemeBtn.addEventListener("click", function () {
        AuraCore.toggleTheme();
      });
    }

    if (dom.podForm) {
      dom.podForm.addEventListener("submit", function (e) {
        e.preventDefault();
        if (!dom.podInp) return;
        var val = dom.podInp.value.trim();
        if (!val) return;
        dom.podInp.value = "";
        AuraCore.send(val);
      });
    }

    if (dom.podChips) {
      var chipButtons = queryAll(".as-chip", dom.podChips);
      chipButtons.forEach(function (btn) {
        btn.addEventListener("click", function () {
          var action = btn.dataset.go;
          if (!action) return;
          if (action === "Tour the gates") {
            AuraCore.tour();
          } else if (action === "Why was I blocked?") {
            AuraCore.whyBlocked();
          } else if (action === "My status") {
            AuraCore.showStatus();
          } else {
            AuraCore.send(action);
          }
        });
      });
    }

    if (dom.podMic) {
      dom.podMic.addEventListener("click", function () {
        if (typeof AuraVoice !== "undefined" && AuraVoice.toggle) {
          AuraVoice.toggle();
        } else {
          dom.podMic.classList.add("as-live");
          setTimeout(function () {
            dom.podMic.classList.remove("as-live");
          }, 3000);
        }
      });
    }

    // Global Key Handling: Escape closes history -> stage overlay -> pod
    document.addEventListener("keydown", function (e) {
      if (e.key === "Escape") {
        var curState = AuraCore.getState();
        if (curState.mode === "stage" && !isVoicePage()) {
          AuraCore.setMode("pod");
        } else if (curState.mode === "pod") {
          AuraCore.setMode("launch");
          if (dom.launcher) {
            try { dom.launcher.focus(); } catch (err) {}
          }
        }
      }
    });
  }

  function getCore() {
    if (typeof AuraCore !== "undefined") return AuraCore;
    if (typeof window !== "undefined" && window.AuraCore) return window.AuraCore;
    if (typeof global !== "undefined" && global.AuraCore) return global.AuraCore;
    return null;
  }

  function init() {
    cacheDom();
    if (dom.pod || dom.launcher) {
      wireEvents();
      var core = getCore();
      if (core && core.subscribe) {
        core.subscribe(render);
      }
    }
  }

  if (typeof document !== "undefined") {
    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", init);
    } else {
      init();
    }
  }

  var HelperAPI = {
    render: render,
    init: init
  };

  if (typeof window !== "undefined") {
    window.AuraHelper = HelperAPI;
  }
  if (typeof module !== "undefined" && module.exports) {
    module.exports = HelperAPI;
  }
})();
