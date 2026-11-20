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
    wait: "Waiting for approval",
    off: "Resting"
  };

  var dom = {};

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
    dom.podControls = $("aura-pod-controls");
    dom.podTypeBtn = $("aura-pod-type-btn");
    dom.podForm = $("aura-pod-form");
    dom.podMic = $("aura-pod-mic");
    dom.podInp = $("aura-pod-inp");
    dom.podCharCount = $("aura-pod-char-count");
    dom.podSend = $("aura-pod-send");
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

    var pending = (state && Array.isArray(state.pending)) ? state.pending : [];
    if (!pending.length) {
      dom.podAppr.textContent = "";
      return;
    }

    var currentIds = {};
    pending.forEach(function (item) {
      var rid = item.request_id;
      if (!rid) return;
      currentIds[rid] = true;

      var card = dom.podAppr.querySelector('.as-ap[data-req-id="' + rid + '"]');
      var remSecs = (typeof item.expires_in_seconds === "number") ? item.expires_in_seconds : (item.timeout_seconds || 60);
      var tot = item.timeout_seconds || 60;
      var isReview = (item.kind === "message_review" || item.risk === "REVIEW" || (!item.tool && !item.tool_name) || item.tool === "action" || item.tool === "Message needs a human check");

      if (!card) {
        card = document.createElement("div");
        card.className = "as-ap";
        card.setAttribute("data-req-id", rid);

        var row = document.createElement("div");
        row.className = "as-r";

        var title = document.createElement("b");
        title.className = "as-ap-title";
        title.textContent = isReview ? "Message needs a human check" : (item.tool_name || item.tool || "Privileged action").replace(/_/g, " ");

        var time = document.createElement("em");
        time.className = "as-ap-t";
        time.textContent = remSecs > 0 ? (remSecs + " s") : "Expired";

        row.appendChild(title);
        row.appendChild(time);

        var argsBox = document.createElement("div");
        argsBox.className = "as-args mono";
        if (isReview) {
          argsBox.textContent = "This message looked suspicious. Approve to let it continue, or deny to stop it.";
        } else {
          var rawArgs = (item.args && typeof item.args === "object" && !Array.isArray(item.args)) ? item.args : {};
          var argKeys = Object.keys(rawArgs);
          if (argKeys.length) {
            var parts = argKeys.map(function (k) {
              var val = rawArgs[k];
              var vStr = (val !== null && typeof val === "object") ? JSON.stringify(val) : String(val == null ? "" : val);
              return k + ": " + vStr;
            });
            argsBox.textContent = parts.join(", ");
          } else {
            argsBox.textContent = "No parameters";
          }
        }

        var bar = document.createElement("div");
        bar.className = "as-bar";
        var barInner = document.createElement("i");
        bar.appendChild(barInner);

        card.appendChild(row);
        card.appendChild(argsBox);
        card.appendChild(bar);

        if (state.role === "admin") {
          var btns = document.createElement("div");
          btns.className = "as-btns";

          var approveBtn = document.createElement("button");
          approveBtn.type = "button";
          approveBtn.className = "as-btn as-go";
          approveBtn.textContent = "Approve";
          if (remSecs <= 0) approveBtn.disabled = true;
          approveBtn.addEventListener("click", function () {
            AuraCore.decideApproval(item.request_id, item.request_hash, true);
          });

          var denyBtn = document.createElement("button");
          denyBtn.type = "button";
          denyBtn.className = "as-btn as-stop";
          denyBtn.textContent = "Deny";
          if (remSecs <= 0) denyBtn.disabled = true;
          denyBtn.addEventListener("click", function () {
            AuraCore.decideApproval(item.request_id, item.request_hash, false);
          });

          btns.appendChild(approveBtn);
          btns.appendChild(denyBtn);
          card.appendChild(btns);
        } else {
          var guestNotice = document.createElement("div");
          guestNotice.className = "as-muted";
          guestNotice.textContent = "Waiting for an administrator to review this action...";
          card.appendChild(guestNotice);
        }

        dom.podAppr.appendChild(card);
      } else {
        var timeEl = card.querySelector(".as-ap-t");
        if (timeEl) {
          var curText = timeEl.textContent;
          var curSec = parseInt(curText, 10);
          if (!isNaN(curSec) && remSecs > curSec) {
            remSecs = curSec;
          }
          timeEl.textContent = remSecs > 0 ? (remSecs + " s") : "Expired";
        }
        var approveBtn = card.querySelector(".as-btn.as-go");
        if (approveBtn) {
          approveBtn.disabled = remSecs <= 0;
        }
        var denyBtn = card.querySelector(".as-btn.as-stop, .as-btn");
        if (denyBtn && !denyBtn.classList.contains("as-go")) {
          denyBtn.disabled = remSecs <= 0;
        }
      }
    });

    var existingCards = Array.from(dom.podAppr.querySelectorAll(".as-ap"));
    existingCards.forEach(function (c) {
      var rid = c.getAttribute("data-req-id");
      if (rid && !currentIds[rid]) {
        if (typeof c.remove === "function") c.remove();
        else if (c.parentNode) c.parentNode.removeChild(c);
      }
    });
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

    // 1. Mode Visibility: Launcher vs Pod
    if (state.mode === "pod") {
      dom.launcher.hidden = true;
      dom.pod.hidden = false;
      if (document.body) document.body.classList.add("as-pod-open");
    } else {
      dom.launcher.hidden = false;
      dom.pod.hidden = true;
      if (document.body) document.body.classList.remove("as-pod-open");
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
      if (dom.podSaid) dom.podSaid.textContent = state.said || "All 9 gates standby";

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


    if (dom.podThemeBtn) {
      dom.podThemeBtn.addEventListener("click", function () {
        AuraCore.toggleTheme();
      });
    }

    function updatePodCharCount() {
      if (dom.podCharCount && dom.podInp) {
        var len = dom.podInp.value ? dom.podInp.value.length : 0;
        dom.podCharCount.textContent = len.toLocaleString() + " / 10,000";
      }
    }

    if (dom.podInp) {
      dom.podInp.addEventListener("input", updatePodCharCount);
      dom.podInp.addEventListener("keydown", function (e) {
        if (e.key === "Enter" && !e.shiftKey) {
          e.preventDefault();
          if (dom.podForm) {
            dom.podForm.requestSubmit ? dom.podForm.requestSubmit() : AuraCore.send(dom.podInp.value.trim());
          }
        } else if (e.key === "Escape") {
          if (dom.podForm && !dom.podForm.hidden) {
            dom.podForm.hidden = true;
            dom.podForm.classList.add("is-hidden");
          }
        }
      });
    }

    if (dom.podTypeBtn) {
      dom.podTypeBtn.addEventListener("click", function () {
        if (!dom.podForm) return;
        var willOpen = dom.podForm.hidden;
        dom.podForm.hidden = !willOpen;
        dom.podForm.classList.toggle("is-hidden", !willOpen);
        if (willOpen && dom.podInp) {
          setTimeout(function () {
            try { dom.podInp.focus(); } catch (e) {}
          }, 50);
        }
      });
    }

    if (dom.podForm) {
      dom.podForm.addEventListener("submit", function (e) {
        e.preventDefault();
        if (!dom.podInp) return;
        var val = dom.podInp.value.trim();
        if (!val) return;
        dom.podInp.value = "";
        updatePodCharCount();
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
