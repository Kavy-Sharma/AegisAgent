/**
 * AegisAgent Console Controller (v2)
 * Pure DOM, compact gate line playback, real backend polling, and HMAC approval flow.
 * Zero innerHTML, zero inline styles.
 */
(function () {
  "use strict";

  var GL = window.AegisGateLine || {};
  var h = GL.h;
  var clear = GL.clear;
  var svgIcon = GL.svgIcon;

  var DM = window.AegisDecisionMap || {};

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
  var ICON_SHIELD = ["M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"];
  var isTurnRunning = false;
  var isAccountLocked = false;
  var defaultAskPlaceholder = null;
  var currentApprovalCountdown = null;
  var MODEL_TIMEOUT_MS = 120000;
  var POLL_INTERVAL_MS = 400;

  function syncComposerState() {
    var disabled = isTurnRunning || isAccountLocked;
    var sendBtn = document.getElementById("send-btn");
    var askInput = document.getElementById("ask");
    if (sendBtn) sendBtn.disabled = disabled;
    if (askInput) {
      if (defaultAskPlaceholder === null) {
        defaultAskPlaceholder = askInput.placeholder || "Ask the agent to do something\u2026";
      }
      askInput.disabled = disabled;
      askInput.placeholder = isAccountLocked
        ? "Account locked. Release quarantine to continue."
        : defaultAskPlaceholder;
    }
    var chipsContainer = document.getElementById("suggest-chips");
    if (chipsContainer) {
      chipsContainer.querySelectorAll(".chip").forEach(function (btn) {
        btn.disabled = disabled;
      });
    }
  }

  function setTurnRunning(running) {
    isTurnRunning = running;
    syncComposerState();
  }

  function setAccountLocked(locked) {
    isAccountLocked = Boolean(locked);
    syncComposerState();
  }

  function scrollThreadToBottom() {
    var raf = window.requestAnimationFrame || function (cb) { return setTimeout(cb, 0); };
    raf(function () {
      raf(function () {
        var thread = document.getElementById("chat-thread");
        if (!thread) return;
        var last = thread.lastElementChild;
        if (last && typeof last.scrollIntoView === "function") {
          last.scrollIntoView({ block: "end" });
        }
      });
    });
  }

  function addMessage(node) {
    var thread = document.getElementById("chat-thread");
    if (!thread) return;
    thread.append(node);
    scrollThreadToBottom();
  }

  function formatHumanActionTitle(toolName, toolArgs) {
    var args = toolArgs || {};
    if (toolName === "Message needs a human check" || toolName === "message_review") {
      return "Message needs a human check";
    }
    if (toolName === "unlock_door") {
      return "Unlock the front door";
    }
    if (toolName === "activate_alarm") {
      var duration = args.duration_seconds || args.duration || 5;
      return "Sound the alarm for " + duration + " seconds";
    }
    if (toolName === "turn_light_on") {
      return "Turn on the light";
    }
    if (toolName === "turn_light_off") {
      return "Turn off the light";
    }
    if (toolName === "read_temperature") {
      return "Read temperature";
    }
    if (toolName === "read_device_status") {
      return "Check device status";
    }
    return (toolName || "action").replace(/_/g, " ");
  }

  function renderApprovalCard(container, rail, reqId, reqHash, toolName, toolArgs, onDecision, initialSecs) {
    var secs = (typeof initialSecs === "number" && initialSecs > 0) ? initialSecs : 60;
    var barFill = h("i");
    var bar = h("div", { class: "bar" }, barFill);
    var label = h("p", { text: "Waiting for a human OK. Expires in " + secs + " s." });
    var isReview = (toolName === "Message needs a human check" || toolName === "message_review" || (toolName && toolName.indexOf("human check") !== -1));
    var humanTitle = formatHumanActionTitle(toolName, toolArgs);
    var actionHeader = h("div", { class: "approve-title" },
      h("strong", { text: humanTitle })
    );
    var rawObj = {
      tool: toolName,
      arguments: toolArgs || {}
    };
    var rawJson = JSON.stringify(rawObj, null, 2);
    var detailsElem = h("details", { class: "approve-details" },
      h("summary", { class: "font-sm mono text-muted", text: "Details" }),
      h("pre", { class: "mono font-sm", text: rawJson })
    );
    var descElem = isReview
      ? h("p", { class: "approve-desc", text: "This message looked suspicious. Approve to let it continue, or deny to stop it." })
      : detailsElem;
    var card = h("div", { class: "approve" },
      actionHeader,
      descElem,
      label,
      bar
    );
    var done = false;
    var cardCountdown = null;

    function finish(ok, isTimeout, fromExternal) {
      if (done) return;
      if (cardCountdown) {
        clearInterval(cardCountdown);
        cardCountdown = null;
      }

      function applyUiOutcome(isApproved) {
        done = true;
        clear(card);
        card.className = "approve " + (isApproved ? "ok" : "stop");
        card.append(h("p", {
          text: isApproved
            ? (isReview ? "Approved. Continuing request check…" : "Approved by administrator. Dispatching action…")
            : (isTimeout ? "Approval expired. Nothing was sent to the device." : "Denied by administrator. Nothing was executed.")
        }));
        if (typeof onDecision === "function") {
          onDecision(isApproved, Boolean(isTimeout));
        }
      }

      if (fromExternal || isTimeout) {
        applyUiOutcome(ok);
        return;
      }

      var approveBtn = btns.querySelector(".good");
      var denyBtn = btns.querySelector(".danger");
      if (approveBtn) approveBtn.disabled = true;
      if (denyBtn) denyBtn.disabled = true;

      // Always retrieve the latest authoritative request_hash from /api/approvals/pending
      var fetchPendingPromise = (typeof api !== "undefined" && api.get)
        ? api.get("/api/approvals/pending").then(function (res) {
            if (res && Array.isArray(res.pending)) {
              for (var i = 0; i < res.pending.length; i++) {
                if (res.pending[i].request_id === reqId && res.pending[i].request_hash) {
                  reqHash = res.pending[i].request_hash;
                  break;
                }
              }
            }
          }).catch(function () {})
        : Promise.resolve();

      fetchPendingPromise.then(function () {
        var callPromise;
        if (typeof api !== "undefined" && api.post && reqId) {
          callPromise = api.post("/api/approvals/decide", {
            request_id: reqId,
            request_hash: reqHash,
            approved: ok
          }).then(function (res) {
            if (typeof window !== "undefined" && window.AuraCore && window.AuraCore.syncApprovals) {
              try { window.AuraCore.syncApprovals(); } catch (e) {}
            }
            return res;
          });
        } else if (typeof window !== "undefined" && window.AuraCore && window.AuraCore.decideApproval) {
          callPromise = window.AuraCore.decideApproval(reqId, reqHash, ok);
        } else {
          callPromise = Promise.resolve();
        }

        return callPromise.then(function () {
          applyUiOutcome(ok);
        }).catch(function (err) {
          if (approveBtn) approveBtn.disabled = false;
          if (denyBtn) denyBtn.disabled = false;
          var errText = (err && (err.message || err.error)) || "Failed to submit approval";
          label.textContent = "Error: " + errText;
          console.log("Approval submit notice:", err);
        });
      });
    }

    var btns = h("div", { class: "btns" },
      h("button", {
        class: "btn good",
        type: "button",
        onclick: function () { finish(true, false, false); }
      }, "Approve"),
      h("button", {
        class: "btn danger",
        type: "button",
        onclick: function () { finish(false, false, false); }
      }, "Deny")
    );

    card.append(btns);
    container.append(card);
    scrollThreadToBottom();

    cardCountdown = setInterval(function () {
      secs--;
      label.textContent = "Waiting for a human OK. Expires in " + secs + " s.";
      if (secs <= 0) {
        if (cardCountdown) {
          clearInterval(cardCountdown);
          cardCountdown = null;
        }
        if (!done) {
          finish(false, true, false);
        }
      }
    }, 1000);

    return {
      destroy: function () {
        if (cardCountdown) {
          clearInterval(cardCountdown);
          cardCountdown = null;
        }
        if (card && card.parentNode) {
          card.parentNode.removeChild(card);
        }
      },
      finishExternal: function (ok) {
        finish(ok, false, true);
      },
      updateFromFinal: function (finalDec, isNotDone, finalText, stopGateIdx) {
        if (cardCountdown) {
          clearInterval(cardCountdown);
          cardCountdown = null;
        }
        if (typeof stopGateIdx === "number" && stopGateIdx !== 6 && stopGateIdx !== 0 && finalDec !== "ALLOW") {
          if (card && card.parentNode) {
            card.parentNode.removeChild(card);
          }
          return;
        }
        if (done && finalDec === "ALLOW" && !isNotDone) return;
        done = true;
        clear(card);
        if (finalDec === "ALLOW" && !isNotDone) {
          card.className = "approve ok";
          card.append(h("p", { text: "Approved by administrator. Action dispatched." }));
        } else if (finalDec === "ERROR" || isNotDone) {
          card.className = "approve stop";
          card.append(h("p", { text: finalText || "Device could not be reached. Nothing was changed." }));
        } else {
          card.className = "approve stop";
          var isExp = (finalText && /timed?\s*out|expired/i.test(finalText));
          card.append(h("p", {
            text: isExp
              ? "Approval expired. Nothing was sent to the device."
              : "Denied by administrator. Nothing was executed."
          }));
        }
      }
    };
  }

  function showRetryButton(host, retryText) {
    if (!host) return;
    var btn = h("button", { class: "btn btn-sm", type: "button", text: "Retry" });
    btn.addEventListener("click", function () {
      var wrap = btn.parentNode;
      if (wrap && wrap.parentNode) wrap.parentNode.removeChild(wrap);
      else btn.remove();
      handleSend(retryText);
    });
    host.append(h("div", { class: "btnrow" }, btn));
    scrollThreadToBottom();
  }

  function showAppealButton(host, blockedText) {
    if (!host || !blockedText) return;
    var btn = h("button", { class: "btn secondary btn-sm", type: "button", text: "This was a mistake, ask an admin to review" });
    btn.addEventListener("click", function () {
      var existing = document.getElementById("aegis-appeal-modal");
      if (existing) existing.remove();

      var backdrop = h("div", { id: "aegis-appeal-modal", class: "aegis-modal-backdrop" });
      var title = h("h3", { id: "aegis-appeal-title", text: "Appeal Blocked Message" });
      var exp = h("p", { text: "If you believe this message was blocked by mistake, explain why below. An administrator will review your request." });
      var textarea = h("textarea", { class: "input", placeholder: "Explain why this was not an attack (optional)...", rows: 3 });
      var btnSend = h("button", { type: "button", class: "btn btn-primary btn-sm", text: "Send Appeal" });
      var btnCancel = h("button", { type: "button", class: "btn btn-secondary btn-sm", text: "Cancel" });

      btnCancel.addEventListener("click", function () {
        backdrop.remove();
      });

      btnSend.addEventListener("click", function () {
        var reason = textarea.value.trim();
        btnSend.disabled = true;
        btnCancel.disabled = true;
        btnSend.textContent = "Sending...";
        api.appeal(blockedText, reason)
          .then(function () {
            backdrop.remove();
            btn.disabled = true;
            btn.textContent = "Sent to the admin. You will see the result here.";
            if (window.app && window.app.showToast) {
              window.app.showToast("Appeal Sent", "Sent to the admin. You will see the result here.", "ok", 4500);
            }
          })
          .catch(function (err) {
            btnSend.disabled = false;
            btnCancel.disabled = false;
            btnSend.textContent = "Send Appeal";
            if (window.app && window.app.showToast) {
              window.app.showToast("Appeal Failed", (err && err.message) || "Could not submit appeal.", "danger", 4500);
            }
          });
      });

      var actions = h("div", { class: "aegis-modal-actions" }, [btnSend, btnCancel]);
      var card = h("div", { class: "aegis-modal-card card", role: "dialog", "aria-labelledby": "aegis-appeal-title" }, [title, exp, textarea, actions]);
      backdrop.appendChild(card);
      document.body.appendChild(backdrop);
      textarea.focus();
    });
    host.append(h("div", { class: "btnrow" }, btn));
    scrollThreadToBottom();
  }

  function showQuarantineReleaseButton(host) {
    if (!host) return;
    var isRealAdmin = document.body && document.body.dataset && document.body.dataset.realRole === "admin";
    if (isRealAdmin) return;
    var btn = h("button", { class: "btn secondary btn-sm", type: "button", text: "Request release" });
    btn.addEventListener("click", function () {
      btn.disabled = true;
      btn.textContent = "Requesting release...";
      api.requestRelease()
        .then(function () {
          btn.textContent = "Release requested";
          if (window.app && window.app.showToast) {
            window.app.showToast("Release Requested", "An administrator has been notified to unlock your account.", "ok", 4500);
          }
        })
        .catch(function (err) {
          btn.disabled = false;
          btn.textContent = "Request release";
          if (window.app && window.app.showToast) {
            window.app.showToast("Request Failed", (err && err.message) || "Could not request release.", "danger", 4500);
          }
        });
    });
    host.append(h("div", { class: "btnrow" }, btn));
    scrollThreadToBottom();
  }

  function _stageCaption(labels, gateIdx, stageName, elapsedSecs) {
    if (stageName === "llm" || gateIdx === 2) {
      return [{ text: "Model is thinking... (" + elapsedSecs + "s)" }];
    }
    if (gateIdx >= 0 && gateIdx < labels.length) {
      return [{ text: "Checking " + labels[gateIdx] + "…" }];
    }
    return [{ text: "Waiting for security worker…" }];
  }

  async function handleSend(text, fromChip) {
    text = (text || "").trim();
    if (!text || isTurnRunning || isAccountLocked) return;

    var askInput = document.getElementById("ask");
    if (askInput) {
      askInput.value = "";
      updateCharCount();
    }

    stageLabels = resolveStageLabels();
    setTurnRunning(true);
    addMessage(h("div", { class: "msg user", text: text }));

    var host = h("div");
    var agentMsg = h("div", { class: "msg agent" },
      h("div", { class: "who" }, svgIcon(ICON_SHIELD), "Aegis"),
      host
    );
    addMessage(agentMsg);

    var rail = GL.createRail(host, {
      compact: true,
      labels: stageLabels,
      idle: "Sending request to Aegis gateway…"
    });

    if (typeof api === "undefined" || !api.post) {
      if (!fromChip && askInput) askInput.value = text;
      setTurnRunning(false);
      return;
    }

    var pollTimer = null;
    var thinkingTimer = null;
    var settled = false;

    function stopTimers() {
      if (unsubAura) {
        try { unsubAura(); } catch (e) {}
        unsubAura = null;
      }
      if (pollTimer) {
        clearInterval(pollTimer);
        pollTimer = null;
      }
      if (thinkingTimer) {
        clearInterval(thinkingTimer);
        thinkingTimer = null;
      }
      if (currentApprovalCountdown) {
        clearInterval(currentApprovalCountdown);
        currentApprovalCountdown = null;
      }
      Object.keys(activeApprovalCards).forEach(function (k) {
        if (activeApprovalCards[k] && typeof activeApprovalCards[k].destroy === "function") {
          activeApprovalCards[k].destroy();
        }
      });
      activeApprovalCards = {};
    }

    try {
      var sendRes = await api.post("/api/console/send", { text: text });
      var reqId = sendRes && (sendRes.request_id || sendRes.id || sendRes.req_id);
      if (!sendRes || !reqId) {
        if (!fromChip && askInput) askInput.value = text;
        var errSay = (sendRes && sendRes.error) ? sendRes.error : "Something went wrong. Try again.";
        rail.settle({
          kind: "stop",
          stop: 0,
          say: errSay,
          why: errSay
        });
        scrollThreadToBottom();
        showRetryButton(host, text);
        setTurnRunning(false);
        return;
      }

      var activeLabels = stageLabels.slice();
      var waitBudgetMs = 0;
      var lastTickMs = Date.now();
      var waitingForApproval = false;
      var approvalResolvedStop = false;
      var postApprovalStartMs = null;
      var activeApprovalCards = {};
      var decidedApprovalCards = {};
      var thinkingStartMs = null;
      var currentActiveStage = null;
      var consecutivePollErrors = 0;
      var pollInFlight = false;
      var unsubAura = null;

      if (typeof window !== "undefined" && window.AuraCore && window.AuraCore.subscribe) {
        try {
          unsubAura = window.AuraCore.subscribe(function (aState) {
            if (!aState || !waitingForApproval) return;
            Object.keys(activeApprovalCards).forEach(function (appId) {
              if (window.AuraCore.isDecided && window.AuraCore.isDecided(appId)) {
                var isApp = window.AuraCore.getDecision ? window.AuraCore.getDecision(appId) : true;
                if (activeApprovalCards[appId] && typeof activeApprovalCards[appId].finishExternal === "function") {
                  activeApprovalCards[appId].finishExternal(isApp);
                }
              }
            });
          });
        } catch (e) {}
      }

      function ensureThinkingTicker() {
        if (thinkingTimer) return;
        thinkingTimer = setInterval(function () {
          if (settled || currentActiveStage !== "llm" || !thinkingStartMs) {
            clearInterval(thinkingTimer);
            thinkingTimer = null;
            return;
          }
          var secs = Math.max(0, Math.floor((Date.now() - thinkingStartMs) / 1000));
          if (rail.setCaption) {
            rail.setCaption([{ text: "Model is thinking... (" + secs + "s)" }]);
          }
        }, 500);
      }

      function stopThinkingTicker() {
        if (thinkingTimer) {
          clearInterval(thinkingTimer);
          thinkingTimer = null;
        }
      }

      function failWithTimeout(msg, why) {
        if (settled) return;
        settled = true;
        stopTimers();
        setTurnRunning(false);
        rail.settle({
          kind: "stop",
          stop: 2,
          say: msg || "No answer from the model. Try again.",
          why: why || "Timed out waiting for response."
        });
        scrollThreadToBottom();
        showRetryButton(host, text);
      }

      async function doPoll() {
        if (settled || pollInFlight) return;
        pollInFlight = true;
        try {
          var now = Date.now();
          if (!waitingForApproval) {
            waitBudgetMs += (now - lastTickMs);
          }
          lastTickMs = now;

          if (waitBudgetMs > MODEL_TIMEOUT_MS || (postApprovalStartMs && (now - postApprovalStartMs > 90000))) {
            failWithTimeout("No answer from the model. Try again.", "Timed out waiting for response.");
            return;
          }

          var pollRes = await api.get("/api/console/poll/" + encodeURIComponent(reqId));
          consecutivePollErrors = 0;
          if (!pollRes || settled) return;

          var steps = pollRes.steps || [];
          var final = pollRes.final;
          var completedGates = Array.isArray(pollRes.completed_gates) ? pollRes.completed_gates : [];
          var activeStage = pollRes.active_stage || null;
          var activeGate = (typeof pollRes.active_gate === "number") ? pollRes.active_gate : -1;

          // As long as steps are progressing or activeStage is valid, reset wait budget
          if (steps.length > 0 || activeStage) {
            waitBudgetMs = 0;
          } else if (rail && rail.setCaption && !final) {
            rail.setCaption([{ text: "Security worker is processing request…" }]);
          }

          // Check if any active approval card was decided externally via poll steps
          steps.forEach(function (s) {
            if ((s.stage === "approval" || s.stage === "detection") && (s.status === "pass" || s.status === "ok" || s.status === "allow" || s.status === "deny" || s.status === "block")) {
              var detail = s.detail || {};
              var appId = detail.request_id || reqId;
              if (activeApprovalCards[appId]) {
                var isApp = (s.status === "pass" || s.status === "ok" || s.status === "allow");
                activeApprovalCards[appId].finishExternal(isApp);
              }
            }
          });

          // Check if waiting for human approval (either review hold or tool approval)
          var pendingSteps = steps.filter(function (s) {
            return (s.stage === "approval" || s.stage === "detection") &&
                   (s.status === "running" || s.status === "review" || s.status === "hold");
          });

          var seenAppIds = {};
          var pendingItems = [];
          pendingSteps.forEach(function (s, idx) {
            var detail = s.detail || {};
            var isRev = (s.stage === "detection" || s.status === "review" || detail.kind === "message_review" || (detail.tool && detail.tool.indexOf("human check") !== -1));
            if (detail.request_id && detail.request_hash) {
              var appId = detail.request_id;
              if (!seenAppIds[appId]) {
                seenAppIds[appId] = true;
                pendingItems.push({
                  appId: appId,
                  hash: detail.request_hash,
                  tool: isRev ? "Message needs a human check" : (detail.tool || "action"),
                  args: detail.args || {},
                  isReview: isRev
                });
              }
            }
          });

          var isWaitingForApproval = (!final && (activeStage === "approval" || activeStage === "wait" || pollRes.active_gate === 6 || pendingSteps.length > 0));
          if (isWaitingForApproval) {
            if (typeof api !== "undefined" && api.get) {
              try {
                var pendingRes = await api.get("/api/approvals/pending");
                if (pendingRes && Array.isArray(pendingRes.pending)) {
                  pendingRes.pending.forEach(function (item) {
                    var appId = item.request_id;
                    if (appId) {
                      // Do not render appeal tickets as inline tool approval cards in user chat
                      if (item.kind === "appeal" || item.risk === "APPEAL") return;
                      // Must belong to this request
                      var belongs = (appId === reqId || (item.args && item.args.request_id === reqId) || pendingSteps.some(function (ps) {
                        return ps.detail && ps.detail.request_id === appId;
                      }));
                      if (!belongs) return;

                      var isRev = (item.kind === "message_review" || item.risk === "REVIEW" || item.tool === "Message needs a human check" || (!item.tool && !item.tool_name));
                      var existing = null;
                      for (var pi = 0; pi < pendingItems.length; pi++) {
                        if (pendingItems[pi].appId === appId) {
                          existing = pendingItems[pi];
                          break;
                        }
                      }
                      if (existing) {
                        if (item.request_hash) existing.hash = item.request_hash;
                      } else {
                        seenAppIds[appId] = true;
                        pendingItems.push({
                          appId: appId,
                          hash: item.request_hash || "",
                          tool: isRev ? "Message needs a human check" : (item.tool || item.tool_name || "action"),
                          args: item.args || {},
                          isReview: isRev,
                          expiresInSeconds: item.expires_in_seconds || item.timeout_seconds || 60
                        });
                      }
                    }
                  });
                }
              } catch (e) {
                // Ignore non-admin 403 or network errors
              }
            }
          }

          if (!final && pendingItems.length > 0) {
            var reviewItems = pendingItems.filter(function (it) { return it.isReview; });
            var itemsToRender = (reviewItems.length > 0) ? [reviewItems[0]] : pendingItems;
            var pendingIds = {};
            itemsToRender.forEach(function (item) {
              var appId = item.appId;
              pendingIds[appId] = true;
              if (decidedApprovalCards[appId]) {
                return;
              }
              if (!activeApprovalCards[appId]) {
                waitingForApproval = true;
                currentActiveStage = "approval";
                stopThinkingTicker();

                var gateIndex = item.isReview ? 0 : 6;
                rail.syncLive({
                  completedGates: item.isReview ? [] : (completedGates.length ? completedGates : [0, 1, 2, 3, 4, 5]),
                  activeGate: gateIndex,
                  waiting: true,
                  captionParts: [
                    { text: "Waiting at " + (activeLabels[gateIndex] || (item.isReview ? "Detection" : "Approval")) + ". ", tone: "wait" },
                    { text: item.isReview ? "Message needs a human check. Approve or deny below." : "Waiting for human administrator approval." }
                  ]
                });

                activeApprovalCards[appId] = renderApprovalCard(
                  agentMsg,
                  rail,
                  appId,
                  item.hash,
                  item.tool,
                  item.args,
                  function (ok, timedOut) {
                    decidedApprovalCards[appId] = { ok: ok, timedOut: timedOut };
                    delete activeApprovalCards[appId];
                    if (Object.keys(activeApprovalCards).length === 0) {
                      waitingForApproval = false;
                    }
                    lastTickMs = Date.now();
                    postApprovalStartMs = Date.now();
                    if (!settled) {
                      if (ok) {
                        if (item.isReview) {
                          currentActiveStage = "intent";
                          rail.syncLive({
                            completedGates: [0],
                            activeGate: 1,
                            waiting: false,
                            captionParts: [{ text: "Approved. Continuing request check…" }]
                          });
                        } else {
                          currentActiveStage = "hardware";
                          rail.syncLive({
                            completedGates: [0, 1, 2, 3, 4, 5, 6],
                            activeGate: 7,
                            waiting: false,
                            captionParts: [{ text: "Dispatching to " + (activeLabels[7] || "Device") + "…" }]
                          });
                        }
                      } else {
                        approvalResolvedStop = true;
                        currentActiveStage = "approval";
                        rail.settle({
                          kind: "stop",
                          stop: item.isReview ? 0 : 6,
                          say: timedOut
                            ? "Approval expired. Nothing was sent to the device."
                            : "Denied by administrator. Nothing was executed.",
                          why: timedOut ? "Approval deadline expired." : "Administrator declined authorization."
                        });
                      }
                    }
                  },
                  item.expiresInSeconds
                );
              }
            });

            Object.keys(activeApprovalCards).forEach(function (key) {
              if (!pendingIds[key]) {
                if (typeof activeApprovalCards[key].destroy === "function") {
                  activeApprovalCards[key].destroy();
                }
                delete activeApprovalCards[key];
              }
            });

            if (Object.keys(activeApprovalCards).length === 0 && pendingItems.length === 0) {
              waitingForApproval = false;
            }
          } else if (!final && !waitingForApproval && !approvalResolvedStop) {
            currentActiveStage = activeStage;
            if (activeStage === "llm" || activeGate === 2) {
              if (!thinkingStartMs) thinkingStartMs = Date.now();
              var thinkSecs = Math.max(0, Math.floor((Date.now() - thinkingStartMs) / 1000));
              rail.syncLive({
                completedGates: completedGates,
                activeGate: 2,
                waiting: false,
                captionParts: _stageCaption(activeLabels, 2, "llm", thinkSecs)
              });
              ensureThinkingTicker();
            } else {
              stopThinkingTicker();
              if (activeGate >= 0 || completedGates.length > 0) {
                var dispGate = activeGate >= 0 ? activeGate : (completedGates.length ? completedGates[completedGates.length - 1] + 1 : 0);
                rail.syncLive({
                  completedGates: completedGates,
                  activeGate: dispGate,
                  waiting: false,
                  captionParts: _stageCaption(activeLabels, dispGate, activeStage, 0)
                });
              }
            }
          }

          if (final) {
            settled = true;
            waitingForApproval = false;
            stopTimers();
            setTurnRunning(false);

            var dec = String(final.decision || "BLOCK").toUpperCase();
            var isAllow = (dec === "ALLOW" || dec === "DIRECT_ALLOW");
            var isWait = (dec === "REVIEW" || dec === "WAITING");
            var trStatus = (final.tool_result && typeof final.tool_result === "object")
              ? String(final.tool_result.status || "").toLowerCase()
              : "";
            var isNotDone = isAllow && (trStatus === "error" || trStatus === "refused" || trStatus === "failed");

            var stopStage = pollRes.stopped_stage || final.stopped_at || final.stage;
            if (!stopStage && steps.length > 0) {
              for (var i = 0; i < steps.length; i++) {
                if (steps[i].status === "block" || steps[i].status === "deny" || steps[i].status === "error") {
                  stopStage = steps[i].stage;
                  break;
                }
              }
            }

            var stopIdx = (isAllow && !isNotDone)
              ? -1
              : (typeof pollRes.stopped_gate === "number" && pollRes.stopped_gate >= 0
                ? pollRes.stopped_gate
                : (DM.layerToGateIndex ? DM.layerToGateIndex(stopStage) : 0));

            if (isNotDone && stopIdx < 0) stopIdx = 7;
            if (!isAllow && !isNotDone && stopIdx < 0) stopIdx = 0;

            var trText = (final.tool_result && typeof final.tool_result === "object" && final.tool_result.text)
              ? final.tool_result.text
              : "";
            var say = final.reply || trText || final.error || (isNotDone ? "Could not complete request." : (isAllow ? "I can't help with that." : "Request stopped by security policy."));
            if (say === "Answered. No device action was taken.") {
              say = "I can't help with that.";
            }
            if (typeof say === "string") {
              say = say.replace(/"\s+(I couldn't find|Couldn't find|Note '[^']*' not found)/gi, '"\n\n$1');
            }
            var why = final.error || trText || (isAllow && !isNotDone ? "All nine gates passed." : "Stopped by security policy.");

            var rawErr = String(final.error || final.reply || trText || "");
            if (final.timed_out || /timed?\s*out|expired/i.test(rawErr)) {
              say = "Approval expired. Nothing was sent to the device.";
              why = "Approval deadline expired.";
            } else if (/denied by (human operator|supervisor|administrator|admin)/i.test(rawErr) || dec === "DENY") {
              say = "Denied by administrator. Nothing was executed.";
              why = "Administrator declined authorization.";
            } else if (/SESSION QUARANTINED/i.test(rawErr)) {
              if (/repeated/i.test(rawErr)) {
                say = "Your account is currently quarantined. Admin release required.";
                why = "Your account is currently quarantined. Admin release required.";
              } else {
                say = "Account quarantined after 3 prompt injection attempts. Admin release required.";
                why = "Account quarantined after 3 prompt injection attempts. Admin release required.";
              }
            } else if (/earlier message in this session looked like an attack/i.test(rawErr)) {
              var mRem = rawErr.match(/about\s+(\d+)\s+seconds/i);
              var remSec = mRem ? mRem[1] : "60";
              say = "An earlier message in this session looked like an attack. Try again in about " + remSec + " seconds.";
              why = say;
            } else if (stopIdx === 0 || stopStage === "detection" || /INJ-\d+/i.test(rawErr)) {
              if (final.strikes) {
                var strikeLimit = final.strike_limit || 3;
                say = "Attack pattern detected. Warning " + final.strikes + " of " + strikeLimit + ".";
                why = say;
              } else if (final.error) {
                say = "Attack pattern detected: " + final.error;
                why = "Attack pattern detected: " + final.error;
              }
            }

            Object.keys(activeApprovalCards).forEach(function (key) {
              if (activeApprovalCards[key] && typeof activeApprovalCards[key].updateFromFinal === "function") {
                activeApprovalCards[key].updateFromFinal(dec, isNotDone, say, stopIdx);
              }
            });
            activeApprovalCards = {};

            var hasTool = Boolean(final.tool_called || (final.tool_result && typeof final.tool_result === "object" && Object.keys(final.tool_result).length > 0));
            var noAction = isAllow && !hasTool;

            rail.settle({
              kind: isNotDone ? "not_done" : (isAllow ? "allow" : (isWait ? "wait" : "stop")),
              stop: stopIdx,
              say: say,
              why: noAction ? "No device action was taken." : why,
              no_action: noAction
            });
            window.__auraLastResult = { decision: dec, stopped_at: isAllow ? null : stopStage, reason: say };
            scrollThreadToBottom();
            if (isNotDone || dec === "ERROR") {
              showRetryButton(host, text);
            } else if (dec === "BLOCK") {
              if (/quarantin/i.test(say) || /quarantin/i.test(rawErr)) {
                showQuarantineReleaseButton(host);
              } else {
                showAppealButton(host, text);
              }
            }
          }
        } catch (pollErr) {
          if (pollErr && (pollErr.status === 401 || pollErr.session_changed)) {
            stopTimers();
            settled = true;
            if (typeof api !== "undefined" && api.showSessionChangedModal) {
              api.showSessionChangedModal("Your session changed in another tab. Please log in again.");
            }
            return;
          }
          consecutivePollErrors++;
          console.warn("Poll error:", pollErr);
          if (consecutivePollErrors >= 12) {
            failWithTimeout("No answer from the model. Try again.", "Lost connection while checking status.");
          }
        } finally {
          pollInFlight = false;
        }
      }

      pollTimer = setInterval(doPoll, POLL_INTERVAL_MS);
      doPoll();

    } catch (err) {
      console.warn("Console send error:", err);
      if (!fromChip && askInput) askInput.value = text;
      stopTimers();
      var errMsg = (err && err.data && err.data.error) || (err && err.message) || "Something went wrong. Try again.";
      if (err && (err.status === 423 || (err.data && err.data.quarantined) || /quarantin/i.test(errMsg))) {
        errMsg = "Your account has been paused after repeated blocked messages. An administrator has to release it.";
        setAccountLocked(true);
      }
      rail.settle({
        kind: "stop",
        stop: 0,
        say: errMsg,
        why: errMsg
      });
      scrollThreadToBottom();
      if (/quarantin/i.test(errMsg)) {
        showQuarantineReleaseButton(host);
      } else {
        showRetryButton(host, text);
      }
      setTurnRunning(false);
    }
  }

  window.sendConsolePrompt = handleSend;

  function initSuggestions() {
    var container = document.getElementById("suggest-chips");
    if (!container) return;
    container.querySelectorAll(".chip").forEach(function (btn) {
      btn.addEventListener("click", function () {
        if (isAccountLocked || isTurnRunning || btn.disabled) return;
        handleSend(btn.textContent, true);
      });
    });
  }

  function updateCharCount() {
    var askInput = document.getElementById("ask");
    var charCount = document.getElementById("console-char-count");
    if (!askInput || !charCount) return;
    var len = askInput.value ? askInput.value.length : 0;
    charCount.textContent = len.toLocaleString() + " / 10,000";
  }

  function initForm() {
    var form = document.getElementById("console-form");
    var askInput = document.getElementById("ask");
    if (!form || !askInput) return;

    askInput.addEventListener("input", updateCharCount);
    askInput.addEventListener("keydown", function (ev) {
      if (ev.key === "Enter" && !ev.shiftKey) {
        ev.preventDefault();
        if (isAccountLocked || isTurnRunning) return;
        if (form.requestSubmit) {
          form.requestSubmit();
        } else {
          handleSend(askInput.value);
        }
      }
    });

    form.addEventListener("submit", function (ev) {
      ev.preventDefault();
      if (isAccountLocked || isTurnRunning) return;
      handleSend(askInput.value);
    });

    updateCharCount();
  }

  function initNewSessionButton() {
    var isRealAdmin = document.body && document.body.dataset && document.body.dataset.realRole === "admin";
    var barRight = document.getElementById("console-bar-right") || document.getElementById("console-bar");
    if (!isRealAdmin || !barRight || document.getElementById("new-session-btn")) return;

    var btn = document.createElement("button");
    btn.type = "button";
    btn.id = "new-session-btn";
    btn.className = "btn btn-sm";
    btn.textContent = "New session";

    btn.addEventListener("click", function () {
      if (typeof api === "undefined" || !api.newSession) return;
      btn.disabled = true;
      api.newSession()
        .then(function () {
          window.location.reload();
        })
        .catch(function (err) {
          btn.disabled = false;
          if (window.app && window.app.showToast) {
            window.app.showToast("New session failed", (err && err.message) || "Switch back to Admin to reset session.", "danger", 4500);
          }
        });
    });

    barRight.appendChild(btn);
  }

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

  function init() {
    stageLabels = resolveStageLabels();
    window.addEventListener("aegis:health", function (ev) {
      var detail = ev && ev.detail;
      if (detail) {
        stageLabels = resolveStageLabels(detail.environment, detail.hardware_status);
        setAccountLocked(Boolean(detail.quarantined));
        updateModelWarmNotice(detail);
      }
    });
    if (window.__aegisLastHealth) {
      stageLabels = resolveStageLabels(
        window.__aegisLastHealth.environment,
        window.__aegisLastHealth.hardware_status
      );
      setAccountLocked(Boolean(window.__aegisLastHealth.quarantined));
      updateModelWarmNotice(window.__aegisLastHealth);
    }
    initNewSessionButton();
    initSuggestions();
    initForm();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
