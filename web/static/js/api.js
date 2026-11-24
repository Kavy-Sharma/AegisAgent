/**
 * AegisAgent API Client
 * Wraps fetch with CSRF protection, error handling, and session expiration checks.
 */
var api = (function () {
  function getCsrfToken() {
    var meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.getAttribute("content") : "";
  }

  function showSessionChangedModal(msg) {
    if (typeof window === "undefined" || typeof document === "undefined") return;
    var modal = document.getElementById("session-changed-modal");
    if (modal) {
      if (msg) {
        var desc = document.getElementById("session-changed-desc");
        if (desc) desc.textContent = msg;
      }
      modal.hidden = false;
      return;
    }
    if (window.app && window.app.showToast) {
      window.app.showToast("Session Changed", msg || "Your session changed in another tab. Please log in again.", "danger", 10000);
    }
  }

  function request(url, options) {
    options = options || {};
    var headers = options.headers || {};
    var method = (options.method || "GET").toUpperCase();

    headers["Accept"] = "application/json";

    if (method !== "GET" && method !== "HEAD") {
      headers["X-CSRF-Token"] = getCsrfToken();
      if (options.body && typeof options.body === "object" && !(options.body instanceof FormData)) {
        headers["Content-Type"] = "application/json";
        options.body = JSON.stringify(options.body);
      } else if (typeof options.body === "string" && !headers["Content-Type"]) {
        headers["Content-Type"] = "application/json";
      }
    }

    options.headers = headers;
    options.credentials = "same-origin";

    return fetch(url, options)
      .then(function (response) {
        if (response.status === 401) {
          showSessionChangedModal("Your session changed in another tab. Please log in again.");
          var err401 = new Error("Your session changed in another tab. Please log in again.");
          err401.status = 401;
          err401.session_changed = true;
          return Promise.reject(err401);
        }
        return response.json().then(function (data) {
          if (!response.ok) {
            var errMsg = (data && data.error) || "Request failed (" + response.status + ")";
            var err = new Error(errMsg);
            err.status = response.status;
            err.data = data;
            return Promise.reject(err);
          }
          return data;
        });
      });
  }

  return {
    get: function (url) {
      return request(url, { method: "GET" });
    },
    post: function (url, body) {
      return request(url, { method: "POST", body: body });
    },
    getCsrfToken: getCsrfToken,
    showSessionChangedModal: showSessionChangedModal,
    // Helper shortcuts
    getHealth: function () {
      return request("/api/health", { method: "GET" });
    },
    getOverview: function () {
      return request("/api/overview", { method: "GET" });
    },
    getPendingApprovals: function () {
      return request("/api/approvals/pending", { method: "GET" });
    },
    getApprovalHistory: function () {
      return request("/api/approvals/history", { method: "GET" });
    },
    decideApproval: function (requestId, requestHash, approved) {
      return request("/api/approvals/decide", {
        method: "POST",
        body: { request_id: requestId, request_hash: requestHash, approved: approved },
      });
    },
    sendChat: function (text) {
      return request("/api/console/send", {
        method: "POST",
        body: { text: text },
      });
    },
    newSession: function () {
      return request("/api/console/new_session", { method: "POST" });
    },
    clearThreat: function () {
      return request("/api/console/clear_threat", { method: "POST" });
    },
    releaseQuarantine: function (targetUser) {
      return request("/api/console/release_quarantine", {
        method: "POST",
        body: targetUser ? { target_user: targetUser } : {}
      });
    },
    requestRelease: function () {
      return request("/api/quarantine/request_release", { method: "POST" });
    },
    appeal: function (origText, explanation) {
      return request("/api/appeal", {
        method: "POST",
        body: { original_text: origText, explanation: explanation }
      });
    },
    startWorker: function () {
      return request("/api/worker/start", { method: "POST" });
    },
    actuateHardware: function (command) {
      return request("/api/hardware/actuate", {
        method: "POST",
        body: { command: command },
      });
    },
    getHardwareStatus: function () {
      return request("/api/hardware/status", { method: "GET" });
    },
    verifyAudit: function () {
      return request("/api/audit/verify", { method: "GET" });
    },
    switchRole: function (role) {
      return request("/api/auth/switch_role", {
        method: "POST",
        body: { role: role },
      });
    },
    switchEnvironment: function (env) {
      return request("/api/environment/switch", {
        method: "POST",
        body: { env: env },
      });
    },
  };
})();

// Provide AegisAPI as an alias for compatibility
var AegisAPI = api;
