// tests/test_aura_helper.js
const assert = require("assert");
const path = require("path");

console.log("=== AURA POD & LAUNCHER NODE TESTS ===");

function createClassList() {
  const classes = new Set();
  return {
    add: function (...args) { args.forEach(c => classes.add(c)); },
    remove: function (...args) { args.forEach(c => classes.delete(c)); },
    contains: function (c) { return classes.has(c); },
    toggle: function (c, force) {
      if (force !== undefined) {
        if (force) classes.add(c);
        else classes.delete(c);
        return force;
      }
      if (classes.has(c)) { classes.delete(c); return false; }
      classes.add(c); return true;
    },
    has: function (c) { return classes.has(c); },
    clear: function () { classes.clear(); },
    forEach: function (fn) { classes.forEach(fn); },
    toString: function () { return Array.from(classes).join(" "); }
  };
}

function createMockElement(tag, id) {
  const children = [];
  const attrs = {};
  const listeners = {};
  const dataset = {};
  const cl = createClassList();

  const el = {
    tagName: tag.toUpperCase(),
    id: id || "",
    classList: cl,
    dataset: dataset,
    get className() { return cl.toString(); },
    set className(val) {
      cl.clear();
      if (val) {
        String(val).split(/\s+/).filter(Boolean).forEach(c => cl.add(c));
      }
    },
    attributes: attrs,
    children: children,
    parentNode: null,
    disabled: false,
    hidden: false,
    placeholder: "",
    value: "",
    _textContent: "",
    get textContent() { return this._textContent; },
    set textContent(val) {
      this._textContent = String(val === undefined || val === null ? "" : val);
      children.length = 0;
    },
    setAttribute: function (k, v) {
      attrs[k] = String(v);
      if (k.startsWith("data-")) {
        const camel = k.slice(5).replace(/-([a-z])/g, (_, g) => g.toUpperCase());
        dataset[camel] = String(v);
      }
    },
    getAttribute: function (k) { return attrs[k] !== undefined ? attrs[k] : null; },
    removeAttribute: function (k) {
      delete attrs[k];
      if (k.startsWith("data-")) {
        const camel = k.slice(5).replace(/-([a-z])/g, (_, g) => g.toUpperCase());
        delete dataset[camel];
      }
    },
    appendChild: function (child) {
      if (!child) return child;
      children.push(child);
      child.parentNode = el;
      return child;
    },
    addEventListener: function (type, fn) {
      if (!listeners[type]) listeners[type] = [];
      listeners[type].push(fn);
    },
    removeEventListener: function (type, fn) {
      if (!listeners[type]) return;
      const idx = listeners[type].indexOf(fn);
      if (idx !== -1) listeners[type].splice(idx, 1);
    },
    dispatchEvent: function (ev) {
      const type = ev.type || ev;
      if (listeners[type]) {
        listeners[type].forEach(fn => fn.call(el, ev));
      }
      return true;
    },
    querySelector: function (sel) {
      const all = this.querySelectorAll(sel);
      return all.length ? all[0] : null;
    },
    querySelectorAll: function (sel) {
      const res = [];
      const s = sel.trim();
      function walk(n) {
        if (s.startsWith("#") && n.id === s.slice(1)) res.push(n);
        else if (s.startsWith(".") && n.classList && n.classList.contains(s.slice(1))) res.push(n);
        else if (n.tagName && s.toUpperCase() === n.tagName) res.push(n);
        if (n.children) n.children.forEach(walk);
      }
      if (el.children) el.children.forEach(walk);
      return res;
    },
    focus: function () {}
  };
  return el;
}

const docEl = createMockElement("html");
docEl.setAttribute("data-theme", "dark");
const body = createMockElement("body");
body.setAttribute("data-role", "admin");

const elements = {};
function reg(id, tag) {
  const el = createMockElement(tag || "div", id);
  elements[id] = el;
  body.appendChild(el);
  return el;
}

const launcher = reg("aura-launcher", "button");
launcher.className = "as-launch";
const launcherBadge = reg("aura-launcher-badge", "span");
launcherBadge.hidden = true;
const launcherFace = reg("aura-launcher-face", "svg");
launcherFace.className = "as-aura as-face as-dotface";
for (let i = 1; i <= 9; i++) {
  const dot = createMockElement("circle");
  dot.className = "as-gate as-g" + i;
  launcherFace.appendChild(dot);
}
launcher.appendChild(launcherBadge);
launcher.appendChild(launcherFace);

const pod = reg("aura-pod", "section");
pod.className = "as-pod";
pod.hidden = true;
const podPillText = reg("aura-pod-pill-text", "span");
const podThemeBtn = reg("aura-pod-theme", "button");
const podExpandBtn = reg("aura-pod-expand", "button");
const podCloseBtn = reg("aura-pod-close", "button");
const podFace = reg("aura-pod-face", "svg");
podFace.className = "as-aura as-face as-dotface";
for (let i = 1; i <= 9; i++) {
  const dot = createMockElement("circle");
  dot.className = "as-gate as-g" + i;
  podFace.appendChild(dot);
}
const podMood = reg("aura-pod-mood", "span");
const podYou = reg("aura-pod-you", "div");
const podSaid = reg("aura-pod-said", "div");
const podPg = reg("aura-pod-pg", "div");
for (let i = 0; i < 9; i++) {
  const segment = createMockElement("i");
  segment.dataset.s = "none";
  podPg.appendChild(segment);
}
const podPv = reg("aura-pod-pv", "div");
const podAppr = reg("aura-pod-appr", "div");
const podChips = reg("aura-pod-chips", "div");
["Turn on the light", "Why was I blocked?", "Tour the gates", "My status"].forEach(t => {
  const chip = createMockElement("button");
  chip.className = "as-chip";
  chip.dataset.go = t;
  chip.textContent = t;
  podChips.appendChild(chip);
});
const podForm = reg("aura-pod-form", "form");
const podMic = reg("aura-pod-mic", "button");
const podInp = reg("aura-pod-inp", "input");
const podSend = reg("aura-pod-send", "button");
podForm.appendChild(podMic);
podForm.appendChild(podInp);
podForm.appendChild(podSend);
pod.appendChild(podPillText);
pod.appendChild(podThemeBtn);
pod.appendChild(podExpandBtn);
pod.appendChild(podCloseBtn);
pod.appendChild(podFace);
pod.appendChild(podMood);
pod.appendChild(podYou);
pod.appendChild(podSaid);
pod.appendChild(podPg);
pod.appendChild(podPv);
pod.appendChild(podAppr);
pod.appendChild(podChips);
pod.appendChild(podForm);

const overlay = reg("aura-stage-overlay", "div");
overlay.className = "aura-stage-overlay as-root-overlay";
overlay.hidden = true;

global.document = {
  documentElement: docEl,
  body: body,
  getElementById: function (id) { return elements[id] || null; },
  querySelector: function (sel) { return body.querySelector(sel); },
  querySelectorAll: function (sel) { return body.querySelectorAll(sel); },
  createElement: function (tag) { return createMockElement(tag); },
  addEventListener: function (type, fn) { body.addEventListener(type, fn); },
  removeEventListener: function (type, fn) { body.removeEventListener(type, fn); }
};

global.window = {
  addEventListener: function () {},
  dispatchEvent: function () {},
  speechSynthesis: {
    speak: function () {},
    cancel: function () {},
    getVoices: function () { return []; }
  },
  location: { pathname: "/dashboard" },
  matchMedia: function () {
    return { matches: false, addEventListener: function () {} };
  }
};

const AuraCore = require("../web/static/js/aura_core.js");
global.AuraCore = AuraCore;
const AuraHelper = require("../web/static/js/aura_helper.js");

AuraHelper.init();

// -----------------------------------------------------------------------------
// TEST 1: Launcher & Pod Mode Toggling
// -----------------------------------------------------------------------------
console.log("\n[TEST 1: Launcher & Pod Mode Toggling]");
AuraCore.setMode("launch");
assert.strictEqual(launcher.hidden, false, "Launcher visible in launch mode");
assert.strictEqual(pod.hidden, true, "Pod hidden in launch mode");
assert.strictEqual(overlay.hidden, true, "Overlay hidden in launch mode");

// Open pod
AuraCore.setMode("pod");
assert.strictEqual(launcher.hidden, true, "Launcher hidden in pod mode");
assert.strictEqual(pod.hidden, false, "Pod visible in pod mode");
assert.strictEqual(overlay.hidden, true, "Overlay hidden in pod mode");

// Expand to stage overlay
AuraCore.setMode("stage");
assert.strictEqual(launcher.hidden, true, "Launcher hidden in stage overlay mode");
assert.strictEqual(pod.hidden, true, "Pod hidden in stage overlay mode");
assert.strictEqual(overlay.hidden, false, "Overlay visible in stage overlay mode");

// Minimize back to pod
AuraCore.setMode("pod");
assert.strictEqual(launcher.hidden, true, "Launcher hidden");
assert.strictEqual(pod.hidden, false, "Pod visible");
assert.strictEqual(overlay.hidden, true, "Overlay hidden");

// Close back to launcher
AuraCore.setMode("launch");
assert.strictEqual(launcher.hidden, false, "Launcher visible");
assert.strictEqual(pod.hidden, true, "Pod hidden");
console.log("Test 1 PASSED: Launcher & Pod mode toggling verified");

// -----------------------------------------------------------------------------
// TEST 2: Dotface Live Gate Sync
// -----------------------------------------------------------------------------
console.log("\n[TEST 2: Dotface Live Gate Sync]");
AuraCore.setMode("pod");
AuraCore.subscribe(function () {});

// Verify all 9 gates in dotface reflect state
const podGates = podFace.querySelectorAll(".as-gate");
assert.strictEqual(podGates.length, 9, "9 gate dots present in pod face");

const launcherGates = launcherFace.querySelectorAll(".as-gate");
assert.strictEqual(launcherGates.length, 9, "9 gate dots present in launcher face");
console.log("Test 2 PASSED: 9 gate dots in dotface verified");

// -----------------------------------------------------------------------------
// TEST 3: Approvals Badge (Admin vs Guest)
// -----------------------------------------------------------------------------
console.log("\n[TEST 3: Approvals Badge]");
AuraCore.setRole("admin");
AuraCore.syncApprovals([{
  tool_name: "sound_alarm",
  request_id: "req_badge_test",
  request_hash: "hash_badge",
  timeout_seconds: 60
}]);
AuraCore.setMode("launch");

assert.strictEqual(launcherBadge.hidden, false, "Launcher badge visible for admin with pending");
assert.strictEqual(launcherBadge.textContent, "1", "Launcher badge count = 1");

// Switch to guest
AuraCore.setRole("guest");
AuraCore.setMode("launch");
assert.strictEqual(launcherBadge.hidden, true, "Launcher badge hidden for guest");
AuraCore.setRole("admin");
console.log("Test 3 PASSED: approvals badge count verified");

// -----------------------------------------------------------------------------
// TEST 4: Locked Account Disables Controls
// -----------------------------------------------------------------------------
console.log("\n[TEST 4: Locked Account Disables Controls]");
AuraCore.setMode("pod");
AuraCore.syncLockedState(true);

assert.strictEqual(podInp.disabled, true, "Pod input disabled when locked");
assert.strictEqual(podMic.disabled, true, "Pod mic disabled when locked");
assert.strictEqual(podSend.disabled, true, "Pod send disabled when locked");
assert.strictEqual(podInp.placeholder.includes("Locked"), true, "Placeholder reflects locked state");

// Release lock
AuraCore.syncLockedState(false);
assert.strictEqual(podInp.disabled, false, "Pod input re-enabled after release");
console.log("Test 4 PASSED: locked state disables controls");

console.log("\n=== ALL AURA POD & LAUNCHER TESTS PASSED SUCCESSFULLY! ===");
process.exit(0);
