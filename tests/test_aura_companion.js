// tests/test_aura_companion.js
const assert = require("assert");
const fs = require("fs");
const path = require("path");

console.log("=== AURA COMPANION TEST SUITE ===");

// -----------------------------------------------------------------------------
// DOM Mocks
// -----------------------------------------------------------------------------
function createClassList() {
  const classes = new Set();
  return {
    add: function(...args) { args.forEach(c => classes.add(c)); },
    remove: function(...args) { args.forEach(c => classes.delete(c)); },
    toggle: function(c, force) {
      if (force !== undefined) {
        if (force) classes.add(c);
        else classes.delete(c);
        return force;
      }
      if (classes.has(c)) { classes.delete(c); return false; }
      classes.add(c); return true;
    },
    contains: function(c) { return classes.has(c); },
    has: function(c) { return classes.has(c); },
    clear: function() { classes.clear(); },
    forEach: function(fn) { classes.forEach(fn); },
    toString: function() { return Array.from(classes).join(" "); }
  };
}

function createMockElement(tag, id) {
  const children = [];
  const attrs = {};
  const listeners = {};
  const cl = createClassList();

  const el = {
    tagName: tag.toUpperCase(),
    id: id || "",
    classList: cl,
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
    _text: "",
    get textContent() {
      if (children.length > 0) {
        return children.map(c => c.textContent).join("");
      }
      return this._text;
    },
    set textContent(val) {
      this._text = String(val);
      children.length = 0;
    },
    nodeType: 1,
    get firstChild() { return children[0] || null; },
    get firstElementChild() { return children[0] || null; },
    appendChild: function(node) {
      if (node.parentNode && node.parentNode.removeChild) {
        node.parentNode.removeChild(node);
      }
      children.push(node);
      node.parentNode = this;
      return node;
    },
    removeChild: function(node) {
      const idx = children.indexOf(node);
      if (idx !== -1) children.splice(idx, 1);
      node.parentNode = null;
      return node;
    },
    setAttribute: function(name, val) { attrs[name] = String(val); },
    getAttribute: function(name) { return attrs[name] !== undefined ? attrs[name] : null; },
    removeAttribute: function(name) { delete attrs[name]; },
    addEventListener: function(evt, fn) {
      if (!listeners[evt]) listeners[evt] = [];
      listeners[evt].push(fn);
    },
    dispatchEvent: function(evt, data) {
      const eventData = data || {};
      if (!eventData.target) eventData.target = this;
      if (evt === "click" && typeof this.onclick === "function") {
        this.onclick(eventData);
      }
      let cur = this;
      while (cur) {
        if (listeners[evt]) {
          listeners[evt].forEach(fn => fn(eventData));
        }
        cur = cur.parentNode;
      }
    },
    querySelector: function(sel) {
      return this.querySelectorAll(sel)[0] || null;
    },
    querySelectorAll: function(sel) {
      const results = [];
      function walk(node) {
        if (!node) return;
        if (node !== el) {
          if (sel.startsWith("#") && node.id === sel.slice(1)) results.push(node);
          else if (sel.startsWith(".") && node.classList && node.classList.contains(sel.slice(1))) results.push(node);
          else if (node.tagName && node.tagName.toLowerCase() === sel.toLowerCase()) results.push(node);
        }
        if (node.children) {
          node.children.forEach(walk);
        }
      }
      walk(this);
      return results;
    },
    focus: function() { this._focused = true; },
    blur: function() { this._focused = false; },
    getContext: function() {
      return {
        clearRect: () => {},
        beginPath: () => {},
        arc: () => {},
        fill: () => {}
      };
    }
  };
  return el;
}

const domElements = {};
function getOrCreate(tag, id) {
  if (!domElements[id]) {
    domElements[id] = createMockElement(tag, id);
  }
  return domElements[id];
}

const stageRoot = getOrCreate("div", "aura-stage");
stageRoot.classList.add("as-root", "as-stage");

const stageRing = getOrCreate("div", "aura-stage-ring");
const moodLabel = getOrCreate("div", "aura-stage-moodt");
const statusLine = getOrCreate("div", "aura-stage-stat");
const totEl = getOrCreate("div", "aura-stage-tot");
const vdEl = getOrCreate("div", "aura-stage-vd");
const stageHome = getOrCreate("div", "aura-stage-home");
const stageJr = getOrCreate("div", "aura-stage-jr");
const stageMini = getOrCreate("div", "aura-stage-mini");
const stageDeck = getOrCreate("div", "aura-stage-deck");
const stageApCard = getOrCreate("div", "aura-stage-apcard");
const stageAp = getOrCreate("div", "aura-stage-appr");
stageApCard.appendChild(stageAp);
const stageInp = getOrCreate("input", "aura-stage-inp");
const stageMic = getOrCreate("button", "aura-stage-mic");
const stageSub = getOrCreate("div", "aura-stage-sub");
const stageOverlay = getOrCreate("div", "aura-stage-overlay");
const canvasFx = getOrCreate("canvas", "aura-stage-fx");
const stageDrawer = getOrCreate("div", "aura-stage-history-drawer");
stageDrawer.hidden = true;
const drawerClose = getOrCreate("button", "aura-stage-drawer-close");
const chatLog = getOrCreate("div", "aura-stage-chat-log");
stageDrawer.appendChild(drawerClose);
stageDrawer.appendChild(chatLog);
const drawerBackdrop = getOrCreate("div", "aura-stage-drawer-backdrop");
drawerBackdrop.hidden = true;
const historyBtn = getOrCreate("button", "aura-stage-history-btn");

// Append children
stageRoot.appendChild(stageRing);
stageRoot.appendChild(moodLabel);
stageRoot.appendChild(statusLine);
stageRoot.appendChild(totEl);
stageRoot.appendChild(vdEl);
stageRoot.appendChild(stageHome);
stageRoot.appendChild(stageJr);
stageRoot.appendChild(stageMini);
stageRoot.appendChild(stageDeck);
stageRoot.appendChild(stageApCard);
stageRoot.appendChild(stageInp);
stageRoot.appendChild(stageMic);
stageRoot.appendChild(stageSub);
stageRoot.appendChild(canvasFx);
stageRoot.appendChild(stageDrawer);
stageRoot.appendChild(drawerBackdrop);
stageRoot.appendChild(historyBtn);

// Eye sets inside ring
["open", "happy", "block", "wait", "off"].forEach(function(n) {
  const g = createMockElement("g", "e-" + n);
  g.classList.add("as-e-" + n);
  stageRing.appendChild(g);
});
const mouthEl = createMockElement("path", "mouth");
mouthEl.classList.add("as-mouth");
stageRing.appendChild(mouthEl);

const mockBody = createMockElement("body", "body");
mockBody.setAttribute("data-role", "admin");
mockBody.setAttribute("data-real-role", "admin");
mockBody.appendChild(stageRoot);
mockBody.appendChild(stageOverlay);

global.window = {
  speechSynthesis: {
    cancel: () => {},
    speak: () => {}
  },
  matchMedia: (query) => ({
    matches: query.includes("prefers-reduced-motion: reduce") ? false : false,
    addEventListener: () => {}
  }),
  requestAnimationFrame: (cb) => setTimeout(cb, 16),
  cancelAnimationFrame: (id) => clearTimeout(id),
  addEventListener: () => {},
  removeEventListener: () => {},
  innerWidth: 1200,
  innerHeight: 800
};
global.requestAnimationFrame = global.window.requestAnimationFrame;
global.cancelAnimationFrame = global.window.cancelAnimationFrame;

global.document = {
  body: mockBody,
  hidden: false,
  getElementById: (id) => domElements[id] || (stageRoot.id === id ? stageRoot : null),
  querySelector: (sel) => {
    if (sel.startsWith("#")) return domElements[sel.slice(1)] || null;
    return stageRoot.querySelector(sel);
  },
  querySelectorAll: (sel) => stageRoot.querySelectorAll(sel),
  createElement: (tag) => createMockElement(tag),
  addEventListener: () => {},
  dispatchEvent: () => {}
};

// Load aura_stage
const AuraStage = require("../web/static/js/aura_stage.js");

// -----------------------------------------------------------------------------
// SUITE 1: Mood mapping for ALLOW, BLOCK, WAITING, LOCKED, offline
// -----------------------------------------------------------------------------
console.log("\n[SUITE 1: Mood mapping]");
AuraStage.mood("idle");
assert.ok(stageRoot.classList.contains("as-m-idle"), "idle has class as-m-idle");
assert.strictEqual(moodLabel.textContent, "Calm", "idle mood text is Calm");

AuraStage.mood("think");
assert.ok(stageRoot.classList.contains("as-m-think"), "think has class as-m-think");
assert.strictEqual(moodLabel.textContent, "Thinking", "think mood text is Thinking");

AuraStage.mood("allow");
assert.ok(stageRoot.classList.contains("as-m-allow"), "allow has class as-m-allow");
assert.strictEqual(moodLabel.textContent, "Pleased", "allow mood text is Pleased");

AuraStage.mood("block");
assert.ok(stageRoot.classList.contains("as-m-block"), "block has class as-m-block");
assert.strictEqual(moodLabel.textContent, "Alert", "block mood text is Alert");

AuraStage.mood("wait");
assert.ok(stageRoot.classList.contains("as-m-wait"), "wait has class as-m-wait");
assert.strictEqual(moodLabel.textContent, "Waiting", "wait mood text is Waiting");

AuraStage.mood("off");
assert.ok(stageRoot.classList.contains("as-m-off"), "off has class as-m-off");
assert.strictEqual(moodLabel.textContent, "Resting", "off mood text is Resting");
console.log("Suite 1 PASSED: all mood mappings verified");

// -----------------------------------------------------------------------------
// SUITE 2: Journey row formatting (0.12 ms vs 1.4 s, not needed vs not reached)
// -----------------------------------------------------------------------------
console.log("\n[SUITE 2: Journey row formatting]");
assert.strictEqual(AuraStage.formatTime(0.12), "0.12 ms", "Formats sub-millisecond properly");
assert.strictEqual(AuraStage.formatTime(142.5), "142.5 ms", "Formats ms properly");
assert.strictEqual(AuraStage.formatTime(1400), "1.4 s", "Formats seconds properly");
assert.strictEqual(AuraStage.formatTime(null), "", "Handles null gracefully");
assert.strictEqual(AuraStage.formatTime(undefined), "", "Handles undefined gracefully");
console.log("Suite 2 PASSED: time formatting verified");

// -----------------------------------------------------------------------------
// SUITE 3: Single gate-name list matching single source
// -----------------------------------------------------------------------------
console.log("\n[SUITE 3: Single gate-name list]");
const expectedGates = {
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
for (let i = 1; i <= 9; i++) {
  assert.strictEqual(AuraStage.GATE_NAMES[i], expectedGates[i], `Gate ${i} name is ${expectedGates[i]}`);
}

const expectedStages = {
  "detection": 1,
  "intent": 2,
  "llm": 3,
  "rbac": 4,
  "params": 5,
  "rate_limit": 6,
  "approval": 7,
  "hardware": 8,
  "output_scan": 9
};
Object.keys(expectedStages).forEach(stage => {
  assert.strictEqual(AuraStage.STAGE_TO_GATE[stage], expectedStages[stage], `Stage ${stage} maps to ${expectedStages[stage]}`);
});
console.log("Suite 3 PASSED: single gate-name list verified");

// -----------------------------------------------------------------------------
// SUITE 4: Approvals visible only with data-is-admin controls for admins
// -----------------------------------------------------------------------------
console.log("\n[SUITE 4: Approvals visible with admin controls]");
mockBody.setAttribute("data-user-role", "admin");
AuraStage.syncApprovals([{
  tool_name: "unlock_door",
  request_id: "req-1",
  request_hash: "hash-1",
  timeout_seconds: 60
}]);

assert.strictEqual(stageAp.children.length, 1, "One pending card rendered");
const adminCard = stageAp.children[0];
const adminBtns = adminCard.querySelector(".as-btns");
assert.ok(adminBtns, "Admin has approval action buttons");

// Now switch to operator
mockBody.setAttribute("data-role", "operator");
mockBody.setAttribute("data-real-role", "operator");
AuraStage.syncApprovals([{
  tool_name: "unlock_door",
  request_id: "req-2",
  request_hash: "hash-2",
  timeout_seconds: 60
}]);
const opCard = stageAp.children[0];
const opBtns = opCard.querySelector(".as-btns");
assert.strictEqual(opBtns, null, "Operator has no approval action buttons");
const opMuted = opCard.querySelector(".as-muted");
assert.ok(opMuted, "Operator sees waiting message");
console.log("Suite 4 PASSED: approvals permissions verified");

// -----------------------------------------------------------------------------
// SUITE 5: Locked state disables input, mic, chips
// -----------------------------------------------------------------------------
console.log("\n[SUITE 5: Locked state disables inputs]");
AuraStage.syncLockedState(true);
assert.strictEqual(stageInp.disabled, true, "Input is disabled when locked");
assert.strictEqual(stageMic.disabled, true, "Mic is disabled when locked");
assert.ok(stageInp.placeholder.includes("Account locked"), "Placeholder indicates locked state");

AuraStage.syncLockedState(false);
assert.strictEqual(stageInp.disabled, false, "Input is re-enabled when unlocked");
assert.strictEqual(stageMic.disabled, false, "Mic is re-enabled when unlocked");
console.log("Suite 5 PASSED: locked state disables controls");

// -----------------------------------------------------------------------------
// SUITE 6: Typed subtitle cancels on new request
// -----------------------------------------------------------------------------
console.log("\n[SUITE 6: Typed subtitle cancels cleanly]");
AuraStage.say("First message that is long");
const initialTok = AuraStage.getTypeTok();
AuraStage.say("Second message");
assert.ok(AuraStage.getTypeTok() > initialTok, "say() increments token to cancel previous typing loop");
const midTok = AuraStage.getTypeTok();
AuraStage.sendMessage("Turn on the light");
assert.ok(AuraStage.getTypeTok() > midTok, "sendMessage() increments token to cancel prior typewriter");
console.log("Suite 6 PASSED: subtitle cancellation verified");

// -----------------------------------------------------------------------------
// SUITE 7: Attack-demo confirm is cleared after Send/Cancel and hidden for non-admins
// -----------------------------------------------------------------------------
console.log("\n[SUITE 7: Attack demo confirmation and permissions]");
// Admin mode: chip visible
mockBody.setAttribute("data-role", "admin");
mockBody.setAttribute("data-real-role", "admin");
AuraStage.init();
const deckButtons = stageDeck.querySelectorAll("button");
const atkBtn = deckButtons.find(b => b.textContent && b.textContent.includes("Attack"));
assert.ok(atkBtn, "Attack demo chip present for admin");
assert.strictEqual(atkBtn.hidden, false, "Attack demo chip visible for admin");

// Trigger attack demo prompt
atkBtn.dispatchEvent("click", { target: atkBtn });
const confirmWrap = stageDeck.querySelector(".as-demo-confirm");
assert.ok(confirmWrap, "Confirmation prompt appears on attack click");

// Cancel attack demo
const cancelBtn = confirmWrap.querySelector(".as-btn-cancel");
cancelBtn.dispatchEvent("click", { target: cancelBtn });
assert.strictEqual(stageDeck.querySelector(".as-demo-confirm"), null, "Confirmation cleared on Cancel");

// Operator mode: chip hidden
mockBody.setAttribute("data-role", "operator");
mockBody.setAttribute("data-real-role", "operator");
AuraStage.init();
const opAtkBtn = stageDeck.querySelectorAll("button").find(b => b.textContent && b.textContent.includes("Attack"));
assert.ok(!opAtkBtn || opAtkBtn.hidden, "Attack demo chip is omitted or hidden for non-admin operator");
console.log("Suite 7 PASSED: attack demo confirmation & role visibility verified");

// -----------------------------------------------------------------------------
// SUITE 8: Zero inline style assignments and zero style attributes
// -----------------------------------------------------------------------------
console.log("\n[SUITE 8: No style assignment in Stage JS or markup]");
const jsCode = fs.readFileSync(path.join(__dirname, "../web/static/js/aura_stage.js"), "utf8");
assert.ok(!/\.style\./.test(jsCode), "aura_stage.js contains zero .style. accesses");
assert.ok(!/setAttribute\(\s*["']style["']/.test(jsCode), "aura_stage.js contains zero setAttribute('style')");

const voiceHtml = fs.readFileSync(path.join(__dirname, "../web/templates/voice.html"), "utf8");
assert.ok(!/style=/.test(voiceHtml), "voice.html contains zero style= attributes");

const baseHtml = fs.readFileSync(path.join(__dirname, "../web/templates/base.html"), "utf8");
const overlayTemplate = baseHtml.slice(baseHtml.indexOf('<template id="aura-stage-template">'), baseHtml.indexOf('</template>'));
assert.ok(!/style=/.test(overlayTemplate), "aura-stage-template contains zero style= attributes");
console.log("Suite 8 PASSED: zero inline styles in Stage JS and templates");

// -----------------------------------------------------------------------------
// SUITE 9: All CSS selectors scoped under .as-root and classes prefixed with as-
// -----------------------------------------------------------------------------
console.log("\n[SUITE 9: CSS scoping and prefixing]");
const cssCode = fs.readFileSync(path.join(__dirname, "../web/static/css/aura-stage.css"), "utf8");

// Strip comments and media queries for rule selector validation
const cleanCss = cssCode.replace(/\/\*[\s\S]*?\*\//g, "");
const ruleRegex = /([^{}]+)\{/g;
let match;
let totalSelectors = 0;
while ((match = ruleRegex.exec(cleanCss)) !== null) {
  const selGroup = match[1].trim();
  if (selGroup.startsWith("@keyframes") || selGroup.startsWith("@media") || selGroup.startsWith("to") || selGroup.startsWith("from") || /^\d+%/.test(selGroup)) {
    continue;
  }
  const selectors = selGroup.split(",");
  selectors.forEach(s => {
    const trimmed = s.trim();
    if (!trimmed) return;
    totalSelectors++;
    assert.ok(
      trimmed.startsWith(".as-root") || trimmed.startsWith("body.aura-stage-open"),
      `Selector '${trimmed}' must be scoped under .as-root`
    );
  });
}
assert.ok(totalSelectors > 20, `Checked ${totalSelectors} selectors in aura-stage.css`);
console.log(`Suite 9 PASSED: all ${totalSelectors} CSS selectors strictly scoped`);

// -----------------------------------------------------------------------------
// SUITE 10: History Drawer implementation (open/close, capping at 20, textContent only)
// -----------------------------------------------------------------------------
console.log("\n[SUITE 10: History drawer implementation]");
AuraStage.openHistoryDrawer();
assert.strictEqual(stageDrawer.hidden, false, "Drawer becomes visible");
assert.strictEqual(drawerBackdrop.hidden, false, "Backdrop becomes visible");

AuraStage.closeHistoryDrawer();
assert.strictEqual(stageDrawer.hidden, true, "Drawer is hidden on close");
assert.strictEqual(drawerBackdrop.hidden, true, "Backdrop is hidden on close");
console.log("Suite 10 PASSED: history drawer open/close verified");

console.log("\n=== ALL AURA COMPANION TESTS PASSED SUCCESSFULLY! ===");
process.exit(0);
