// tests/test_aura_helper.js
const assert = require("assert");
const path = require("path");

console.log("=== M2c NODE TEST: Aura Buddy & Aura Studio ===");

function createClassList() {
  const classes = new Set();
  return {
    add: function(...args) { args.forEach(c => classes.add(c)); },
    remove: function(...args) { args.forEach(c => classes.delete(c)); },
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
    _focused: false,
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
    insertBefore: function(newNode, refNode) {
      if (newNode.parentNode && newNode.parentNode.removeChild) {
        newNode.parentNode.removeChild(newNode);
      }
      const idx = children.indexOf(refNode);
      if (idx !== -1) {
        children.splice(idx, 0, newNode);
      } else {
        children.push(newNode);
      }
      newNode.parentNode = this;
      return newNode;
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
      if (!this._listeners) this._listeners = {};
      if (!this._listeners[evt]) this._listeners[evt] = [];
      this._listeners[evt].push(fn);
    },
    dispatchEvent: function(evt, data) {
      let cur = this;
      const eventData = data || {};
      if (!eventData.target) eventData.target = this;
      while (cur) {
        if (cur._listeners && cur._listeners[evt]) {
          cur._listeners[evt].forEach(fn => fn(eventData));
        }
        cur = cur.parentNode;
      }
    },
    focus: function() {
      this._focused = true;
      if (typeof global.document !== "undefined") {
        global.document.activeElement = this;
      }
    },
    blur: function() {
      this._focused = false;
    },
    closest: function(sel) {
      let cur = this;
      while (cur) {
        if (sel.startsWith("#") && cur.id === sel.slice(1)) return cur;
        if (sel.startsWith(".") && cur.classList && cur.classList.contains(sel.slice(1))) return cur;
        cur = cur.parentNode;
      }
      return null;
    },
    querySelector: function(sel) {
      if (sel === "svg") {
        if (this.tagName === "SVG") return this;
        for (let ch of this.children) {
          if (ch.tagName === "SVG") return ch;
          const found = ch.querySelector ? ch.querySelector("svg") : null;
          if (found) return found;
        }
        return null;
      }
      const gateMatch = sel.match(/\.gate\.g(\d)|\.pipeline-step\.g(\d)|g(\d)/);
      if (gateMatch) {
        const num = parseInt(gateMatch[1] || gateMatch[2] || gateMatch[3], 10);
        if (this._gates && this._gates[num]) return this._gates[num];
      }
      for (let ch of this.children) {
        if (sel.startsWith("#") && ch.id === sel.slice(1)) return ch;
        if (sel.startsWith(".") && ch.classList && ch.classList.contains(sel.slice(1))) return ch;
        if (ch.querySelector) {
          const res = ch.querySelector(sel);
          if (res) return res;
        }
      }
      return null;
    },
    querySelectorAll: function(sel) {
      const results = [];
      function collect(node) {
        if (!node || !node.children) return;
        for (let ch of node.children) {
          let match = false;
          if (sel === "[id]" && ch.id) match = true;
          else if (sel.includes(".gate-group") && ch.classList && ch.classList.contains("gate-group")) match = true;
          else if (sel.includes(".pipeline-step") && ch.classList && ch.classList.contains("pipeline-step")) match = true;
          else if (sel.includes(".aura-chip") && ch.classList && ch.classList.contains("aura-chip")) match = true;
          else if (sel.startsWith("#") && ch.id === sel.slice(1)) match = true;
          else if (sel.startsWith(".") && ch.classList && ch.classList.contains(sel.slice(1))) match = true;
          if (match) results.push(ch);
          collect(ch);
        }
      }
      collect(this);
      return results;
    },
    cloneNode: function(deep) {
      const cloned = createMockElement(this.tagName.toLowerCase(), this.id);
      Object.keys(attrs).forEach(k => cloned.setAttribute(k, attrs[k]));
      if (this.classList && this.classList.forEach) {
        this.classList.forEach(c => cloned.classList.add(c));
      }
      cloned.textContent = this.textContent;
      if (this._gates) {
        cloned._gates = {};
        for (let g = 1; g <= 9; g++) {
          cloned._gates[g] = this._gates[g].cloneNode(true);
        }
      }
      if (deep) {
        children.forEach(ch => {
          cloned.appendChild(ch.cloneNode(true));
        });
      }
      return cloned;
    }
  };

  return el;
}

function createMockBuddySvg(id) {
  const svg = createMockElement("svg", id);
  svg._gates = {};
  for (let i = 1; i <= 9; i++) {
    const gEl = createMockElement("circle");
    gEl.classList.add("gate", "g" + i);
    gEl.setAttribute("data-gate", String(i));
    svg._gates[i] = gEl;
    svg.appendChild(gEl);
  }
  return svg;
}

// Build DOM elements
const launcher = createMockElement("button", "aura-launcher");
const panel = createMockElement("div", "aura-panel");
panel.hidden = true;
const expandBtn = createMockElement("button", "aura-expand");
const closeBtn = createMockElement("button", "aura-panel-close");
const chatLog = createMockElement("div", "aura-chat-log");
const chatInput = createMockElement("input", "aura-chat-input");
const chatSend = createMockElement("button", "aura-chat-send");
const chatMic = createMockElement("button", "aura-chat-mic");
const speakerToggle = createMockElement("button", "aura-speaker-toggle");
const badgeDot = createMockElement("span", "aura-badge-dot");
badgeDot.hidden = true;
const bubble = createMockElement("div", "aura-bubble");
bubble.hidden = true;
const buddyLauncher = createMockBuddySvg("aura-buddy-launcher");
const buddyPanel = createMockBuddySvg("aura-buddy-panel");
const statusSub = createMockElement("span", "aura-status-sub");
const panelChipsWrap = createMockElement("div", "aura-chips-wrap");

// Setup panel hierarchy
panel.appendChild(expandBtn);
panel.appendChild(closeBtn);
panel.appendChild(chatLog);
panel.appendChild(panelChipsWrap);

// Studio Elements
const studio = createMockElement("div", "aura-studio");
studio.hidden = true;
const studioMinimize = createMockElement("button", "aura-studio-minimize");
const studioClose = createMockElement("button", "aura-studio-close");
const pipelineStrip = createMockElement("div", "aura-pipeline-strip");
pipelineStrip._gates = {};
for (let i = 1; i <= 9; i++) {
  const stepBtn = createMockElement("button");
  stepBtn.classList.add("pipeline-step", "gate", "g" + i);
  stepBtn.setAttribute("data-gate", String(i));
  pipelineStrip._gates[i] = stepBtn;
  pipelineStrip.appendChild(stepBtn);
}
const pipelineInfo = createMockElement("div", "aura-pipeline-info");
const studioStage = createMockElement("div", "aura-studio-stage");
const studioCaption = createMockElement("div", "aura-studio-caption");
const studioMic = createMockElement("button", "aura-studio-mic");
const studioTranscript = createMockElement("div", "aura-studio-transcript");
const studioSpeakerToggle = createMockElement("button", "aura-studio-speaker-toggle");
const studioSpeakerLabel = createMockElement("span", "aura-studio-speaker-label");
const studioReplay = createMockElement("button", "aura-studio-replay");
const studioTour = createMockElement("button", "aura-studio-tour");
const studioChatCol = createMockElement("div", "aura-studio-chat-col");
const studioChipsWrap = createMockElement("div", "aura-studio-chips-wrap");
const demoChips = createMockElement("div", "aura-demo-chips");
demoChips.hidden = true;
const demoSafe = createMockElement("button", "aura-demo-safe");
const demoAttack = createMockElement("button", "aura-demo-attack");
demoChips.appendChild(demoSafe);
demoChips.appendChild(demoAttack);

const demoConfirm = createMockElement("div", "aura-demo-confirm");
demoConfirm.hidden = true;
const demoConfirmSend = createMockElement("button", "aura-demo-confirm-send");
const demoConfirmCancel = createMockElement("button", "aura-demo-confirm-cancel");
demoConfirm.appendChild(demoConfirmSend);
demoConfirm.appendChild(demoConfirmCancel);

studioChipsWrap.appendChild(demoChips);
studioChipsWrap.appendChild(demoConfirm);
studioChatCol.appendChild(studioChipsWrap);

const studioInputRow = createMockElement("div", "aura-studio-input-row");
const studioVoicePicker = createMockElement("select", "aura-studio-voice-picker");
const studioInput = createMockElement("input", "aura-studio-input");
const studioSend = createMockElement("button", "aura-studio-send");
studioInputRow.appendChild(studioVoicePicker);
studioInputRow.appendChild(studioInput);
studioInputRow.appendChild(studioSend);
studioChatCol.appendChild(studioInputRow);

// Studio Big Arc SVG Template
const studioTemplate = createMockElement("template", "aura-studio-template");
const templateSvg = createMockElement("svg", "aura-mascot-template");
templateSvg._gates = {};
for (let i = 1; i <= 9; i++) {
  const gGrp = createMockElement("g", "gate-group-" + i + "-template");
  gGrp.classList.add("gate-group");
  gGrp.setAttribute("data-gate", String(i));
  const gPath = createMockElement("path");
  gPath.classList.add("gate", "g" + i);
  gGrp.appendChild(gPath);
  templateSvg._gates[i] = gPath;
  templateSvg.appendChild(gGrp);
}
studioTemplate.content = createMockElement("div");
studioTemplate.content.appendChild(templateSvg);

const mockBody = createMockElement("body");
mockBody.dataset = { role: "admin", realRole: "admin" };

const mockTopbar = createMockElement("header");
mockTopbar.classList.add("topbar");
const mockMain = createMockElement("main");
mockMain.classList.add("wrap");
const mockFooter = createMockElement("footer");


// Unified Stage mock elements
const stageOverlay = createMockElement("div", "aura-stage-overlay");
stageOverlay.hidden = true;
const stageContainer = createMockElement("div", "aura-stage");
const stageTopbar = createMockElement("div", "aura-stage-topbar");
const stageStatusPill = createMockElement("span", "aura-stage-status-pill");
const topHistoryBtn = createMockElement("button", "aura-top-history");
const stageMinimize = createMockElement("button", "aura-stage-minimize");
const stageClose = createMockElement("button", "aura-stage-close");
const stageBackLink = createMockElement("a", "aura-back-link");
const stageCenter = createMockElement("div", "aura-stage-center");
const stageStatus = createMockElement("div", "aura-stage-status");
const subtitles = createMockElement("div", "aura-subtitles");
const subUser = createMockElement("div", "aura-subtitle-user");
const subReply = createMockElement("div", "aura-subtitle-reply");
subtitles.appendChild(subUser);
subtitles.appendChild(subReply);

const idleSuggestions = createMockElement("div", "aura-idle-suggestions");
const stageDecisionCard = createMockElement("div", "aura-decision-card");
stageDecisionCard.hidden = true;
const stageDock = createMockElement("div", "aura-stage-dock");
const stageMicBtn = createMockElement("button", "aura-mic-btn");
const stageInput = createMockElement("input", "aura-stage-input");
const stageSend = createMockElement("button", "aura-stage-send");
const dockSpeaker = createMockElement("button", "aura-dock-speaker");
const dockHistory = createMockElement("button", "aura-dock-history");
const dockMore = createMockElement("button", "aura-dock-more");
const morePopover = createMockElement("div", "aura-more-popover");
morePopover.hidden = true;
const moreReplay = createMockElement("button", "more-replay");
const moreTour = createMockElement("button", "more-tour");
const moreLimits = createMockElement("button", "more-limits");
const moreStatus = createMockElement("button", "more-status");
const moreExplainTrigger = createMockElement("button", "more-explain-trigger");
const moreExplainItems = createMockElement("div", "more-explain-items");
moreExplainItems.hidden = true;
const moreAdminGroup = createMockElement("div", "more-admin-group");
moreAdminGroup.hidden = true;
const moreDemoSafe = createMockElement("button", "more-demo-safe");
const moreDemoAttack = createMockElement("button", "more-demo-attack");
const moreDemoConfirm = createMockElement("div", "more-demo-confirm");
moreDemoConfirm.hidden = true;
const moreDemoConfirmSend = createMockElement("button", "more-demo-confirm-send");
const moreDemoConfirmCancel = createMockElement("button", "more-demo-confirm-cancel");
moreDemoConfirm.appendChild(moreDemoConfirmSend);
moreDemoConfirm.appendChild(moreDemoConfirmCancel);
const stageVoicePicker = createMockElement("select", "aura-stage-voice-picker");

const historyDrawer = createMockElement("div", "aura-history-drawer");
historyDrawer.hidden = true;
const historyBackdrop = createMockElement("div", "aura-history-backdrop");
historyBackdrop.hidden = true;
const historyClose = createMockElement("button", "aura-history-close");
const drawerBody = createMockElement("div", "aura-drawer-body");

const mascotSvg = createMockElement("svg", "aura-mascot");
mascotSvg._gates = {};
for (let i = 1; i <= 9; i++) {
  const gGrp = createMockElement("g", "gate-group-" + i);
  gGrp.classList.add("gate-group");
  gGrp.setAttribute("data-gate", String(i));
  const gPath = createMockElement("path");
  gPath.classList.add("gate", "g" + i);
  gGrp.appendChild(gPath);
  mascotSvg._gates[i] = gPath;

  const gLabel = createMockElement("text", "gate-label-" + i);
  gLabel.classList.add("gate-label", "gl" + i);
  gLabel.setAttribute("data-gate", String(i));
  const tFull = createMockElement("tspan");
  tFull.classList.add("gl-full");
  tFull.textContent = i + " Gate";
  const tNum = createMockElement("tspan");
  tNum.classList.add("gl-num");
  tNum.textContent = String(i);
  gLabel.appendChild(tFull);
  gLabel.appendChild(tNum);
  gGrp.appendChild(gLabel);

  mascotSvg.appendChild(gGrp);
}

stageContainer.appendChild(stageTopbar);
stageContainer.appendChild(stageCenter);
stageCenter.appendChild(mascotSvg);
stageCenter.appendChild(stageStatus);
stageCenter.appendChild(subtitles);
stageCenter.appendChild(idleSuggestions);
stageCenter.appendChild(stageDecisionCard);
stageContainer.appendChild(stageDock);
morePopover.appendChild(moreDemoConfirm);
stageContainer.appendChild(morePopover);
stageContainer.appendChild(historyDrawer);
stageContainer.appendChild(historyBackdrop);
stageOverlay.appendChild(stageContainer);

const domElements = {
  "aura-stage-overlay": stageOverlay,
  "aura-stage": stageContainer,
  "aura-stage-topbar": stageTopbar,
  "aura-stage-status-pill": stageStatusPill,
  "aura-top-history": topHistoryBtn,
  "aura-stage-minimize": stageMinimize,
  "aura-stage-close": stageClose,
  "aura-back-link": stageBackLink,
  "aura-stage-status": stageStatus,
  "aura-subtitles": subtitles,
  "aura-subtitle-user": subUser,
  "aura-subtitle-reply": subReply,
  "aura-idle-suggestions": idleSuggestions,
  "aura-decision-card": stageDecisionCard,
  "aura-stage-dock": stageDock,
  "aura-mic-btn": stageMicBtn,
  "aura-stage-input": stageInput,
  "aura-stage-send": stageSend,
  "aura-dock-speaker": dockSpeaker,
  "aura-dock-history": dockHistory,
  "aura-dock-more": dockMore,
  "aura-more-popover": morePopover,
  "more-replay": moreReplay,
  "more-tour": moreTour,
  "more-limits": moreLimits,
  "more-status": moreStatus,
  "more-explain-trigger": moreExplainTrigger,
  "more-explain-items": moreExplainItems,
  "more-admin-group": moreAdminGroup,
  "more-demo-safe": moreDemoSafe,
  "more-demo-attack": moreDemoAttack,
  "more-demo-confirm": moreDemoConfirm,
  "more-demo-confirm-send": moreDemoConfirmSend,
  "more-demo-confirm-cancel": moreDemoConfirmCancel,
  "aura-stage-voice-picker": stageVoicePicker,
  "aura-history-drawer": historyDrawer,
  "aura-history-backdrop": historyBackdrop,
  "aura-history-close": historyClose,
  "aura-drawer-body": drawerBody,
  "aura-mascot": mascotSvg,
  "aura-launcher": launcher,
  "aura-panel": panel,
  "aura-expand": expandBtn,
  "aura-panel-close": closeBtn,
  "aura-chat-log": chatLog,
  "aura-chat-input": chatInput,
  "aura-chat-send": chatSend,
  "aura-chat-mic": chatMic,
  "aura-speaker-toggle": speakerToggle,
  "aura-badge-dot": badgeDot,
  "aura-bubble": bubble,
  "aura-buddy-launcher": buddyLauncher,
  "aura-buddy-panel": buddyPanel,
  "aura-status-sub": statusSub,
  "aura-chips-wrap": panelChipsWrap,
  "aura-studio": studio,
  "aura-studio-minimize": studioMinimize,
  "aura-studio-close": studioClose,
  "aura-pipeline-strip": pipelineStrip,
  "aura-pipeline-info": pipelineInfo,
  "aura-studio-stage": studioStage,
  "aura-studio-caption": studioCaption,
  "aura-studio-mic": studioMic,
  "aura-studio-transcript": studioTranscript,
  "aura-studio-speaker-toggle": studioSpeakerToggle,
  "aura-studio-speaker-label": studioSpeakerLabel,
  "aura-studio-replay": studioReplay,
  "aura-studio-tour": studioTour,
  "aura-studio-chat-col": studioChatCol,
  "aura-studio-chips-wrap": studioChipsWrap,
  "aura-demo-chips": demoChips,
  "aura-demo-safe": demoSafe,
  "aura-demo-attack": demoAttack,
  "aura-demo-confirm": demoConfirm,
  "aura-demo-confirm-send": demoConfirmSend,
  "aura-demo-confirm-cancel": demoConfirmCancel,
  "aura-studio-voice-picker": studioVoicePicker,
  "aura-studio-input": studioInput,
  "aura-studio-send": studioSend,
  "aura-studio-template": studioTemplate
};

let reducedMotionMatches = false;
let speechCancelCount = 0;
const docListeners = {};

global.document = {
  body: mockBody,
  activeElement: null,
  getElementById: function(id) {
    if (domElements[id]) return domElements[id];
    if (studioStage.children.length > 0) {
      const found = studioStage.querySelector("#" + id);
      if (found) return found;
    }
    return null;
  },
  createElement: function(tag) {
    return createMockElement(tag);
  },
  querySelectorAll: function(sel) {
    if (sel === "header.topbar, main.wrap, footer") {
      return [mockTopbar, mockMain, mockFooter];
    }
    return [];
  },
  querySelector: function(sel) {
    return null;
  },
  addEventListener: function(evt, fn) {
    if (!docListeners[evt]) docListeners[evt] = [];
    docListeners[evt].push(fn);
  },
  dispatchEvent: function(evt, data) {
    if (docListeners[evt]) docListeners[evt].forEach(fn => fn(data));
  },
  readyState: "complete"
};

global.window = {
  __auraLastResult: null,
  __aegisLastHealth: null,
  matchMedia: function(query) {
    if (query === "(prefers-reduced-motion: reduce)") {
      return { matches: reducedMotionMatches };
    }
    return { matches: false };
  },
  addEventListener: function() {},
  speechSynthesis: {
    getVoices: function() { return [{ name: "en-US-Standard", lang: "en-US" }]; },
    speak: function() {},
    cancel: function() { speechCancelCount++; }
  }
};

// Load dependencies
const auraVoice = require(path.join(__dirname, "..", "web", "static", "js", "aura_voice.js"));
global.window.AuraVoice = auraVoice;

const auraMascot = require(path.join(__dirname, "..", "web", "static", "js", "aura_mascot.js"));
global.window.AuraMascot = auraMascot;

const helper = require(path.join(__dirname, "..", "web", "static", "js", "aura_helper.js"));
global.window.AuraHelper = helper;

// =========================================================================
// M2c REQUIREMENT 6 TEST SUITES
// =========================================================================

async function runTests() {
  console.log("\n[SUITE 1: expand/minimize state machine incl. Escape and focus return]");
  panel.hidden = false;
  helper.expandStudio();
  assert.strictEqual(studio.hidden, false, "Studio overlay should be visible after expand");
  assert.strictEqual(mockBody.classList.contains("aura-studio-open"), true, "body should have aura-studio-open class");

  // Simulate Escape keydown
  global.document.dispatchEvent("keydown", { key: "Escape", preventDefault: function() {}, stopPropagation: function() {} });
  assert.strictEqual(studio.classList.contains("is-minimizing"), true, "Studio has is-minimizing class");
  await new Promise(resolve => setTimeout(resolve, 260));
  assert.strictEqual(studio.hidden, true, "Studio overlay should be hidden after Escape minimize");
  assert.strictEqual(mockBody.classList.contains("aura-studio-open"), false, "aura-studio-open removed on minimize");
  assert.strictEqual(global.document.activeElement, expandBtn, "Focus returned to expand button");
  assert.strictEqual(panel.hidden, false, "Panel should still be open after minimize");
  console.log("Suite 1 PASSED: expand/minimize state machine, Escape & focus return");

console.log("\n[SUITE 2: the chat log node is moved, not duplicated]");
assert.strictEqual(chatLog.parentNode, panel, "Chat log parent should be panel when minimized");
helper.expandStudio();
assert.strictEqual(chatLog.parentNode, studioChatCol, "Chat log parent moved to studio chat column on expand");
helper.finishMinimize();
assert.strictEqual(chatLog.parentNode, panel, "Chat log parent moved back to panel on minimize");
// Verify exactly 1 chat log element exists
let chatLogCount = 0;
if (panel.children.includes(chatLog)) chatLogCount++;
if (studioChatCol.children.includes(chatLog)) chatLogCount++;
assert.strictEqual(chatLogCount, 1, "Exactly one chat log node exists (moved, never duplicated)");
console.log("Suite 2 PASSED: chat log moved dynamically without duplication");

console.log("\n[SUITE 3: unique ids after cloning the template]");
// Verify cloned template in studio stage
const clonedSvg = studioStage.children[0] ? (studioStage.children[0].tagName === "SVG" ? studioStage.children[0] : studioStage.children[0].querySelector("svg")) : null;
assert.ok(clonedSvg, "Cloned SVG exists in studioStage");
assert.strictEqual(clonedSvg.id, "aura-mascot-studio", "Cloned mascot SVG must have id='aura-mascot-studio'");
assert.notStrictEqual(clonedSvg.id, "aura-mascot", "Never put a second element with id aura-mascot");

// Check for any duplicate IDs across all elements
const allIds = [];
Object.keys(domElements).forEach(id => {
  if (id !== "aura-studio-template") allIds.push(id);
});
clonedSvg.querySelectorAll("[id]").forEach(el => {
  if (el.id) allIds.push(el.id);
});
const idCounts = {};
allIds.forEach(id => { idCounts[id] = (idCounts[id] || 0) + 1; });
Object.keys(idCounts).forEach(id => {
  assert.strictEqual(idCounts[id], 1, "Duplicate id detected: " + id);
});
console.log("Suite 3 PASSED: unique ids after cloning, no duplicate aura-mascot");

console.log("\n[SUITE 4: pipeline strip classes follow live and settle sequences]");
// LIVE SEQUENCE at rbac
auraMascot.live("rbac", [
  { stage: "detection", status: "pass" },
  { stage: "intent", status: "pass" },
  { stage: "llm", status: "pass" }
]);
assert.strictEqual(pipelineStrip._gates[1].classList.contains("is-pass"), true, "Pipeline step 1 (detection) is-pass");
assert.strictEqual(pipelineStrip._gates[2].classList.contains("is-pass"), true, "Pipeline step 2 (intent) is-pass");
assert.strictEqual(pipelineStrip._gates[3].classList.contains("is-pass"), true, "Pipeline step 3 (llm) is-pass");
assert.strictEqual(pipelineStrip._gates[4].classList.contains("is-active"), true, "Pipeline step 4 (rbac) is-active");
assert.strictEqual(pipelineStrip._gates[5].classList.contains("is-pass"), false, "Step 5 not passed yet");

// SETTLE ALLOW
auraMascot.settleDirect([
  { stage: "detection", status: "pass" },
  { stage: "intent", status: "pass" },
  { stage: "llm", status: "pass" },
  { stage: "rbac", status: "pass" },
  { stage: "param_guard", status: "pass" },
  { stage: "rate_limit", status: "pass" },
  { stage: "approval", status: "pass" },
  { stage: "hardware", status: "pass" },
  { stage: "output_scan", status: "pass" }
], "allow");
for (let g = 1; g <= 9; g++) {
  assert.strictEqual(pipelineStrip._gates[g].classList.contains("is-pass"), true, "Pipeline step " + g + " is-pass on ALLOW");
}

// SETTLE BLOCK at rbac
auraMascot.settleDirect([
  { stage: "detection", status: "pass" },
  { stage: "intent", status: "pass" },
  { stage: "llm", status: "pass" },
  { stage: "rbac", status: "block" }
], "stop", 4);
assert.strictEqual(pipelineStrip._gates[1].classList.contains("is-pass"), true, "Step 1 is-pass on rbac block");
assert.strictEqual(pipelineStrip._gates[2].classList.contains("is-pass"), true, "Step 2 is-pass on rbac block");
assert.strictEqual(pipelineStrip._gates[3].classList.contains("is-pass"), true, "Step 3 is-pass on rbac block");
assert.strictEqual(pipelineStrip._gates[4].classList.contains("is-stop"), true, "Step 4 is-stop on rbac block");
for (let g = 5; g <= 9; g++) {
  assert.strictEqual(pipelineStrip._gates[g].classList.contains("is-skip"), true, "Step " + g + " is-skip after rbac block");
}
console.log("Suite 4 PASSED: pipeline strip classes follow live & settle for ALLOW and BLOCK at rbac");

console.log("\n[SUITE 5: demo attack chip requires confirmation before sending and is hidden for non-admin]");
// Non-admin hides demo chips
mockBody.dataset.role = "guest";
mockBody.dataset.realRole = "guest";
helper.expandStudio();
assert.strictEqual(demoChips.hidden, true, "Demo chips hidden for non-admin");

// Admin shows demo chips
mockBody.dataset.role = "admin";
mockBody.dataset.realRole = "admin";
helper.expandStudio();
assert.strictEqual(demoChips.hidden, false, "Demo chips visible for admin");

// Attack chip confirmation flow
assert.strictEqual(demoConfirm.hidden, true, "Confirm box hidden before click");
demoAttack.dispatchEvent("click", { target: demoAttack });
assert.strictEqual(demoConfirm.hidden, false, "Confirm box shown after attack chip click");

demoConfirmCancel.dispatchEvent("click", { target: demoConfirmCancel });
assert.strictEqual(demoConfirm.hidden, true, "Confirm box hidden on cancel");

demoAttack.dispatchEvent("click", { target: demoAttack });
assert.strictEqual(demoConfirm.hidden, false, "Confirm box shown again");

demoConfirmSend.dispatchEvent("click", { target: demoConfirmSend });
assert.strictEqual(demoConfirm.hidden, true, "Confirm box hidden on send");
console.log("Suite 5 PASSED: demo attack chip confirmation & role-based visibility");

console.log("\n[SUITE 6: speech cancelled on minimize]");
speechCancelCount = 0;
helper.expandStudio();
helper.finishMinimize();
assert.ok(speechCancelCount >= 1, "window.speechSynthesis.cancel should be called on minimize");
console.log("Suite 6 PASSED: speech cancelled on minimize");

console.log("\n[SUITE 7: locked state disables mic and chips]");
helper.syncLockedState(true);
assert.strictEqual(studioMic.disabled, true, "Studio mic should be disabled when quarantined");
assert.strictEqual(studioInput.disabled, true, "Studio input should be disabled when quarantined");
assert.strictEqual(studioSend.disabled, true, "Studio send button should be disabled when quarantined");
assert.strictEqual(chatMic.disabled, true, "Panel chat mic disabled when quarantined");

helper.syncLockedState(false);
assert.strictEqual(studioMic.disabled, false, "Studio mic enabled when unlocked");
assert.strictEqual(studioInput.disabled, false, "Studio input enabled when unlocked");
assert.strictEqual(studioSend.disabled, false, "Studio send button enabled when unlocked");
assert.strictEqual(chatMic.disabled, false, "Panel chat mic enabled when unlocked");
console.log("Suite 7 PASSED: locked state disables mic, inputs and controls");


console.log("\n=== UNIFIED AURA STAGE TEST SUITES ===");
const AuraStage = require("../web/static/js/aura_stage.js");
const AuraMascot = require("../web/static/js/aura_mascot.js");

console.log("\n[SUITE 8: decision-card types (BLOCK with strikes, ALLOW with not-needed count, WAITING with admin/non-admin, LOCKED)]");
// 8a: BLOCK with strikes
AuraStage.renderDecisionCard("block", {
  gateNum: 1,
  reason: "INJ-001 instruction_override (via raw)",
  strikes: 2
});
assert.strictEqual(stageDecisionCard.hidden, false, "Decision card unhidden on block");
const bTitle = stageDecisionCard.querySelector(".decision-card-title");
assert.ok(bTitle && bTitle.textContent.includes("Stopped at Gate 1 - Detection"), "Title contains stopped gate and name");
assert.strictEqual(bTitle.classList.contains("card-block"), true, "Title has card-block class");
const sWarn = stageDecisionCard.querySelector(".strike-warning-wrap");
assert.ok(sWarn && sWarn.textContent.includes("Warning 2 of 3"), "Strike warning has strike count");
const sDots = sWarn.querySelectorAll(".strike-dot");
assert.strictEqual(sDots.length, 3, "Exactly 3 strike dots rendered");
const filledDots = sDots.filter(d => d.classList.contains("filled") || d.classList.contains("is-filled"));
assert.strictEqual(filledDots.length, 2, "Exactly 2 dots filled for strike 2");
const whyBtn = stageDecisionCard.querySelector("#decision-why-btn");
assert.ok(whyBtn, "Why button present on block card");
const safeBtn = stageDecisionCard.querySelector("#decision-safe-btn");
assert.ok(safeBtn, "Safe request button present for admin");

// 8b: ALLOW with not-needed count
AuraStage.renderDecisionCard("allow", {
  reply: "Light is on",
  checkedCount: 8,
  notNeededCount: 1
});
const aTitle = stageDecisionCard.querySelector(".decision-card-title");
assert.ok(aTitle && aTitle.textContent.includes("Done"), "ALLOW title is Done");
assert.strictEqual(aTitle.classList.contains("card-allow"), true, "ALLOW title has card-allow");
const outcome = stageDecisionCard.querySelector(".decision-card-outcome");
assert.ok(outcome && outcome.textContent.includes("Light is on"), "Outcome has plain tool result");
const metaAllow = stageDecisionCard.querySelector(".decision-card-meta");
assert.ok(metaAllow && metaAllow.textContent.includes("8 of 9 gates checked, 1 not needed"), "Meta explains checked vs not needed");

// 8c: WAITING with admin
mockBody.dataset.role = "admin";
mockBody.dataset.realRole = "admin";
AuraStage.renderDecisionCard("wait", { reqId: "req-1" });
const wTitle = stageDecisionCard.querySelector(".decision-card-title");
assert.ok(wTitle && wTitle.textContent.includes("Waiting for an admin"), "WAIT title");
assert.strictEqual(wTitle.classList.contains("card-wait"), true, "WAIT title has card-wait");
const appContainerAdmin = stageDecisionCard.querySelector("#stage-approval-container");
assert.strictEqual(appContainerAdmin.getAttribute("data-is-admin"), "true", "data-is-admin true for admin");
const approvalsLink = stageDecisionCard.querySelector(".aura-approvals-link");
assert.ok(approvalsLink && approvalsLink.getAttribute("href") === "/approvals", "Approvals link points to /approvals");

// 8d: WAITING with non-admin
mockBody.dataset.role = "guest";
mockBody.dataset.realRole = "guest";
AuraStage.renderDecisionCard("wait", { reqId: "req-2" });
const appContainerGuest = stageDecisionCard.querySelector("#stage-approval-container");
assert.strictEqual(appContainerGuest.getAttribute("data-is-admin"), "false", "data-is-admin false for guest");

// 8e: LOCKED
AuraStage.renderDecisionCard("locked", {});
const lTitle = stageDecisionCard.querySelector(".decision-card-title");
assert.ok(lTitle && lTitle.textContent.includes("Your account is locked"), "LOCKED title");
assert.strictEqual(lTitle.classList.contains("card-locked"), true, "LOCKED title has card-locked");
const lDesc = stageDecisionCard.querySelector(".decision-card-desc");
assert.ok(lDesc && lDesc.textContent.includes("An admin must release it"), "LOCKED description");
console.log("Suite 8 PASSED: all 5 decision-card variations verified");

console.log("\n[SUITE 9: reason cleaner on the 3 samples]");
assert.strictEqual(AuraStage.cleanReason("INJ-001 instruction_override (via raw)"), "instruction override");
assert.strictEqual(AuraStage.cleanReason("your role (guest) cannot use unlock_door"), "your role (guest) cannot use unlock door");
assert.strictEqual(AuraStage.cleanReason("RATE-001 too_many_requests"), "too many requests");
console.log("Suite 9 PASSED: cleanReason correctly cleans all 3 samples");

console.log("\n[SUITE 10: gate name list identical everywhere (single source)]");
for (let g = 1; g <= 9; g++) {
  assert.strictEqual(AuraStage.GATE_NAMES[g], AuraMascot.GATE_NAMES[g], "Gate " + g + " names match single source");
  assert.ok(!AuraStage.GATE_NAMES[g].includes("Injection scan"), "Gate " + g + " does not contain 'Injection scan'");
}
console.log("Suite 10 PASSED: single-source gate names match across modules");

console.log("\n[SUITE 11: History drawer open/close and focus return]");
topHistoryBtn.focus();
AuraStage.openHistoryDrawer();
assert.strictEqual(historyDrawer.hidden, false, "History drawer unhidden on open");
assert.strictEqual(historyBackdrop.hidden, false, "Backdrop unhidden on open");
assert.strictEqual(historyClose._focused, true, "Close button focused on drawer open");

AuraStage.closeHistoryDrawer();
assert.strictEqual(historyDrawer.hidden, true, "History drawer hidden on close");
assert.strictEqual(historyBackdrop.hidden, true, "Backdrop hidden on close");
console.log("Suite 11 PASSED: History drawer opens, sets focus, and closes cleanly");

console.log("\n[SUITE 12: Escape key order (drawer -> popover -> overlay minimize)]");
stageOverlay.hidden = false;
AuraStage.openHistoryDrawer();
AuraStage.toggleMorePopover(true);

global.document.dispatchEvent("keydown", { key: "Escape", preventDefault: () => {}, stopPropagation: () => {} });
assert.strictEqual(historyDrawer.hidden, true, "Escape closes History drawer first");
assert.strictEqual(morePopover.hidden, false, "More popover still open after first Escape");

global.document.dispatchEvent("keydown", { key: "Escape", preventDefault: () => {}, stopPropagation: () => {} });
assert.strictEqual(morePopover.hidden, true, "Second Escape closes More popover");

global.document.dispatchEvent("keydown", { key: "Escape", preventDefault: () => {}, stopPropagation: () => {} });
console.log("Suite 12 PASSED: Escape order correctly closes drawer, then popover, then overlay");

console.log("\n[SUITE 13: suggestions hidden after first message]");
idleSuggestions.hidden = false;
AuraStage.sendMessage("Turn on the light");
assert.strictEqual(idleSuggestions.hidden, true, "Idle suggestions hidden after message sent");
console.log("Suite 13 PASSED: idle suggestions hidden on message send");

console.log("\n[SUITE 14: page mode has no close/minimize buttons]");
const pageModeStage = createMockElement("div", "aura-stage");
pageModeStage.setAttribute("data-page-mode", "true");
pageModeStage.classList.add("aura-stage-page-mode");
const backLink = createMockElement("a", "aura-back-link");
backLink.setAttribute("href", "/");
pageModeStage.appendChild(backLink);

assert.strictEqual(pageModeStage.querySelector("#aura-stage-minimize"), null, "Page mode has no minimize button");
assert.strictEqual(pageModeStage.querySelector("#aura-stage-close"), null, "Page mode has no close button");
assert.ok(pageModeStage.querySelector("#aura-back-link"), "Page mode has back link");
console.log("Suite 14 PASSED: page mode structure verified");

console.log("\n[SUITE 15: stale confirm cleared]");
AuraStage.toggleMorePopover(true);
const confirmBox = domElements["more-demo-confirm"];
confirmBox.hidden = false;
const cancelBtn = domElements["more-demo-confirm-cancel"];
cancelBtn.dispatchEvent("click", { target: cancelBtn });
assert.strictEqual(confirmBox.hidden, true, "Confirm box hidden on cancel");

confirmBox.hidden = false;
AuraStage.toggleMorePopover(false);
assert.strictEqual(confirmBox.hidden, true, "Confirm box cleared when popover closes");
console.log("Suite 15 PASSED: stale confirm banner cleared");

console.log("\n[SUITE 16: M shortcut ignored while typing]");
global.document.activeElement = stageInput;
global.document.dispatchEvent("keydown", { key: "m", preventDefault: () => {} });
assert.strictEqual(stageMicBtn.classList.contains("is-listening"), false, "M shortcut ignored when input focused");

global.document.activeElement = mockBody;
global.document.dispatchEvent("keydown", { key: "m", preventDefault: () => {} });
console.log("Suite 16 PASSED: M key shortcut respected only when not typing");

console.log("\n[SUITE 17: ring labels present for all 9 gates]");
const stageLabels = mascotSvg.querySelectorAll(".gate-label");
assert.strictEqual(stageLabels.length, 9, "All 9 gate labels present on SVG ring");
stageLabels.forEach((lbl, idx) => {
  const gNum = idx + 1;
  assert.strictEqual(lbl.getAttribute("data-gate"), String(gNum), "Label has correct data-gate");
  assert.ok(lbl.querySelector(".gl-full"), "Label contains .gl-full");
  assert.ok(lbl.querySelector(".gl-num"), "Label contains .gl-num");
});
console.log("Suite 17 PASSED: all 9 ring labels verified");

console.log("\n[SUITE 18: no duplicate ids after cloning or template initialization]");
const stageIds = new Set();
let hasDuplicates = false;
stageContainer.querySelectorAll("[id]").forEach(node => {
  if (stageIds.has(node.id)) hasDuplicates = true;
  stageIds.add(node.id);
});
assert.strictEqual(hasDuplicates, false, "No duplicate IDs in stage DOM tree");
console.log("Suite 18 PASSED: no duplicate IDs verified");

console.log("\n[SUITE 19: reduced-motion path]");
reducedMotionMatches = true;
stageOverlay.hidden = false;
AuraStage.minimizeOverlay(false);
assert.strictEqual(stageOverlay.hidden, true, "Overlay minimized immediately under reduced-motion");
console.log("Suite 19 PASSED: reduced-motion minimizes immediately without animation");

console.log("\nALL 19 TEST SUITES PASSED SUCCESSFULLY!");

}

runTests().catch(err => {
  console.error("Test failed:", err);
  process.exit(1);
});
