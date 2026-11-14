// tests/test_aura_live.js
const assert = require("assert");
const path = require("path");

console.log("=== PART 1 NODE TEST: Aura Mascot Live Progress & Direct Settle ===");

// 1. Set up lightweight DOM environment before requiring aura_mascot.js
function createClassList() {
  const classes = new Set();
  return {
    add: function(...args) { args.forEach(c => classes.add(c)); },
    remove: function(...args) { args.forEach(c => classes.delete(c)); },
    contains: function(c) { return classes.has(c); },
    has: function(c) { return classes.has(c); },
    toString: function() { return Array.from(classes).join(" "); }
  };
}

const caption = { textContent: "" };
const gates = {};
for (let i = 1; i <= 9; i++) {
  gates[i] = {
    classList: createClassList(),
    title: { textContent: "" }
  };
}

const mascot = {
  classList: createClassList(),
  querySelector: function(sel) {
    const m = sel.match(/\.gate\.g(\d)/);
    if (m) return gates[parseInt(m[1], 10)];
    return null;
  },
  querySelectorAll: function(sel) {
    if (sel === ".gate-group") {
      const arr = [];
      for (let i = 1; i <= 9; i++) {
        arr.push({
          getAttribute: () => String(i),
          addEventListener: () => {},
          querySelector: (sub) => sub === "title" ? gates[i].title : null
        });
      }
      return arr;
    }
    return [];
  }
};

global.document = {
  getElementById: function(id) {
    if (id === "aura-mascot") return mascot;
    if (id === "voice-ring-caption") return caption;
    return null;
  },
  addEventListener: function() {},
  readyState: "complete"
};

global.window = {
  matchMedia: function() { return { matches: false }; }
};

// 2. Load REAL functions from aura_mascot.js
const auraMascot = require(path.join(__dirname, "..", "web", "static", "js", "aura_mascot.js"));

// Test Sequence 1: in_progress active_stage "llm" with detection+intent passed, then complete ALLOW
console.log("\n[TEST SEQUENCE 1: in_progress 'llm' -> complete ALLOW]");

const pollSteps1 = [
  { stage: "detection", status: "pass" },
  { stage: "intent", status: "pass" }
];

auraMascot.live("llm", pollSteps1);

console.log("Active gate (LLM):", caption.textContent);
assert.strictEqual(caption.textContent, "Gate 3 - Model: the local AI is thinking (the first request can take over a minute)");
assert.strictEqual(gates[1].classList.contains("is-pass"), true, "Gate 1 should be is-pass");
assert.strictEqual(gates[2].classList.contains("is-pass"), true, "Gate 2 should be is-pass");
assert.strictEqual(gates[3].classList.contains("is-active"), true, "Gate 3 should be is-active");
assert.strictEqual(gates[4].classList.contains("is-pass") || gates[4].classList.contains("is-active"), false, "Gate 4 should be dim");
assert.strictEqual(gates[5].classList.contains("is-pass") || gates[5].classList.contains("is-active"), false, "Gate 5 should be dim");
assert.strictEqual(gates[6].classList.contains("is-pass") || gates[6].classList.contains("is-active"), false, "Gate 6 should be dim");
assert.strictEqual(gates[7].classList.contains("is-pass") || gates[7].classList.contains("is-active"), false, "Gate 7 should be dim");
assert.strictEqual(gates[8].classList.contains("is-pass") || gates[8].classList.contains("is-active"), false, "Gate 8 should be dim");
assert.strictEqual(gates[9].classList.contains("is-pass") || gates[9].classList.contains("is-active"), false, "Gate 9 should be dim");
console.log("Sequence 1 live step: OK");

// Complete ALLOW step:
const finalSteps1 = [
  { stage: "detection", status: "pass" },
  { stage: "intent", status: "pass" },
  { stage: "llm", status: "pass" },
  { stage: "rbac", status: "pass" },
  { stage: "param_guard", status: "pass" },
  { stage: "rate_limit", status: "pass" },
  { stage: "approval", status: "skip" },
  { stage: "hardware", status: "pass" },
  { stage: "output_scan", status: "pass" }
];

auraMascot.settleDirect(finalSteps1, "allow");

assert.strictEqual(mascot.classList.contains("is-allow"), true, "Mascot should have is-allow");
assert.strictEqual(caption.textContent, "All 9 gates passed");
assert.strictEqual(gates[1].classList.contains("is-pass"), true, "Gate 1 is-pass");
assert.strictEqual(gates[2].classList.contains("is-pass"), true, "Gate 2 is-pass");
assert.strictEqual(gates[3].classList.contains("is-pass"), true, "Gate 3 is-pass");
assert.strictEqual(gates[4].classList.contains("is-pass"), true, "Gate 4 is-pass");
assert.strictEqual(gates[5].classList.contains("is-pass"), true, "Gate 5 is-pass");
assert.strictEqual(gates[6].classList.contains("is-pass"), true, "Gate 6 is-pass");
assert.strictEqual(gates[7].classList.contains("is-skip"), true, "Gate 7 (skipped approval) is-skip");
assert.strictEqual(gates[8].classList.contains("is-pass"), true, "Gate 8 is-pass");
assert.strictEqual(gates[9].classList.contains("is-pass"), true, "Gate 9 is-pass");

assert.strictEqual(auraMascot.lastOutcomes[1], "passed");
assert.strictEqual(auraMascot.lastOutcomes[7], "not needed for this request");
assert.strictEqual(auraMascot.lastOutcomes[9], "passed");
console.log("Sequence 1 complete ALLOW step: OK");

// Test Sequence 2: in_progress active_stage "rbac" -> complete BLOCK at rbac
console.log("\n[TEST SEQUENCE 2: in_progress 'rbac' -> complete BLOCK at rbac]");

const pollSteps2 = [
  { stage: "detection", status: "pass" },
  { stage: "intent", status: "pass" },
  { stage: "llm", status: "pass" }
];

auraMascot.live("rbac", pollSteps2);

assert.strictEqual(caption.textContent, "Gate 4 - Role check: working...");
assert.strictEqual(gates[1].classList.contains("is-pass"), true, "Gate 1 is-pass");
assert.strictEqual(gates[2].classList.contains("is-pass"), true, "Gate 2 is-pass");
assert.strictEqual(gates[3].classList.contains("is-pass"), true, "Gate 3 is-pass");
assert.strictEqual(gates[4].classList.contains("is-active"), true, "Gate 4 is-active");
assert.strictEqual(gates[5].classList.contains("is-pass") || gates[5].classList.contains("is-active"), false, "Gate 5 dim");
console.log("Sequence 2 live step: OK");

// Complete BLOCK step at rbac:
const finalSteps2 = [
  { stage: "detection", status: "pass" },
  { stage: "intent", status: "pass" },
  { stage: "llm", status: "pass" },
  { stage: "rbac", status: "block", reason: "permission denied" },
  { stage: "param_guard", status: "skip" },
  { stage: "rate_limit", status: "skip" },
  { stage: "approval", status: "skip" },
  { stage: "hardware", status: "skip" },
  { stage: "output_scan", status: "skip" }
];

auraMascot.settleDirect(finalSteps2, "stop", 4);

assert.strictEqual(mascot.classList.contains("is-block"), true, "Mascot should have is-block");
assert.strictEqual(caption.textContent, "Gate 4 - Role check: stopped here");
assert.strictEqual(gates[1].classList.contains("is-pass"), true, "Gate 1 is-pass");
assert.strictEqual(gates[2].classList.contains("is-pass"), true, "Gate 2 is-pass");
assert.strictEqual(gates[3].classList.contains("is-pass"), true, "Gate 3 is-pass");
assert.strictEqual(gates[4].classList.contains("is-stop"), true, "Gate 4 is-stop");
assert.strictEqual(gates[5].classList.contains("is-skip"), true, "Gate 5 is-skip");
assert.strictEqual(gates[6].classList.contains("is-skip"), true, "Gate 6 is-skip");
assert.strictEqual(gates[7].classList.contains("is-skip"), true, "Gate 7 is-skip");
assert.strictEqual(gates[8].classList.contains("is-skip"), true, "Gate 8 is-skip");
assert.strictEqual(gates[9].classList.contains("is-skip"), true, "Gate 9 is-skip");

assert.strictEqual(auraMascot.lastOutcomes[1], "passed");
assert.strictEqual(auraMascot.lastOutcomes[4], "stopped here");
assert.strictEqual(auraMascot.lastOutcomes[5], "not reached (an earlier gate stopped the request)");
assert.strictEqual(auraMascot.lastOutcomes[9], "not reached (an earlier gate stopped the request)");
console.log("Sequence 2 complete BLOCK step: OK");

console.log("\nALL AURA LIVE TESTS PASSED SUCCESSFULLY!");

