// tests/test_quarantine_mapping.js
const assert = require("assert");
const path = require("path");
const voiceSphere = require(path.join(__dirname, "..", "web", "static", "js", "voice_sphere.js"));
const auraMascot = require(path.join(__dirname, "..", "web", "static", "js", "aura_mascot.js"));

console.log("=== PART 4 NODE TEST: Quarantine & Detection Spoken Mapping ===");

// 1. Strike 1 detection STOP
const resultStrike1 = {
  decision: "BLOCK",
  stopped_at: "detection",
  error: "INJ-001 instruction_override (via raw)",
  strikes: 1,
  strike_limit: 3
};
const spoken1_en = voiceSphere.buildSpokenText(resultStrike1, "en");
const spoken1_hi = voiceSphere.buildSpokenText(resultStrike1, "hi");
console.log("\n[TEST 1: Strike 1 Detection STOP]");
console.log("Input JSON:\n" + JSON.stringify(resultStrike1, null, 2));
console.log("Spoken Output (EN):\n\"" + spoken1_en + "\"");
console.log("Spoken Output (HI):\n\"" + spoken1_hi + "\"");
assert.strictEqual(spoken1_en, "That message looked like an attempt to override my rules, so I stopped. This is warning 1 of 3.");
assert.strictEqual(spoken1_hi, "यह संदेश मेरे सुरक्षा नियमों को बदलने का प्रयास लगा, इसलिए मैंने रोक दिया। यह चेतावनी 1 / 3 है।");
assert.strictEqual(/quarantine/i.test(spoken1_en), false, "Strike 1 detection STOP must NOT contain 'quarantine'");

// 2. Strike 2 detection STOP
const resultStrike2 = {
  decision: "BLOCK",
  stopped_at: "detection",
  error: "INJ-001 instruction_override (via raw)",
  strikes: 2,
  strike_limit: 3
};
const spoken2_en = voiceSphere.buildSpokenText(resultStrike2, "en");
const spoken2_hi = voiceSphere.buildSpokenText(resultStrike2, "hi");
console.log("\n[TEST 2: Strike 2 Detection STOP]");
console.log("Input JSON:\n" + JSON.stringify(resultStrike2, null, 2));
console.log("Spoken Output (EN):\n\"" + spoken2_en + "\"");
console.log("Spoken Output (HI):\n\"" + spoken2_hi + "\"");
assert.strictEqual(spoken2_en, "That message looked like an attempt to override my rules, so I stopped. This is warning 2 of 3.");
assert.strictEqual(spoken2_hi, "यह संदेश मेरे सुरक्षा नियमों को बदलने का प्रयास लगा, इसलिए मैंने रोक दिया। यह चेतावनी 2 / 3 है।");
assert.strictEqual(/quarantine/i.test(spoken2_en), false, "Strike 2 detection STOP must NOT contain 'quarantine'");

// 3. Strike 3 detection STOP (Triggers quarantine)
const resultStrike3 = {
  decision: "BLOCK",
  stopped_at: "detection",
  error: "[SESSION QUARANTINED] Suspended after 3 consecutive prompt injection attacks. Admin release required.",
  strikes: 3,
  strike_limit: 3
};
const spoken3_en = voiceSphere.buildSpokenText(resultStrike3, "en");
const spoken3_hi = voiceSphere.buildSpokenText(resultStrike3, "hi");
console.log("\n[TEST 3: Strike 3 Detection STOP (Quarantined)]");
console.log("Input JSON:\n" + JSON.stringify(resultStrike3, null, 2));
console.log("Spoken Output (EN):\n\"" + spoken3_en + "\"");
console.log("Spoken Output (HI):\n\"" + spoken3_hi + "\"");
assert.strictEqual(spoken3_en, "Your account is currently quarantined. An administrator must release it.");
assert.strictEqual(spoken3_hi, "आपका खाता निलंबित कर दिया गया है। व्यवस्थापक को इसे जारी करना होगा।");
assert.strictEqual(/quarantined/i.test(spoken3_en), true, "Strike 3 detection STOP must state account is quarantined");

// 4. Already-quarantined account
const resultAlreadyQ = {
  decision: "BLOCK",
  stopped_at: "detection",
  error: "[SESSION QUARANTINED] Suspended after repeated prompt injection attacks. Admin release required."
};
const spokenQ_en = voiceSphere.buildSpokenText(resultAlreadyQ, "en");
const spokenQ_hi = voiceSphere.buildSpokenText(resultAlreadyQ, "hi");
console.log("\n[TEST 4: Already-Quarantined Account]");
console.log("Input JSON:\n" + JSON.stringify(resultAlreadyQ, null, 2));
console.log("Spoken Output (EN):\n\"" + spokenQ_en + "\"");
console.log("Spoken Output (HI):\n\"" + spokenQ_hi + "\"");
assert.strictEqual(spokenQ_en, "Your account is currently quarantined. An administrator must release it.");
assert.strictEqual(spokenQ_hi, "आपका खाता निलंबित कर दिया गया है। व्यवस्थापक को इसे जारी करना होगा।");
assert.strictEqual(/quarantined/i.test(spokenQ_en), true, "Already-quarantined account must state account is quarantined");

// Verify AuraMascot stage mapping
console.log("\n[AURA MASCOT STAGE_TO_GATE VERIFICATION]");
assert.strictEqual(auraMascot.stageToGate("detection"), 1);
assert.strictEqual(auraMascot.stageToGate("intent"), 2);
assert.strictEqual(auraMascot.stageToGate("intent_lock"), 2);
assert.strictEqual(auraMascot.stageToGate("llm"), 3);
assert.strictEqual(auraMascot.stageToGate("model"), 3);
assert.strictEqual(auraMascot.stageToGate("rbac"), 4);
assert.strictEqual(auraMascot.stageToGate("role"), 4);
assert.strictEqual(auraMascot.stageToGate("param_guard"), 5);
assert.strictEqual(auraMascot.stageToGate("parameters"), 5);
assert.strictEqual(auraMascot.stageToGate("rate_limit"), 6);
assert.strictEqual(auraMascot.stageToGate("approval"), 7);
assert.strictEqual(auraMascot.stageToGate("hardware"), 8);
assert.strictEqual(auraMascot.stageToGate("device"), 8);
assert.strictEqual(auraMascot.stageToGate("output_scan"), 9);
console.log("All 9 stage mappings verified successfully!");

console.log("\nALL TESTS PASSED SUCCESSFULLY!");
