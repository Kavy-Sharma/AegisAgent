/**
 * tests/test_aura_wording_parity.js
 * Verifies parity between Console wording and Aura humanised wording,
 * ensuring Aura's text contains none of: "Gate", drive path, "Open-Meteo",
 * "Error executing", "Blocked at".
 * Prints Console vs Aura wording side by side.
 */

const assert = require("assert");
const fs = require("fs");
const path = require("path");

const AuraVoice = require("../web/static/js/aura_voice.js");

const fixturesPath = path.join(__dirname, "fixtures", "aura_wording_fixtures.json");
const fixtures = JSON.parse(fs.readFileSync(fixturesPath, "utf-8"));

console.log("=== AURA WORDING PARITY & LEAK TEST ===\n");
console.log(String("ID").padEnd(25) + " | " + String("CONSOLE WORDING").padEnd(45) + " | " + String("AURA WORDING"));
console.log("-".repeat(110));

const FORBIDDEN_PATTERNS = [
  /\bGate\b/i,
  /[A-Za-z]:\\[^"'\s\n\r<>,;]+/,
  /(?:\/(?:home|Users|tmp|var|etc|usr|bin|opt|private))\/[^"'\s\n\r<>,;]+/,
  /\bOpen-Meteo\b/i,
  /\bError executing\b/i,
  /\bBlocked at\b/i
];

fixtures.forEach(fixture => {
  const result = AuraVoice.mapOutcome(fixture.payload, fixture.role);
  const auraText = result.auraText;
  const consoleText = fixture.console_wording;

  // Print side by side
  console.log(
    fixture.id.padEnd(25) + " | " +
    consoleText.slice(0, 43).padEnd(45) + " | " +
    auraText
  );

  // Assertions: no forbidden terms in Aura text
  FORBIDDEN_PATTERNS.forEach(pat => {
    assert.strictEqual(
      pat.test(auraText),
      false,
      `Aura wording for '${fixture.id}' must not match ${pat}, got: "${auraText}"`
    );
  });

  // Verify natural spoken units
  const spoken = result.spokenText;
  assert.strictEqual(
    spoken.includes(" C") && !spoken.includes("degrees Celsius"),
    false,
    `Spoken text for '${fixture.id}' must naturalize units, got: "${spoken}"`
  );
});

console.log("\nALL WORDING PARITY AND LEAK CHECKS PASSED SUCCESSFULLY!");
