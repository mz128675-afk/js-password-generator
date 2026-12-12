"use strict";
/* Logic tests for the Password Generator. Run: node test_password.js */
const {
  LOWER, UPPER, DIGITS, SYMBOLS, AMBIGUOUS,
  buildCharset, secureRandomInt, generatePassword, passwordEntropy,
  strengthLabel, strengthPercent, analysePassword, validateOptions,
  addRecent
} = require("./script.js");

let passed = 0, failed = 0;
function check(name, actual, expected) {
  const a = JSON.stringify(actual), e = JSON.stringify(expected);
  if (a === e) { passed++; }
  else { failed++; console.log("FAIL: " + name + " — expected " + e + ", got " + a); }
}
function checkTrue(name, cond) { check(name, !!cond, true); }

/* Seeded random source so generation tests are repeatable */
function seeded(seed) {
  let s = seed >>> 0;
  return function (max) {
    s = (s * 1664525 + 1013904223) >>> 0;
    return s % max;
  };
}

const ALL = { lower: true, upper: true, digits: true, symbols: true, excludeAmbiguous: false };

/* Character sets — same sizes as the Python version (#18) */
check("lowercase size", LOWER.length, 26);
check("uppercase size", UPPER.length, 26);
check("digits size", DIGITS.length, 10);
check("symbols size", SYMBOLS.length, 26);
check("all sets charset size", buildCharset(ALL).charset.length, 88);
check("all sets count", buildCharset(ALL).sets.length, 4);
check("lower only charset", buildCharset({ lower: true }).charset, LOWER);
check("no sets charset empty", buildCharset({}).charset, "");
check("no sets count", buildCharset({}).sets.length, 0);
check("exclude ambiguous removes l1IO0",
  buildCharset({ ...ALL, excludeAmbiguous: true }).charset.split("")
    .some((ch) => AMBIGUOUS.includes(ch)), false);
check("exclude ambiguous charset size",
  buildCharset({ ...ALL, excludeAmbiguous: true }).charset.length, 83);

/* Generation: length, charset membership, guaranteed sets */
for (const len of [4, 8, 16, 32, 64]) {
  const pw = generatePassword(len, ALL, seeded(len * 7 + 1));
  check("length " + len + " honoured", pw.length, len);
}
let guaranteed = true, inCharset = true;
const charset = buildCharset(ALL).charset;
for (let i = 0; i < 200; i++) {
  const pw = generatePassword(16, ALL, seeded(i + 1));
  if (!pw.split("").some((c) => LOWER.includes(c)) ||
      !pw.split("").some((c) => UPPER.includes(c)) ||
      !pw.split("").some((c) => DIGITS.includes(c)) ||
      !pw.split("").some((c) => SYMBOLS.includes(c))) guaranteed = false;
  if (!pw.split("").every((c) => charset.includes(c))) inCharset = false;
}
checkTrue("every password has all 4 sets (200 runs)", guaranteed);
checkTrue("every character from charset (200 runs)", inCharset);

let noAmbiguous = true;
for (let i = 0; i < 200; i++) {
  const pw = generatePassword(20, { ...ALL, excludeAmbiguous: true }, seeded(i + 500));
  if (pw.split("").some((c) => AMBIGUOUS.includes(c))) noAmbiguous = false;
}
checkTrue("exclude ambiguous honoured (200 runs)", noAmbiguous);

const digitsOnly = generatePassword(12, { digits: true }, seeded(42));
checkTrue("digits only", digitsOnly.split("").every((c) => DIGITS.includes(c)));

/* Generation errors */
for (const [name, fn] of [
  ["length 3 rejected", () => generatePassword(3, ALL, seeded(1))],
  ["length 65 rejected", () => generatePassword(65, ALL, seeded(1))],
  ["length 16.5 rejected", () => generatePassword(16.5, ALL, seeded(1))],
  ["no sets rejected", () => generatePassword(16, {}, seeded(1))],
  ["secureRandomInt(0) rejected", () => secureRandomInt(0)],
  ["secureRandomInt(-5) rejected", () => secureRandomInt(-5)]
]) {
  let threw = false;
  try { fn(); } catch (e) { threw = true; }
  checkTrue(name, threw);
}

/* Secure random range (real crypto source) */
let inRange = true;
for (let i = 0; i < 500; i++) {
  const v = secureRandomInt(88);
  if (!Number.isInteger(v) || v < 0 || v >= 88) inRange = false;
}
checkTrue("secureRandomInt stays in range (500 draws)", inRange);
check("secureRandomInt(1) is always 0", secureRandomInt(1), 0);

/* Uniqueness with the real secure source */
const seen = new Set();
for (let i = 0; i < 50; i++) seen.add(generatePassword(16, ALL));
check("50 secure passwords all unique", seen.size, 50);

/* Entropy — same numbers as the Python guide */
check("16 chars, 88 charset", passwordEntropy(16, 88), 103.4);
check("12 lowercase only", passwordEntropy(12, 26), 56.4);
check("12 letters+digits", passwordEntropy(12, 62), 71.5);
check("12 letters+digits+symbols", passwordEntropy(12, 88), 77.5);
check("entropy zero length", passwordEntropy(0, 88), 0);
check("entropy charset 1", passwordEntropy(16, 1), 0);

/* Strength label boundaries */
check("27.9 Very Weak", strengthLabel(27.9), "Very Weak");
check("28 Weak", strengthLabel(28), "Weak");
check("35.9 Weak", strengthLabel(35.9), "Weak");
check("36 Fair", strengthLabel(36), "Fair");
check("59.9 Fair", strengthLabel(59.9), "Fair");
check("60 Good", strengthLabel(60), "Good");
check("79.9 Good", strengthLabel(79.9), "Good");
check("80 Strong", strengthLabel(80), "Strong");
check("99.9 Strong", strengthLabel(99.9), "Strong");
check("100 Very Strong", strengthLabel(100), "Very Strong");
check("103.4 Very Strong", strengthLabel(103.4), "Very Strong");

/* Meter percent */
check("percent 0", strengthPercent(0), 0);
check("percent negative", strengthPercent(-10), 0);
check("percent 56.4", strengthPercent(56.4), 56);
check("percent capped at 100", strengthPercent(103.4), 100);

/* Checker */
const weak = analysePassword("abc123");
check("abc123 length", weak.length, 6);
check("abc123 charset", weak.charsetSize, 36);
check("abc123 entropy", weak.entropy, 31);
check("abc123 label", weak.label, "Weak");
checkTrue("abc123 tips mention length", weak.tips.some((t) => t.includes("at least 8")));
checkTrue("abc123 tips mention UPPERCASE", weak.tips.some((t) => t.includes("UPPERCASE")));
checkTrue("abc123 tips mention symbols", weak.tips.some((t) => t.includes("symbols")));

const strong = analysePassword("Xk9#mQ2$vL8pZw4!");
check("strong length", strong.length, 16);
check("strong charset", strong.charsetSize, 88);
check("strong entropy", strong.entropy, 103.4);
check("strong label", strong.label, "Very Strong");
check("strong classes", strong.classes.length, 4);
checkTrue("strong tip is keep-secret", strong.tips[0].includes("keep it secret"));

const empty = analysePassword("");
check("empty length", empty.length, 0);
check("empty entropy", empty.entropy, 0);
check("empty label", empty.label, "Very Weak");

const repeated = analysePassword("aaaaaaaaaaaa");
checkTrue("repeated chars tip", repeated.tips.some((t) => t.includes("repeated")));

/* Validation */
check("default options valid", validateOptions(16, ALL).valid, true);
check("length 4 valid", validateOptions(4, ALL).valid, true);
check("length 64 valid", validateOptions(64, ALL).valid, true);
check("length 3 invalid", validateOptions(3, ALL).valid, false);
check("length 65 invalid", validateOptions(65, ALL).valid, false);
check("length empty invalid", validateOptions("", ALL).valid, false);
check("length text invalid", validateOptions("abc", ALL).valid, false);
check("length decimal invalid", validateOptions(16.5, ALL).valid, false);
check("no sets invalid", validateOptions(16, {}).valid, false);
checkTrue("no sets error message",
  validateOptions(16, {}).setsError.includes("at least one"));
checkTrue("length error message",
  validateOptions(3, ALL).lengthError.includes("between 4 and 64"));

/* Recent list: newest first, deduped, capped, input untouched */
check("recent adds newest first", addRecent(["a", "b"], "c"), ["c", "a", "b"]);
check("recent dedupes", addRecent(["a", "b"], "b"), ["b", "a"]);
const many = Array.from({ length: 10 }, (_, i) => "pw" + i);
check("recent capped at 10", addRecent(many, "new").length, 10);
check("recent cap drops oldest", addRecent(many, "new")[9], "pw8");
const original = ["x"];
addRecent(original, "y");
check("recent does not mutate input", original, ["x"]);

console.log("\n" + passed + "/" + (passed + failed) + " checks passed");
if (failed > 0) process.exit(1);
