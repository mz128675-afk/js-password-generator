"use strict";
/* Password Generator — Mirza Zubair, Project #26
   Browser version of the Python Password Generator (Project #18).

   Why crypto.getRandomValues() and not Math.random()?
     Math.random() is made for games and simulations — its output can
     be predicted. crypto.getRandomValues() uses the operating
     system's secure random source, which is what passwords need.

   Every generated password is GUARANTEED to contain at least one
   character from every character set you chose — a password is never
   "all letters" just because the random draw was unlucky.

   Strength is measured in bits of entropy:
     entropy = length x log2(size of character set)
   More bits = harder to guess. 80+ bits is strong, 100+ very strong.

   Generated passwords are NEVER saved to localStorage — the recent
   list below lives in memory only and disappears on refresh. */

const MIN_LENGTH = 4;
const MAX_LENGTH = 64;
const DEFAULT_LENGTH = 16;
const MAX_RECENT = 10;

const LOWER = "abcdefghijklmnopqrstuvwxyz";        // 26
const UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";        // 26
const DIGITS = "0123456789";                       // 10
const SYMBOLS = "!@#$%^&*()-_=+[]{};:,.<>?/";      // 26 symbols
const AMBIGUOUS = "l1IO0";                         // easy to misread

/* ------------------------------------------------------------------ */
/* Pure logic — these functions do the real work and are covered by   */
/* test_password.js                                                    */
/* ------------------------------------------------------------------ */

function buildCharset(options) {
  /* Return { charset, sets }: the full character set plus each chosen
     set separately, so generatePassword() can guarantee at least one
     character from every set. */
  const opts = options || {};
  let sets = [];
  if (opts.lower) sets.push(LOWER);
  if (opts.upper) sets.push(UPPER);
  if (opts.digits) sets.push(DIGITS);
  if (opts.symbols) sets.push(SYMBOLS);
  if (opts.excludeAmbiguous) {
    sets = sets.map(function (s) {
      return s.split("").filter(function (ch) {
        return AMBIGUOUS.indexOf(ch) === -1;
      }).join("");
    });
  }
  return { charset: sets.join(""), sets: sets };
}

function secureRandomInt(max) {
  /* A random whole number from 0 to max-1 from the secure source.
     Rejection sampling avoids modulo bias: values in the incomplete
     final block are thrown away and redrawn. */
  if (!Number.isInteger(max) || max <= 0) {
    throw new Error("max must be a positive whole number");
  }
  const limit = Math.floor(4294967296 / max) * max; // 2^32
  const buf = new Uint32Array(1);
  let value;
  do {
    crypto.getRandomValues(buf);
    value = buf[0];
  } while (value >= limit);
  return value % max;
}

function generatePassword(length, options, randInt) {
  /* Generate one password of `length` characters.
     Guarantees at least one character from every chosen set, then
     shuffles so the guaranteed characters are not always at the front.
     `randInt` is injectable so tests can use a seeded source. */
  const random = randInt || secureRandomInt;
  if (!Number.isInteger(length) || length < MIN_LENGTH || length > MAX_LENGTH) {
    throw new Error("length must be " + MIN_LENGTH + "-" + MAX_LENGTH);
  }
  const built = buildCharset(options);
  if (built.sets.length === 0) {
    throw new Error("choose at least one character set");
  }
  if (length < built.sets.length) {
    throw new Error("length " + length + " is too short for " +
      built.sets.length + " chosen sets — need at least " +
      built.sets.length + " characters");
  }
  // One guaranteed character from each chosen set ...
  const chars = built.sets.map(function (s) { return s[random(s.length)]; });
  // ... then fill the rest from the whole charset ...
  while (chars.length < length) {
    chars.push(built.charset[random(built.charset.length)]);
  }
  // ... and shuffle (Fisher-Yates), spreading the guaranteed characters out.
  for (let i = chars.length - 1; i > 0; i--) {
    const j = random(i + 1);
    const tmp = chars[i]; chars[i] = chars[j]; chars[j] = tmp;
  }
  return chars.join("");
}

function passwordEntropy(length, charsetSize) {
  /* Bits of entropy: length x log2(charset size), rounded to 1 decimal. */
  if (length <= 0 || charsetSize <= 1) return 0;
  return Math.round(length * Math.log2(charsetSize) * 10) / 10;
}

function strengthLabel(entropy) {
  if (entropy < 28) return "Very Weak";
  if (entropy < 36) return "Weak";
  if (entropy < 60) return "Fair";
  if (entropy < 80) return "Good";
  if (entropy < 100) return "Strong";
  return "Very Strong";
}

function strengthPercent(entropy) {
  /* Meter fill: full at 100 bits and above. */
  if (entropy <= 0) return 0;
  return Math.min(100, Math.round(entropy));
}

function analysePassword(password) {
  /* Analyse a password the user typed in: length, which character
     classes it uses, the charset size an attacker must try, entropy,
     strength label and improvement tips. Never saved anywhere. */
  const pw = String(password || "");
  const classes = [];
  let charsetSize = 0;
  const has = function (test) { return pw.split("").some(test); };
  if (has(function (ch) { return ch >= "a" && ch <= "z"; })) {
    classes.push("lowercase letters"); charsetSize += 26;
  }
  if (has(function (ch) { return ch >= "A" && ch <= "Z"; })) {
    classes.push("UPPERCASE letters"); charsetSize += 26;
  }
  if (has(function (ch) { return ch >= "0" && ch <= "9"; })) {
    classes.push("digits"); charsetSize += 10;
  }
  if (has(function (ch) { return SYMBOLS.indexOf(ch) !== -1; })) {
    classes.push("symbols"); charsetSize += SYMBOLS.length;
  }
  const other = pw.split("").filter(function (ch) {
    return !/[A-Za-z0-9]/.test(ch) && SYMBOLS.indexOf(ch) === -1;
  });
  if (other.length > 0) {
    classes.push("other characters");
    charsetSize += new Set(other).size || 1;
  }
  const entropy = passwordEntropy(pw.length, charsetSize);
  const tips = [];
  if (pw.length < 8) {
    tips.push("Make it at least 8 characters long — 12 or more is much better.");
  }
  if (classes.indexOf("lowercase letters") === -1) tips.push("Add some lowercase letters (a-z).");
  if (classes.indexOf("UPPERCASE letters") === -1) tips.push("Add some UPPERCASE letters (A-Z).");
  if (classes.indexOf("digits") === -1) tips.push("Add some digits (0-9).");
  if (classes.indexOf("symbols") === -1) tips.push("Add some symbols (! @ # $ ...).");
  if (pw.length > 0 && new Set(pw).size < pw.length / 2) {
    tips.push("Too many repeated characters — use more variety.");
  }
  if (tips.length === 0) {
    tips.push("Good password — keep it secret and don't reuse it on other sites.");
  }
  return {
    length: pw.length,
    classes: classes,
    charsetSize: charsetSize,
    entropy: entropy,
    label: strengthLabel(entropy),
    tips: tips
  };
}

function validateOptions(length, options) {
  /* Validate the form values. Returns { valid, lengthError, setsError }. */
  let lengthError = "";
  let setsError = "";
  if (length === "" || length === null || length === undefined ||
      Number.isNaN(Number(length))) {
    lengthError = "Enter a length between " + MIN_LENGTH + " and " + MAX_LENGTH + ".";
  } else if (!Number.isInteger(Number(length))) {
    lengthError = "Length must be a whole number.";
  } else if (Number(length) < MIN_LENGTH || Number(length) > MAX_LENGTH) {
    lengthError = "Length must be between " + MIN_LENGTH + " and " + MAX_LENGTH + " characters.";
  }
  const built = buildCharset(options);
  if (built.sets.length === 0) {
    setsError = "Choose at least one character set.";
  } else if (!lengthError && Number(length) < built.sets.length) {
    lengthError = "Length " + length + " is too short for " + built.sets.length +
      " chosen sets — need at least " + built.sets.length + " characters.";
  }
  return {
    valid: !lengthError && !setsError,
    lengthError: lengthError,
    setsError: setsError
  };
}

function addRecent(list, password) {
  /* Newest first, no duplicates, capped — in memory only, never saved. */
  const next = [password].concat((list || []).filter(function (p) {
    return p !== password;
  }));
  return next.slice(0, MAX_RECENT);
}

/* ------------------------------------------------------------------ */
/* Page wiring (browser only)                                          */
/* ------------------------------------------------------------------ */

if (typeof document !== "undefined") {
  const $ = function (id) { return document.getElementById(id); };
  const lengthRange = $("lengthRange"), lengthInput = $("lengthInput");
  const optLower = $("optLower"), optUpper = $("optUpper");
  const optDigits = $("optDigits"), optSymbols = $("optSymbols");
  const optAmbiguous = $("optAmbiguous");
  const passwordOut = $("passwordOut"), generateBtn = $("generateBtn");
  const copyBtn = $("copyBtn"), toggleShowBtn = $("toggleShowBtn");
  const strengthBadge = $("strengthBadge"), strengthFill = $("strengthFill");
  const entropyOut = $("entropyOut"), charsetOut = $("charsetOut");
  const lengthOut = $("lengthOut"), lengthError = $("lengthError");
  const setsError = $("setsError"), statusMsg = $("statusMsg");
  const recentList = $("recentList"), recentEmpty = $("recentEmpty");
  const clearRecentBtn = $("clearRecentBtn");
  const checkInput = $("checkInput"), checkToggleBtn = $("checkToggleBtn");
  const checkResult = $("checkResult");

  let currentPassword = "";
  let recent = []; // memory only — deliberately never localStorage

  function readOptions() {
    return {
      lower: optLower.checked,
      upper: optUpper.checked,
      digits: optDigits.checked,
      symbols: optSymbols.checked,
      excludeAmbiguous: optAmbiguous.checked
    };
  }

  function setStatus(msg) { statusMsg.textContent = msg; }

  function renderRecent() {
    recentList.innerHTML = "";
    recentEmpty.hidden = recent.length > 0;
    clearRecentBtn.hidden = recent.length === 0;
    recent.forEach(function (pw) {
      const li = document.createElement("li");
      const code = document.createElement("code");
      code.textContent = pw;
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "btn btn-small";
      btn.textContent = "Copy";
      btn.setAttribute("aria-label", "Copy password " + pw);
      btn.addEventListener("click", function () { copyText(pw); });
      li.appendChild(code);
      li.appendChild(btn);
      recentList.appendChild(li);
    });
  }

  function generate() {
    const options = readOptions();
    const check = validateOptions(lengthInput.value, options);
    lengthError.textContent = check.lengthError;
    setsError.textContent = check.setsError;
    lengthInput.classList.toggle("is-invalid", !!check.lengthError);
    generateBtn.disabled = !check.valid;
    copyBtn.disabled = !check.valid;
    if (!check.valid) {
      currentPassword = "";
      passwordOut.value = "";
      strengthBadge.textContent = "—";
      strengthBadge.className = "badge";
      strengthFill.style.width = "0%";
      strengthFill.className = "strength-fill";
      entropyOut.textContent = "—";
      charsetOut.textContent = "—";
      lengthOut.textContent = "—";
      return;
    }
    const length = Number(lengthInput.value);
    currentPassword = generatePassword(length, options);
    passwordOut.value = currentPassword;
    const charsetSize = buildCharset(options).charset.length;
    const entropy = passwordEntropy(length, charsetSize);
    const label = strengthLabel(entropy);
    strengthBadge.textContent = label;
    strengthBadge.className = "badge strength-" + label.toLowerCase().replace(" ", "-");
    strengthFill.style.width = strengthPercent(entropy) + "%";
    strengthFill.className = "strength-fill strength-" + label.toLowerCase().replace(" ", "-");
    entropyOut.textContent = entropy.toFixed(1) + " bits";
    charsetOut.textContent = charsetSize + " characters";
    lengthOut.textContent = length + " characters";
    recent = addRecent(recent, currentPassword);
    renderRecent();
  }

  function copyText(text) {
    function done() { setStatus("Copied to clipboard — paste it somewhere safe."); }
    function fallback() {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      try {
        document.execCommand("copy");
        done();
      } catch (e) {
        setStatus("Copy failed — select the password and copy it manually.");
      }
      document.body.removeChild(ta);
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done, fallback);
    } else {
      fallback();
    }
  }

  function renderCheck() {
    const pw = checkInput.value;
    if (!pw) {
      checkResult.innerHTML =
        "<p class=\"hint mb-0\">Type a password above and its strength " +
        "appears here. It is checked on this page only — never sent or saved.</p>";
      return;
    }
    const r = analysePassword(pw);
    const cls = "strength-" + r.label.toLowerCase().replace(" ", "-");
    checkResult.innerHTML = "";
    const head = document.createElement("p");
    head.className = "check-head";
    const badge = document.createElement("span");
    badge.className = "badge " + cls;
    badge.textContent = r.label;
    head.appendChild(badge);
    head.appendChild(document.createTextNode(
      " " + r.entropy.toFixed(1) + " bits of entropy"));
    const meter = document.createElement("div");
    meter.className = "strength-meter";
    const fill = document.createElement("div");
    fill.className = "strength-fill " + cls;
    fill.style.width = strengthPercent(r.entropy) + "%";
    meter.appendChild(fill);
    const detail = document.createElement("p");
    detail.className = "hint";
    detail.textContent = "Length: " + r.length + " characters · Uses: " +
      (r.classes.length ? r.classes.join(", ") : "nothing") +
      " · Character set an attacker must try: " + r.charsetSize + " characters";
    const tipsTitle = document.createElement("p");
    tipsTitle.className = "tips-title";
    tipsTitle.textContent = "Tips:";
    const ul = document.createElement("ul");
    ul.className = "tips-list";
    r.tips.forEach(function (tip) {
      const li = document.createElement("li");
      li.textContent = tip;
      ul.appendChild(li);
    });
    checkResult.appendChild(head);
    checkResult.appendChild(meter);
    checkResult.appendChild(detail);
    checkResult.appendChild(tipsTitle);
    checkResult.appendChild(ul);
  }

  lengthRange.addEventListener("input", function () {
    lengthInput.value = lengthRange.value;
    setStatus("");
    generate();
  });
  lengthInput.addEventListener("input", function () {
    const v = Number(lengthInput.value);
    if (Number.isInteger(v) && v >= MIN_LENGTH && v <= MAX_LENGTH) {
      lengthRange.value = v;
    }
    setStatus("");
    generate();
  });
  [optLower, optUpper, optDigits, optSymbols, optAmbiguous].forEach(function (el) {
    el.addEventListener("change", function () { setStatus(""); generate(); });
  });
  generateBtn.addEventListener("click", function () { setStatus(""); generate(); });
  copyBtn.addEventListener("click", function () {
    if (currentPassword) copyText(currentPassword);
  });
  toggleShowBtn.addEventListener("click", function () {
    const showing = passwordOut.type === "text";
    passwordOut.type = showing ? "password" : "text";
    toggleShowBtn.textContent = showing ? "Show" : "Hide";
    toggleShowBtn.setAttribute("aria-pressed", String(!showing));
  });
  checkToggleBtn.addEventListener("click", function () {
    const showing = checkInput.type === "text";
    checkInput.type = showing ? "password" : "text";
    checkToggleBtn.textContent = showing ? "Show" : "Hide";
    checkToggleBtn.setAttribute("aria-pressed", String(!showing));
  });
  checkInput.addEventListener("input", renderCheck);
  clearRecentBtn.addEventListener("click", function () {
    recent = [];
    renderRecent();
    setStatus("Recent list cleared.");
  });

  generate();   // a fresh password is ready as soon as the page opens
  renderCheck();
}

if (typeof module !== "undefined" && module.exports) {
  module.exports = {
    MIN_LENGTH, MAX_LENGTH, DEFAULT_LENGTH, MAX_RECENT,
    LOWER, UPPER, DIGITS, SYMBOLS, AMBIGUOUS,
    buildCharset, secureRandomInt, generatePassword, passwordEntropy,
    strengthLabel, strengthPercent, analysePassword, validateOptions,
    addRecent
  };
}
