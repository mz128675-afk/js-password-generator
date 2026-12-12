# Password Generator


**Live demo:** https://mz128675-afk.github.io/js-password-generator/
A strong password generator that runs entirely in your browser — plus a
checker that tells you how strong a password you already use really is.
Built with **HTML, CSS and vanilla JavaScript** (no frameworks, no build step).
Browser version of my Python Password Generator (Project #18), with the same
logic and the same strength scale.

![Tech](https://img.shields.io/badge/HTML-CSS-JavaScript-blue)

## Features

- **Secure randomness** — passwords are made with
  `crypto.getRandomValues()` (the operating system's secure random source),
  never `Math.random()`, which is predictable. Rejection sampling avoids
  modulo bias, so every character is equally likely
- **Length 4–64** — slider and number input kept in sync, 16 by default;
  a fresh password is generated as soon as the page opens and whenever
  you change an option
- **Character sets** — lowercase `a-z`, UPPERCASE `A-Z`, digits `0-9` and
  symbols `! @ # $ …` (88 characters with all four on)
- **Guaranteed mix** — every password contains at least one character from
  each set you chose, then gets shuffled so they are not always at the front
- **Exclude confusing characters** — optionally drop `l 1 I O 0`, the
  characters that are easy to misread when copying by hand
- **Strength meter** — entropy in bits (`length × log2(charset size)`) with a
  colour bar and label: Very Weak / Weak / Fair / Good / Strong / Very Strong.
  The default 16-character, all-sets password is **103.4 bits — Very Strong**
- **Copy button** — one click to the clipboard (with a fallback for older
  browsers), plus Show/Hide to mask the password on screen
- **Recent this session** — the last 10 generated passwords, each with its
  own Copy button. Kept **in memory only, never in localStorage** — passwords
  should not sit in browser storage, so the list disappears on refresh
- **Password checker** — type any password and see its length, character
  classes, entropy, strength label and improvement tips. Checked on the page
  only — never sent or saved
- **"What makes a password strong?" guide** — entropy explained with examples
- **Validation** — out-of-range length or no character set chosen shows an
  inline error and disables Generate/Copy instead of guessing
- **Responsive** layout, keyboard-friendly controls,
  `prefers-reduced-motion` respected

## Example

The page opens with a ready-made password so you can see it working
immediately: 16 characters, all four sets on, 88-character set,
103.4 bits of entropy — **Very Strong**. Press **↻ Generate new password**
for another, or drag the length slider and watch the strength change live.

Checking `abc123` in the checker gives: 6 characters, lowercase + digits,
31.0 bits — **Weak**, with tips to make it longer and add UPPERCASE
letters and symbols.

## How to run

Open `index.html` in any browser — that's it. Or serve the folder:

```bash
python3 -m http.server 8000
# then visit http://localhost:8000
```

## Tests

The pure logic (charset building, generation guarantees, entropy,
strength labels, checker, validation, recent list) is covered by
`test_password.js` — 83 checks, including 200-run guarantee checks
(every generated password really contains all chosen sets) and
50-password uniqueness with the real secure source:

```bash
node test_password.js
```

## Tech used

- HTML5 (semantic layout, labelled controls)
- CSS3 (custom properties, grid, responsive, reduced-motion support)
- JavaScript (ES6, `crypto.getRandomValues`, Clipboard API with fallback)
- No frameworks, no build step, no storage of passwords

---

Built by **Mirza Zubair** · Project #26 in the daily GitHub portfolio series
