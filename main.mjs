// Fastest Log Secret Redactor: Mask PII & Keys (make.fun entry).
//
// Contract
// --------
// Input : the single /input/<id>.in log (MAKEFUN_INPUT_DIR overrides).
// Output: /output/<id>.out (MAKEFUN_OUTPUT_DIR overrides) with secrets
//         masked and every other byte preserved exactly.
// Masks : API keys -> [KEY], emails -> [EMAIL], cards -> [CARD].
//
// Order matters. The three replacements run sequentially in the brief's
// order, each pass reading the previous pass's output, exactly like three
// String.replace calls in a row:
//   1. keys   /(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g                 -> [KEY]
//   2. emails /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g -> [EMAIL]
//   3. cards  /\b(?:\d{4}[- ]?){3}\d{4}\b/g                      -> [CARD]
// A single combined pass would be wrong here: a key inside an email, or a
// card directly after an email, must be seen by the later pass in its
// already-masked surroundings.
//
// Why this is fast
// ----------------
// - Bytes, not text. The file is handled as a latin1 string so each byte
//   maps 1:1 to a char code. Every character the patterns name is ASCII
//   and every non-ASCII byte is a non-word, non-matching char, so on
//   valid UTF-8 the result is byte-identical to working on decoded text,
//   without paying for UTF-8 decode/encode or two-byte strings.
// - Keys and cards use regex replace (the card groups are unrolled,
//   which matches the same language as the grouped form).
// - Emails use a hand scanner anchored on '@' instead of the regex: the
//   regex backtracks badly on long local-part runs with no '@', while
//   the scanner expands left/right from each '@' in linear time and
//   reproduces the regex's leftmost, greedy match exactly (rightmost
//   dot whose tail has at least two letters, letters run maximal).
// - Cheap guards skip a pass entirely when its trigger text is absent,
//   so sparse logs pay almost nothing for passes that cannot match.

import { readFileSync, writeFileSync, readdirSync } from 'node:fs';

const KEY_RE = /(?:sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g;
const CARD_RE = /\b\d{4}[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}\b/g;
const DIGIT4 = /\d{4}/;

// Character classes for the email scanner, indexed by latin1 char code.
const T_L = new Uint8Array(256); // email local part: A-Za-z0-9._%+-
const T_D = new Uint8Array(256); // email domain: A-Za-z0-9.-
const T_LETTER = new Uint8Array(256); // A-Za-z
for (let c = 0; c < 256; c++) {
  const digit = c >= 48 && c <= 57;
  const letter = (c >= 65 && c <= 90) || (c >= 97 && c <= 122);
  T_LETTER[c] = letter ? 1 : 0;
  T_L[c] = digit || letter || c === 46 || c === 95 || c === 37 || c === 43 || c === 45 ? 1 : 0;
  T_D[c] = digit || letter || c === 46 || c === 45 ? 1 : 0;
}

// Email pass with exact regex semantics: leftmost match; the local part is
// the maximal local-char run ending at '@'; the domain is the maximal
// domain-char run after '@', cut at the rightmost dot that is followed by
// at least two letters (the letters run maximal). Scanning resumes right
// after each match, and after a failed '@' it resumes right after that '@'.
function emailPass(s) {
  const n = s.length;
  let a = s.indexOf('@');
  if (a < 0) return s;
  let parts = null;
  let last = 0;
  let pos = 0;
  while (a >= 0) {
    // Local part: walk left from '@' over local chars (never before pos,
    // so a previous match can never be re-entered).
    let ls = a;
    while (ls > pos && T_L[s.charCodeAt(ls - 1)]) ls--;
    let end = -1;
    if (ls < a) {
      // Domain: take the maximal domain-char run, then find the
      // rightmost usable dot inside it.
      const ds = a + 1;
      let de = ds;
      while (de < n && T_D[s.charCodeAt(de)]) de++;
      let k = s.lastIndexOf('.', de - 1);
      while (k >= ds + 1) {
        let le = k + 1;
        while (le < n && T_LETTER[s.charCodeAt(le)]) le++;
        if (le - (k + 1) >= 2) {
          end = le;
          break;
        }
        k = s.lastIndexOf('.', k - 1);
      }
    }
    if (end >= 0) {
      // Match [ls, end): emit the gap before it, then the mask, and
      // resume scanning after the match (regex /g behaviour).
      if (parts === null) parts = [];
      parts.push(s.slice(last, ls), '[EMAIL]');
      last = end;
      pos = end;
    } else {
      // No match at this '@': resume right after it so a later '@'
      // in the same run still gets its chance.
      pos = a + 1;
    }
    a = s.indexOf('@', pos);
  }
  if (parts === null) return s;
  parts.push(s.slice(last));
  return parts.join('');
}

const inDir = process.env.MAKEFUN_INPUT_DIR || '/input';
const outDir = process.env.MAKEFUN_OUTPUT_DIR || '/output';
const names = readdirSync(inDir);
const name = names.find((x) => x.endsWith('.in')) || names[0];
const id = name.endsWith('.in') ? name.slice(0, -3) : name;

let s = readFileSync(inDir + '/' + name, 'latin1');
if (s.includes('k_')) s = s.replace(KEY_RE, '[KEY]');
if (s.includes('@')) s = emailPass(s);
if (DIGIT4.test(s)) s = s.replace(CARD_RE, '[CARD]');
writeFileSync(outDir + '/' + id + '.out', s, 'latin1');
