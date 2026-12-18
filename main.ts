// Fastest Log Secret Redactor: Mask PII & Keys (make.fun entry).
// Reads the one /input/<id>.in file (MAKEFUN_INPUT_DIR overrides),
// writes /output/<id>.out, replacing in the brief's exact order:
//   (1) /(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g            -> [KEY]
//   (2) /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g -> [EMAIL]
//   (3) /\b(?:\d{4}[- ]?){3}\d{4}\b/g                -> [CARD]
// Every other byte is left as it was.
//
// Speed: the text is held as latin1, so one char is one input byte.
// Every character the three patterns name is ASCII and \b / \d are
// ASCII classes, so matches on the byte string are exactly the
// matches on the decoded UTF-8 text, while decode/encode of the
// multi-byte characters is skipped entirely.
//
// Pass (2) is the expensive one as a regex (its local/domain classes
// backtrack over ordinary log words), so it is done by an
// '@'-anchored scan that reproduces the regex's leftmost,
// non-overlapping matches exactly: for each '@', the local part is
// the maximal [A-Za-z0-9._%+-] run ending before it, and the domain
// is settled by the rightmost '.' in the maximal [A-Za-z0-9.-] run
// after it that still has two letters after it (the greedy domain
// class giving back characters), the match ending after the maximal
// letter run there. A failed '@' can start no match, and a match's
// local part never crosses an '@', so scanning '@'s left to right
// finds the same matches in the same order. Each character is
// visited a bounded number of times. Passes (1) and (3) are the
// brief's regexes unchanged.
import { readdirSync, readFileSync, writeFileSync } from 'node:fs';

const inDir = process.env.MAKEFUN_INPUT_DIR || '/input';
const outDir = process.env.MAKEFUN_OUTPUT_DIR || '/output';
const name = readdirSync(inDir)[0];
let s = readFileSync(inDir + '/' + name, 'latin1');

// (1) API keys.
s = s.replace(/(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g, '[KEY]');

// (2) Emails, '@'-anchored (see header). Class tables by byte value.
const LOCAL = new Uint8Array(256);
const DOMAIN = new Uint8Array(256);
const LETTER = new Uint8Array(256);
for (let c = 0; c < 256; c++) {
  const alpha = (c >= 65 && c <= 90) || (c >= 97 && c <= 122);
  const digit = c >= 48 && c <= 57;
  if (alpha || digit || c === 46 || c === 95 || c === 37 || c === 43 || c === 45)
    LOCAL[c] = 1; // A-Za-z0-9 . _ % + -
  if (alpha || digit || c === 46 || c === 45) DOMAIN[c] = 1; // A-Za-z0-9 . -
  if (alpha) LETTER[c] = 1;
}
{
  const n = s.length;
  let pos = 0; // search for '@' from here
  let last = 0; // output is settled up to here
  let parts = null;
  for (;;) {
    const at = s.indexOf('@', pos);
    if (at < 0) break;
    let start = at;
    while (start > pos && LOCAL[s.charCodeAt(start - 1)]) start--;
    let end = -1;
    if (start < at) {
      let domEnd = at + 1;
      while (domEnd < n && DOMAIN[s.charCodeAt(domEnd)]) domEnd++;
      // Rightmost '.' with at least one domain char before it and
      // at least two letters after it.
      for (let i = domEnd - 3; i >= at + 2; i--) {
        if (s.charCodeAt(i) === 46 && LETTER[s.charCodeAt(i + 1)] &&
            LETTER[s.charCodeAt(i + 2)]) {
          end = i + 3;
          while (end < n && LETTER[s.charCodeAt(end)]) end++;
          break;
        }
      }
    }
    if (end < 0) {
      pos = at + 1;
      continue;
    }
    if (parts === null) parts = [];
    parts.push(s.slice(last, start), '[EMAIL]');
    last = end;
    pos = end;
  }
  if (parts !== null) {
    parts.push(s.slice(last));
    s = parts.join('');
  }
}

// (3) 16-digit card sequences.
s = s.replace(/\b(?:\d{4}[- ]?){3}\d{4}\b/g, '[CARD]');

const outName = name.endsWith('.in') ? name.slice(0, -3) + '.out' : name + '.out';
writeFileSync(outDir + '/' + outName, s, 'latin1');
