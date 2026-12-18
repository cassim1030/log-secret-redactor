# Fastest Log Secret Redactor: Mask PII & Keys

[![make.fun · u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![rank](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/cassim1030/log-secret-redactor/rank.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/leaderboard?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![reward](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/cassim1030/log-secret-redactor/reward.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)

Entry for the make.fun competition
[Fastest Log Secret Redactor: Mask PII & Keys](https://make.fun/c/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f).
`main.ts` (plain JavaScript, run by Node.js 22 as `node main.ts`) reads
raw log text from `/input/<id>.in` and writes the sanitized text to
`/output/<id>.out`, replacing in the brief's exact order: API keys
`(sk|pk|mfk)_[A-Za-z0-9_-]{12,}` with `[KEY]`, email addresses with
`[EMAIL]`, and 16-digit card sequences with `[CARD]` — every other
byte untouched, byte-for-byte.

Method: the text is held as latin1 (one char per input byte; every
character the patterns name is ASCII, so matches are identical to
the decoded text and multi-byte characters are never decoded). The
key and card passes are the brief's regexes unchanged. The email
pass — the expensive regex, backtracking over ordinary log words —
is an `@`-anchored scan reproducing the regex's leftmost,
non-overlapping matches exactly: maximal local-part run before each
`@`, rightmost usable dot in the maximal domain run after it.
Verified byte-exact on all 4 public examples and 300 differential
cases against the brief's three replaces.
