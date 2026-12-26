# Plan: fix the confirmed defects of version 0.1

**Status:** Approved on 2026-12-26. Release 0.2 is merged. Release 0.3 is in review.
**Scope:** the 28 cases in `tests/known_defects.rs`. No new kind of secret.

## Why two releases

The defects pull in opposite directions. Some fixes hide more text, and some hide less. A fix that hides less can make a real secret visible, so the two kinds need different checks.

| Release | Content | Cases | Condition to pass |
|---|---|---|---|
| 0.2 | secrets that stay visible or partly visible, broken quotes | 22 | everything that 0.1 hides stays hidden, except the quotes around a value |
| 0.3 | harmless text that is replaced | 6 | each text that is no longer hidden belongs to a named class, and none of the known secrets becomes visible |

The condition for 0.2 is checked by a program: on every test text, the hidden bytes of 0.1 are a subset of those of 0.2, plus quotes.

## Release 0.2

| Step | Change | Cases |
|---|---|---|
| 1. Rules | Slack and GitLab rules take the whole token. The word boundary becomes ASCII, so a token after a Cyrillic letter is found. This also removes the known slowness on Cyrillic text. | 4 |
| 2. Entropy gate | An `sk-` or `xai-` key passes if any 20-character part of it is random enough. Added characters cannot lower the result. | 2 |
| 3. Keyword pass | It reports every keyword in a line. A short value no longer ends the search. A value may start with a digit if it is not only digits. | 6 |
| 4. Quoted values | One function reads a quoted value for all passes. It knows escaped quotes and JSON inside JSON, and leaves both quotes in place. | 3 |
| 5. Unquoted values | `,` `;` `)` and quotes end a value only before a space, the end of the line, another closing sign or the next `name=`. The value of the generic rule also continues over `.` and `!`. | 7 |

Step 5 has a cost: in `f(password=abcdefgh,other)` the word `other` is hidden too. This is the safe direction. On the gcm history, 37 findings of version 0.1 stop at `,` `;` or `)` with more text directly after it.

## Release 0.3

| Class | Change | What can become visible |
|---|---|---|
| Numbers | only digits is not a random value. After `password` or `secret` it stays hidden, after `token` and key names it does not. | a numeric token |
| Links | each part of a link is judged alone, so a webhook link with a random part stays hidden | a link whose parts are all short |
| Code names | a value of only letters is not a random value | about 6 of 100 random 16-character values of letters and digits have no digit |
| Calls | `name.method(` and `name::method(` after a keyword are code | an unquoted password of exactly that form |
| `sk-` names | an `sk-` key needs a digit | none known |

## Comparison on real diffs

Baseline for version 0.1 on the 353 commits of the gcm history (no gcm policy applied):

| | Findings |
|---|---|
| Entropy pass | 3,248 |
| Keyword pass | 365 |
| Rules | 49 |
| Assignments with a sensitive name | 27 |
| Of the 3,634 merged ranges: look like code | 1,567 |
| Of the 3,634 merged ranges: lose the opening quote only | 64 |
| Lines with two or more keywords, where step 3 can add findings | 543 |

For each release, a local program compares the old and the new version on the history of gcm and other local repositories. It counts new, longer, shorter and lost findings by class. Every lost finding is read, and up to 50 of each other class. Only counts go into a public text.

gcm moves its pinned commit only after this comparison and an approval. `tests/secret_scan_compat.rs` in gcm then gets new reference values in the same PR.

## Order and stop points

1. Release 0.2 on a branch: each fix turns its cases into regression tests.
2. Comparison for 0.2. **Stop:** the owner decides whether gcm takes it.
3. Release 0.3 in the same way. **Stop:** the same decision.
4. Then 3a is done, and other production consumers are possible.

New token formats, hint words in other languages and personal data are not part of this plan.
