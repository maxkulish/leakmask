# Plan: keep names, paths and code visible

**Status:** Proposed on 2026-12-26. No code before the approval.
**Scope:** release 0.4. It hides less text and adds no new kind of secret.

## The problem

Release 0.3 fixed the six known cases of harmless text, but they are rare in real diffs. On 313 commits of gcm, the findings went from 3,718 to 3,676. Most of the rest come from the entropy pass, which replaces a value of 16 or more characters after any ordinary name:

| What 0.3 still replaces | gcm | 7 other repositories |
|---|---|---|
| Entropy pass, all | 3,249 | 13,875 |
| - words joined by signs: names, paths, calls, types | 2,845 | 12,547 |
| - dates with a time | 179 | 163 |
| - other text | 225 | 1,165 |
| After a sensitive name (`token`, `secret`, ...) | 384 | 2,701 |
| Provider rules | 40 | 21 |

Examples of the largest group: `pushed_to_remote`, `docs/plans/release.md`, `fs::write(root.join(`.

## The idea

Entropy looks at the set of characters, and a long name has many different ones. The order tells more. A name has long runs of one kind of character (`Pushed`, `remote`, `2026`), and a random value changes the kind every one or two characters.

## Changes

| Step | Class | Rule | What can become visible |
|---|---|---|---|
| 1 | Words joined by signs | see below | a passphrase of plain words after an ordinary name |
| 2 | Dates | the whole value is an ISO 8601 date, with or without a time | none known |
| 3 | After a sensitive name | a number with `_` between groups of three digits, under the same condition as other numbers; an unquoted path of words with `::` | an unquoted password of exactly that form |

Step 1 is for the entropy pass only. A value is harmless if all of these are true:

1. It has a sign between its words, and none of `=`, `@`, `%`, `+`, `://` or a single `:`. A line number at the end is allowed.
2. The mean length of its runs is 3 or more, and no number has more than 4 digits.
3. Each part of 6 or more characters is a word on its own: letters with a mean run of 3 or more, and digits only at its start or end. A readable prefix therefore cannot cover a random part.
4. At most one part mixes letters and digits, and no long part has 5 consonants in a row.
5. It is not three or more groups of the same length. Generated passwords such as `xxxx-xxxx-xxxx-xxxx` have that form.
6. The name before it does not contain `pass`, `pwd` or `credential`. `DB_PWD=blue.river.stone.lamp` stays hidden.

## Expected result

An estimate from a prototype of steps 1 and 2 on the findings that 0.3 leaves. It does not include condition 6, which lowers the gain.

| | gcm | 7 other repositories |
|---|---|---|
| Entropy findings, 0.3 | 3,249 | 13,875 |
| Entropy findings after steps 1 and 2 | 225 | 1,165 |
| Step 3 removes, at most | 96 | 77 |

The same prototype on 60,000 random values of each form. The number is how many of 100,000 would become visible:

| Random value | Without conditions 3 and 4 | With them |
|---|---|---|
| 24 characters of base64url | 206 | 15 |
| 32 characters of base64url | 188 | 1 |
| 24 characters of base64 | 71 | 10 |
| 16 printable characters | 146 | 76 |
| 16 lowercase letters, digits, `-` and `_` | 9,153 | 978 |
| 24 lowercase letters, digits, `-` and `_` | 8,413 | 88 |
| 16 letters and signs, no digit | 8,180 | 2,238 |
| a prefix and 24 lowercase letters and digits | 24,026 | 10 |
| a service name and 16 lowercase letters and digits | 72,808 | 361 |
| generated passwords in groups (6-6-6 and 4-4-4-4) | 0 | 0 |

Known provider tokens and values after `token`, `secret`, `password` and the key names do not depend on step 1.

The highest remaining risk is a short random value without digits. Release 0.3 already accepts a similar one: a value of only letters.

## Not in this plan

- The other findings after a sensitive name, such as `entry.prompt_tokens`. The name is a strong sign, so a mistake there costs more.
- Hint words in other languages, new token formats and personal data.

## Checks before the merge

1. Every known secret in the tests stays hidden, and each condition of step 1 has a test that fails without it.
2. The table of random values is measured again with the real code. No form is worse than in this plan by more than a tenth.
3. The comparison on real diffs, 0.3 against 0.4: nothing new is hidden, and each text that is no longer hidden belongs to a class of this plan. A second implementation of the classes checks that.
4. Every distinct value that becomes visible and has a digit in a long part, or a word such as `key` or `auth`, is read. Of the others, 500 are read at random.
5. The time stays linear on long lines.

**Stop:** the owner merges, and then decides whether gcm takes 0.4. gcm can go from 0.2 to 0.4 directly.
