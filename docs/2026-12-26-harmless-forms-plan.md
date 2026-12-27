# Plan: keep names, paths and code visible

**Status:** Approved on 2026-12-26. Implemented, see [Results](#results). Conditions 1, 5 and 6 and step 3 became stricter after a security review of the first version, see [Corrections](#corrections-after-the-first-version). Release 0.4 is merged, 0.4.1 corrects [values of only letters](#correction-in-041), 0.4.2 adds a [test of letter pairs](#letter-pairs-in-042), and 0.4.3 finds [split values](#split-values-in-043).
**Scope:** release 0.4. It hides less text and adds no new kind of secret.

## The problem

Release 0.3 fixed the six known cases of harmless text, but they are rare in real diffs. On 313 commits of gcm, the findings went from 3,718 to 3,676. Most of the rest come from the entropy pass, which replaces a value of 16 or more characters after any ordinary name:

| What 0.3 still replaces | gcm | 7 other repositories |
|---|---|---|
| Entropy pass, all | 3,249 | 13,875 |
| - words joined by signs: names, paths, calls, types | 2,831 | 12,243 |
| - dates with a time | 179 | 163 |
| - other text | 239 | 1,469 |
| After a sensitive name (`token`, `secret`, ...) | 387 | 2,728 |
| Provider rules | 40 | 21 |

Examples of the largest group: `pushed_to_remote`, `docs/plans/release.md`, `fs::write(root.join(`.

## The idea

Entropy looks at the set of characters, and a long name has many different ones. The order tells more. A name has long runs of one kind of character (`Pushed`, `remote`, `2026`), and a random value changes the kind every one or two characters.

## Changes

| Step | Class | Rule | What can become visible |
|---|---|---|---|
| 1 | Words joined by signs | see below | a passphrase of plain words after an ordinary name |
| 2 | Dates | in the entropy pass only: the whole value is an ISO 8601 date, with or without a time | none known |
| 3 | After a sensitive name | a number with `_` between groups of three digits, where the same pass already accepts the same number without `_`, but not after `password` or `secret`; an unquoted path of words with `::` | an unquoted password of exactly that form |

Step 1 is for the entropy pass only. A value is harmless if all of these are true:

1. It has a sign between two words, and none of `=`, `@`, `%`, `+`, `://` or a single `:`. A line number at the end is allowed after a path to a file: a `/`, and an extension of 1 to 4 characters.
   - A sign is a character that is not a letter or a digit. A part is the text between signs. A word here is a part with at least one letter.
   - The value must have two such words. A sign only at the start or the end, as in `{sidebarCollapsed}`, is not enough. A line number does not count.
2. The mean length of its runs is 3 or more, and no number has more than 4 digits.
3. Each part of 6 or more characters is a word on its own: letters with a mean run of 3 or more, and digits only at its start or end. A readable prefix therefore cannot cover a random part.
4. At most one part mixes letters and digits, and no long part has 5 consonants in a row.
5. It is not three or more groups of the same length. Groups of 4 or more characters also count with other groups before or after them, as in `app-xxxxxx-xxxxxx-xxxxxx`. Generated passwords such as `xxxx-xxxx-xxxx-xxxx` have that form.
6. The name before it does not contain `pass`, `pwd`, `credential`, `seed`, `mnemonic` or `phrase`. `DB_PWD=blue.river.stone.lamp` stays hidden.

## Expected result

An estimate from before the corrections: the real 0.3 scanner gives the findings, and a prototype of steps 1 and 2 with all six conditions decides which of them stay.

| | gcm | 7 other repositories |
|---|---|---|
| Entropy findings, 0.3 | 3,249 | 13,875 |
| Entropy findings after steps 1 and 2 | 239 | 1,469 |
| Step 3 removes, at most | 96 | 77 |

### Random values that become visible

The input is fixed. `scripts/random-values.py` writes 60,000 lines `SETTING=<value>` for each of 25 forms, and the name of the form is the seed. The script prints the SHA-256 of each file. The SHA-256 of that whole output is `1719416f43683ffd0c2a4fc07c2d159e7da41aa6e91f5ecf6bea88ccc0c41143`.

A value is **newly exposed** if 0.4 shows at least one of its characters that 0.3 hides. The table has raw counts of 60,000 values, not rates. The 0.3 side is the real scanner, and the 0.4 side is the prototype on its findings.

| Form | Characters in the value | Hidden by 0.3, at least in part | Newly exposed |
|---|---|---|---|
| base64url | 16 / 20 / 24 / 32 / 43 | 57,928 / 59,093 / 59,607 / 59,920 / 59,989 | 81 / 35 / 8 / 0 / 0 |
| base64 | 16 / 24 / 32 / 44 | 57,913 / 59,578 / 59,929 / 59,999 | 37 / 6 / 0 / 0 |
| lowercase letters, digits, `-` and `_` | 16 / 20 / 24 / 32 | 59,715 / 59,821 / 59,810 / 59,785 | 547 / 199 / 50 / 3 |
| letters and `-`, `_`, `.`, `!`, no digit | 16 / 20 / 24 / 32 | 41,368 / 46,357 / 49,829 / 54,561 | 1,111 / 760 / 417 / 157 |
| printable ASCII | 16 / 20 / 24 | 35,497 / 36,471 / 36,268 | 22 / 5 / 4 |
| `acme_` and letters and digits | 24 after the prefix | 60,000 | 29 |
| `acme_live_` and lowercase letters and digits | 24 after the prefix | 59,602 | 5 |
| `internal-service_` and lowercase letters and digits | 16 after the prefix | 59,297 | 201 |
| generated password, 6-6-6 | 20 | 59,620 | 0 |
| generated password, 4-4-4-4 | 19 | 55,778 | 0 |

A small count says little about the true rate: 0 of 60,000 only means less than about 5 of 100,000, with 95% confidence. The check before the merge therefore compares counts on the same input and does not use rates.

Known provider tokens and values after `token`, `secret`, `password` and the key names do not depend on step 1.

The highest measured risk is a random value without digits: 1,111 of 60,000 with 16 characters. Release 0.3 already accepts a similar one: a value of only letters.

## Not in this plan

- The other findings after a sensitive name, such as `entry.prompt_tokens`. The name is a strong sign, so a mistake there costs more.
- Hint words in other languages, new token formats and personal data.

## Checks before the merge

1. Every known secret in the tests stays hidden, and each condition of step 1 has a test that fails without it.
2. Newly exposed random values, on the files of `scripts/random-values.py` with the SHA-256 above.
   - One tool runs the real 0.3 scanner (`b966f64`) and the real 0.4 scanner on each line and counts the newly exposed values.
   - No count of the 25 forms is higher than in the table. There is no tolerance, because the input is the same.
   - A higher count means that the code and this plan differ. The code is corrected, or the owner accepts the new count.
3. The comparison on real diffs, 0.3 against 0.4: nothing new is hidden, and each text that is no longer hidden belongs to a class of this plan. A second implementation of the classes checks that.
4. Every distinct value that becomes visible and has a digit in a long part, or a word such as `key` or `auth`, is read. Of the others, 500 are read at random. A confirmed credential among them is a stop, see below.
5. The time stays linear on long lines.

## Stop: a real credential becomes visible

If a check finds a value that 0.3 hides and 0.4 shows, and it is confirmed as a real credential, release 0.4 is not recommended for merge. This holds even if the value meets every condition of step 1 and all tests pass. There are two ways to continue:

1. The rule is corrected, and a regression test covers the form with an invented value, never with the real one. Checks 1 to 5 run again.
2. The owner sees that specific exposure and accepts it explicitly. The value is not written in a public text. The acceptance covers that exposure only.

## After the checks

The owner merges, and then decides whether gcm takes 0.4. gcm can go from 0.2 to 0.4 directly.

## Results

Measured on 2026-12-26 with the real 0.3 scanner (`b966f64`) and the real 0.4 scanner.

| Check | Result |
|---|---|
| 1. Known secrets, one test per condition | All tests pass. 47 changes to the code were tried, each of which removes, weakens or moves one condition: 46 fail a test. The other one changes no output, because a second pass hides the same value. |
| 2. Newly exposed random values | No count is higher than in the table. 21 of 25 are equal and 4 are lower by 1 or 2. The highest is 1,111. |
| 3. Real diffs, 313 and 3,115 commits | Nothing new is hidden, and every text that is no longer hidden belongs to a class. The same holds for 1,500,000 generated texts. |
| 4. Reading | 877 of 5,550 distinct values were read: all 377 with a digit in a long part or a sensitive word in the value or in any name before it, and 500 others at random. None is a credential. |
| 5. Time | Linear: 400 KB in one line take at most 42 ms. |

| Findings | gcm, 0.3 | gcm, 0.4 | 7 other repositories, 0.3 | 7 other repositories, 0.4 |
|---|---|---|---|---|
| Entropy pass | 3,249 | 317 | 13,875 | 1,792 |
| After a sensitive name | 387 | 372 | 2,728 | 2,718 |
| Provider rules | 40 | 40 | 21 | 21 |

- The entropy counts are 78 and 323 higher than the estimate. The corrections below cause 71 and 320 of them. The rest comes from condition 5: it covers equal groups of any length, and the prototype needed 4 characters.
- Step 3 removes 15 and 10 findings. The limits of 96 and 77 in the estimate also counted forms that this plan does not include.
- A path of step 3 must consist of readable words, with conditions 2 to 5 of step 1.

### Corrections after the first version

A security review of the first version found four forms that 0.3 hides and that version showed. The checks above had missed the first two, because the 25 forms have no password with a prefix and no name with a number after `:`.

| Form | Correction | Findings hidden again, of 15,064 |
|---|---|---|
| `app-hafzub-mukxyo-zavpyk` | condition 5: three equal groups in a row | 381 |
| `stone-garden:48213` | condition 1: a line number only after a path to a file | 10 |
| `WALLET_SEED=blue-river-stone-lamp` | condition 6: three more names | 0 |
| `x DB_PASSWORD=12_345_678` | step 3: not after `password` or `secret` | 0 |

- The corrections only hide more. On all inputs of checks 2 and 3, the corrected version shows no text that the first version hides.
- More input for check 2: the 60,000 values of each generated password with `app-` before them, with `-prod` after them, and with `my_service-` and `-prod` around them. The first version showed 14,320 to 14,895 values of the form 6-6-6 and up to 47,920 of the form 4-4-4-4. The corrected version shows none.
- 60,000 values of two words and a number, such as `stone.garden:48213`: the first version showed 49,380, and the corrected version shows none.
- Names such as `SSH_KEY` and `LOGIN` still accept words, because `key`, `auth` and `login` would hide at least 150 harmless findings again.

### Correction in 0.4.1

The checks above compare with 0.3. A user who comes from 0.2 also gets the change of 0.3 that accepts every value of only letters after an ordinary name. 0.4.1 is stricter:

- **Two words.** A value of only letters is a type name only if it has two or more words, such as `CampaignOverviewTable`. Each run of one kind of character must be long enough, see condition 3, and the consonant limit of condition 4 holds. `aBoKeLuMiTaRoZeNuPi` and `kaeqiruotaxomeqe` are hidden again. The same holds for each part of a link.
- **Names of passphrases.** After the names of condition 6, a type name and a number of 16 or more digits are hidden too, such as `SMTP_PASS=BlueRiverStoneLamp`.

A review of the pull request found that the first version of this correction still showed letters of one case. The 25 forms have none, so `scripts/random-values.py` has six more forms.

Two more reviews compared the complete change since 0.2. They found that the letters stay visible beside a word, and more errors:

- **One long part.** A run of 16 or more letters of one case is not a word, also beside other words: `app_kaeqiruotaxomeqe`. A part with both ASCII and other letters is not a word, and the case of a letter is known in all scripts.
- **Links.** Each part of 8 or more characters must be readable, a number or a date, and a part of 16 or more must also not look random. A value of 16 or more letters, digits and `+/=-_.%~` in a query must also be readable as a whole. Before, only parts of 16 or more were checked, and signs such as `/` and `.` can split a long secret into shorter ones.
- **Closing signs in quotes.** `API_KEY="826413;)"` is not a number.
- **Numbers after names of passphrases.** They are hidden also after a name with both kinds of words, such as `PWD_TOKEN`, and in quotes also inside a line.

The script has seven more forms for this. The files of the first 31 are unchanged. The SHA-256 of the new output is `2387431aae0e2a8bc8440d158a88e81b6857a74265c16e61255d0947a8d175d6`.

| Random values that 0.2 hides and the new version shows, of 60,000 | 0.4.0 | 0.4.1 |
|---|---|---|
| base64url, 16 characters | 2,150 | 172 |
| letters and `-`, `_`, `.`, `!`, no digit, 16 characters | 19,725 | 1,962 |
| lowercase letters, 16 / 20 / 24 / 32 characters | 59,784 / 59,810 / 59,841 / 59,804 | 0 / 0 / 0 / 0 |
| uppercase letters, 16 characters | 59,778 | 0 |
| Cyrillic letters, 16 characters | 59,273 | 0 |
| `app_` and 16 / 24 lowercase letters | 11,511 / 4,127 | 0 / 0 |
| `app_` and 16 Cyrillic letters | 59,898 | 0 |
| link with a Base64 query value of 20 / 32 bytes | 5,776 / 504 | 4 / 0 |
| `app_` and 12 lowercase letters | 19,307 | 19,307 |
| two groups of 8 lowercase letters | 17,366 | 17,366 |

The last two forms stay open in 0.4.1. On the real diffs, a limit of 11 letters instead of 15 closes the first one and hides 96 more texts. A limit of three consonants in a row instead of four, checked in each word, lowers the second one by 64% and hides about 850 more texts.

- The correction only hides more. On the random values, the real diffs and 1,500,000 generated texts, it shows no text that 0.4.0 hides.
- On the 313 and 3,115 commits it hides 4 more texts: a type name with five consonants in a row (`TransitionPhaseParamsSchema`) and 3 links with an unusual name in them.

### Letter pairs in 0.4.2

Random lowercase letters in short groups have the form of words, so conditions 3 to 5 cannot tell them apart. The order of the letters can: `xk` and `qv` are rare in English.

- **Rare pairs.** `COMMON_PAIRS` holds the 210 most common pairs of letters in a dictionary, which are 31% of all pairs. `scripts/letter-pairs.py` writes it.
- **Score.** A rare pair adds 2, and a common pair takes 1 away, but never below zero. At a score of 7, the text is not readable. A pair from a small to a capital letter does not count, and the score goes on from word to word.
- **Other scripts.** The pairs know only ASCII letters. So a word in another script has at most 15 letters in total, also with mixed case. A review found that the last correction in 0.4.1 showed such values: all 60,000 of `app_`, 8 small and 8 capital Cyrillic letters.
- **Where.** The pairs are checked in every place that asks whether a text is readable: words joined by signs, type names, `::` paths and links.

The first trial used the share of rare pairs in the whole value. It fails after a long readable name: 98% of values of `customer_database_connection_` and 12 letters passed it. The score passes about 8% of them. Pair counts from the words of 1,471 public Rust crates were not better than the dictionary.

`scripts/random-values.py` has nine more forms. The files of the first 38 are unchanged. The SHA-256 of the new output is `b843b97f7bd9a328f72719b04a083e932fe8df01b427b320ac15ca23f73db0df`.

| Random values that 0.2 hides and the new version shows, of 60,000 | 0.4.1 | 0.4.2 |
|---|---|---|
| `app_` and 12 lowercase letters | 19,307 | 2,392 |
| `APP_` and 12 uppercase letters | 19,167 | 2,443 |
| two groups of 8 lowercase letters | 17,366 | 1,330 |
| groups 4-4-5-4-4 | 50,831 | 733 |
| groups 3-4-3-5-4 | 50,439 | 1,340 |
| groups 6-7-6 | 15,374 | 656 |
| 12 lowercase letters and `_production_service` | 17,938 | 2,669 |
| `customer_database_connection_` and 12 lowercase letters | 789 | 9 |
| link with a part of 12 lowercase letters | 19,158 | 3,399 |
| `app_`, 8 small and 8 capital Cyrillic letters | 60,000 | 0 |
| `app_` and 16 Cyrillic letters of random case | 12,845 | 0 |
| letters and `-`, `_`, `.`, `!`, no digit, 16 characters | 1,962 | 349 |
| base64url, 16 characters | 172 | 30 |

0.2 itself hides only 4,958 of the 60,000 values of `customer_database_connection_` and 12 letters. The rest have too few different characters for the entropy pass, and this change does not reach them.

- The test only hides more. On the random values, the 3,428 commits and 1,500,000 generated texts, it shows no text that 0.4.0 or 0.4.1 hides.
- On the 3,428 commits it hides 145 more texts. They are names, calls and paths with rare pairs, such as `windows_aarch64_msvc`, `sqlx::raw_sql(` and `Player.tsx`.

### Split values in 0.4.3

The review of 0.4.2 left three forms open. 0.2 hides the first two, and gcm uses the version that shows them.

- **Codes** such as `ABC-1234-XYZ-5678`. A number of 2 or more digits adds 4 to a second pair score. If the score is 7 or more at the second number, or more than 7 after the letters behind it, the text is not readable. A single number does not count, because `docs/tasks/1042-word-clips.md` has one. A year does not count either, and a number directly after another number counts only from 3 characters on, because dates, times and versions have 2 digits there. `24.04` is one number of 5 characters. The letters and the digits of `ABC1234` count separately.
- **Split links** such as `https://example.com/aB3dE5.fG7hJ9.kL2mN4`. No part has 8 characters, so no part was judged. Now neighbouring parts with short runs or with a digit inside count together, from 12 characters on. One or two characters of one kind, such as `db`, neither count nor end the value. An escape of a letter in another script, such as `%D0`, is a sign, but `%2B`, `%2F` and `%3D` are a part of the value, because base64 has them. The pair score and the check for codes also go on over the whole path and query.
- **Long links.** The entropy check judges the whole link first, and a long readable link lowers the result. Now such a link is also judged if neighbouring parts of this kind have 16 or more characters together. The full id of a commit does not count in a path. In a query it counts, because a signature can have its form. The lines in `#L12-L56` at the end of a link are not a code. If the text of a quoted link before its first comma has 16 or more characters, the link is judged to its end or its first space.

| Random values that stay visible, of 60,000 | 0.2 | 0.4.2 | 0.4.3 |
|---|---|---|---|
| code 3-4-3-4 | 4,039 | 45,043 | 6,733 |
| code 4-3-4-3 | 1,709 | 25,549 | 2,329 |
| code 4-2-4-2-4 | 2,130 | 11,186 | 2,281 |
| code 4-3-4-4, a number first | 2,306 | 30,202 | 5,407 |
| code 3-4-4-3, two numbers together | 4,067 | 44,960 | 5,700 |
| `activation-`, code 7-3-4 | 21 | 43,750 | 2,925 |
| code 3-4, `production`, code 4-3 | 1 | 60,000 | 30,055 |
| code 3-4/3-4 in a link path | 0 | 60,000 | 2,888 |
| code 3!4!3!4 in a link query | 0 | 60,000 | 2,849 |
| link path 6.6.6, letters and digits | 14 | 60,000 | 1,446 |
| link query 6!6!6, letters and digits | 0 | 60,000 | 1,350 |
| link path 6.6.6, lowercase letters | 10,889 | 60,000 | 11,802 |
| long link, query of 22 base64url characters | 50,840 | 50,840 | 2,250 |
| long link, query of 32 hexadecimal characters | 60,000 | 60,000 | 1 |
| long link, query of 40 hexadecimal characters | 60,000 | 60,000 | 0 |
| long link, path of 22 base64url characters | 55,289 | 55,289 | 2,338 |
| long link, path of 24 lowercase letters and digits | 60,000 | 60,000 | 58 |

The first trial for long links asked whether a part of 16 characters is readable. It hides 657 of 4,104 real links that 0.4.2 shows, mostly package downloads. The final test hides 102, and most of them have a hash. 0.2 hides 685 of the 4,104 links.

The price of the check for codes is a name with two numbers, such as `fix-1234-bug-5678`: 0.4.3 hides about half of such invented names, and 0.2 hides most of them. With a score of 3 for a number, 15% of codes 3-4-3-4 stay visible, not 11%, and only 3 fewer texts of the real commits are hidden.

`scripts/random-values.py` has 17 more forms. The files of the first 47 are unchanged. The SHA-256 of the new output is `d7c0ea83d3cc9b735b48bedd955ac3c296ad097f888f260c063e99a008bafba9`.

- The change only hides more. On 3,840,000 random values, 3,428 real commits and 1,500,000 generated texts, it shows no text that 0.4.0 or 0.4.2 hides.
- It hides 5 more texts in the 3,428 real commits.
- The time stays linear: at most 42 ms for 400 KB, as before.
