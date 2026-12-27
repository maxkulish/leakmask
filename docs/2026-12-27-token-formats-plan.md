# Plan: find private keys, web tokens, passwords in links and more provider tokens

**Status:** Proposed on 2026-12-27. The three open points were decided on the same day, see [Decisions](#decisions). The code is not approved, and none is written.
**Scope:** release 0.5. It adds four kinds of secret. It only hides more text: everything that 0.4.4 hides stays hidden.

## The problem

The README lists `Bearer` headers, JWT, private key blocks, passwords in connection URLs and tokens of other providers as not covered. Some of them are hidden anyway, because they stand after a name such as `API_TOKEN` or because they look random. Version 0.4.4 (`21433d6`) was measured to see how often that happens.

The input is fixed. `scripts/token-values.py` writes 200 invented values for each form of secret in each place, once as plain text and once as added lines of a diff. The SHA-256 of its output is `671c3cd40525ad50f85ccbec33e404fd2a4ae1fdcf3155d08c437265a7a50ff3`. Both versions of each text gave the same result, so the tables count the plain text only.

| Type | Forms | Places | Values | Hidden by 0.4.4 | Share |
|---|---|---|---|---|---|
| Private key blocks | 8 | 11 | 17,600 | 3,200 | 18% |
| JWT, also after `Bearer` | 3 | 14 | 8,400 | 1,200 | 14% |
| Other values after `Bearer` | 5 | 4 | 4,000 | 0 | 0% |
| Passwords in links | 11 | 10 | 22,000 | 11,262 | 51% |
| Tokens of other providers | 39 | 14 | 109,200 | 32,276 | 30% |

"Hidden" means that no character of the secret is visible. No value was hidden in part. The shares depend on the choice of places and are not rates of real text. The places show where the gaps are:

| Place | JWT | Links | Providers |
|---|---|---|---|
| after `API_TOKEN=` or `"token":` | 1,200 of 1,200 | 4,400 of 4,400 | 15,600 of 15,600 |
| `ENDPOINT=` | 0 of 600 | 1,736 of 2,200 | 5,527 of 7,800 |
| YAML, `endpoint:` | 0 of 600 | 1,736 of 2,200 | 5,527 of 7,800 |
| Markdown, `- Value:` | 0 of 600 | 1,755 of 2,200 | 5,423 of 7,800 |
| alone in a line | 0 of 600 | 1,635 of 2,200 | 199 of 7,800 |
| `export ENDPOINT=`, in a sentence, in a call, JSON with an ordinary name | 0 of 2,400 | 0 of 8,800 | 0 of 31,200 |
| after `Authorization: Bearer`, four forms | 0 of 2,400 | - | 0 of 31,200 |

- **Private keys** are hidden only in one line after `PRIVATE_KEY=` or in the JSON field `private_key`. A key file, a YAML block and a string in code are visible in full. After `PRIVATE_KEY="` with line breaks, 0.4.4 hides the `-----BEGIN` line and shows the key.
- **Links** are hidden as a whole, with the user and the host. After `ENDPOINT=`, a password of three words or of 32 hexadecimal characters is never hidden.
- **Providers.** After `ENDPOINT=`, 25 of the 39 forms are hidden in at least 99% of the values, 5 in some and 9 in none. The 9 are 1Password, Airtable, DigitalOcean, Google OAuth access tokens, Postman, Pulumi, RubyGems, Sentry user tokens and Slack app tokens.

## The idea

These secrets have a fixed frame: a `-----BEGIN` line, `ey` and two dots, the word `Bearer`, `://user:` and `@`, or a prefix such as `npm_`. The frame is enough to find them, and the name before them does not matter. So all four types become rules of the rule pass, which already runs in every place of a text. The entropy pass and the name passes do not change.

## Changes

### 1. Private key blocks

A block starts with a line `-----BEGIN ... PRIVATE KEY-----`, or `PRIVATE KEY BLOCK` for PGP.

- **What is hidden:** everything between the BEGIN line and the END line, as one finding. The two lines themselves stay visible, so a reader sees what was removed.
- **No END line.** A diff can be cut inside a key. The block then ends after its last line of key text, so that the next file of a diff stays visible.
- **No BEGIN line.** Key text directly before an END line is hidden too. If a comment follows a key line in such a block, the finding ends with that line, and the next key line starts a new finding. The reason is in [What it means for gcm](#what-it-means-for-gcm).
- **What key text is:** lines of 40 or more base64 characters, and one shorter line at the end. Before them, header lines such as `Proc-Type:` and `DEK-Info:` are allowed. Between the lines there can be a real or a written `\n`, quotes, commas, `+`, `-`, spaces and the signs of a comment. A comment such as `# gcm:allow` can follow a key line, and the key text continues after it.
- **What stays visible:** `-----BEGIN PRIVATE KEY-----` without key text, as in `text.contains("-----BEGIN PRIVATE KEY-----")`, a shortened example with `...`, public keys and certificates.

A replaced key in a diff has the old and the new key between one pair of lines. Both are hidden.

### 2. JWT and `Bearer`

- **JWT:** three parts with dots between them, where the first two start with `ey` and have 12 or more characters. The third part can be empty. It is hidden in every place.
- **`Bearer`:** the value after the word, in any case, if it has 16 or more characters of `A-Z a-z 0-9 . _ ~ + / -`, is not one repeated character and is not readable. "Readable" is the existing test of `src/words.rs`.
- **What stays visible:** `Bearer <token>`, `Bearer {token}`, `Bearer $TOKEN`, `Bearer %s`, `Bearer YOUR_ACCESS_TOKEN` and `bearer authentication-middleware`. A value under 16 characters also stays visible.

### 3. Passwords in links

- **What is hidden:** the text between `scheme://user:` and `@`. The user can be empty, as in `redis://:password@host`.
- **An `@` in the password.** The password ends at the last `@` before the next `/`, `?`, `#`, space, double quote or backtick.
- **An apostrophe in the password** is valid in a link ([RFC 3986, section 3.2.1](https://www.rfc-editor.org/rfc/rfc3986.html#section-3.2.1)). It never ends the password, in a plain link and in a link in quotes. So all of `don'tguess` is hidden in `postgres://app:don'tguess@db.example.com`. The cost is a list without spaces, such as `['mysql://u:p','a@b.example']`, where `p','a` is hidden.
- **A `/`, `?` or `#` in the password** is not valid in a link, but people write it. If the first rule finds no `@`, the password ends at the next `@` in the link, unless the text after `:` is a port. So `http://localhost:5173/@vite/client` is not a password.
- **What stays visible:** a password that is only a reference: `${DB_PASSWORD}`, `$DB_PASSWORD` in capital letters, `$$name`, `{password}`, `{{ .Values.password }}`, `%(password)s`, `<password>`, `%s` and `****`. Text that 0.4.4 already hides for another reason stays hidden.

### 4. Tokens of other providers

Each new rule needs a fixed prefix and a minimum length. The 39 measured forms need about 37 rules:

1Password, age, Airtable, Databricks, DigitalOcean, Doppler, Figma, Fly.io, GitLab deploy and runner tokens, Google OAuth access tokens and client secrets, Grafana (two forms), Groq, Heroku, Hugging Face, Linear, Netlify, Notion, npm, Perplexity, Postman, Pulumi, PyPI, Replicate, Resend, RubyGems, SendGrid, Sentry, Shopify, Slack app tokens and webhooks, Stripe test keys, Supabase, Tavily, Telegram, Vault and Vercel.

- **Source.** Most forms are in gitleaks, and the others are in Kingfisher or in the documents of the provider. `THIRD_PARTY.md` gets one row per rule. No rule comes from a Kingfisher file that its notice file lists as the work of another project.
- **Length.** A long fixed count, such as `{50,1000}`, makes the compiled pattern too large. Such a rule uses `{50,}`.
- **No bare forms.** A token without a prefix is left out. A rule for 40 hexadecimal characters would match 2,952 texts in the real diffs, and most are commit ids.

### For the code

- The findings keep the detector `Rule`. gcm keeps those findings in lock files and in the headers of a diff.
- They get new categories, because the rule pass reads the value of a `NamedCredential` again and would change the range. `Category` is `non_exhaustive`, so this is not a breaking change.
- The test that expects 13 built-in rules gets the new number.

## Expected result

A prototype of the four types was added to the real 0.4.4 scanner as a rule pack. It is not part of this pull request. It has the patterns of steps 1 to 4, but not the test for readable values after `Bearer`, not the list of references, and not the rules for `/`, `?`, `#` and an apostrophe in a password.

| Type | Values | Visible with 0.4.4 | Visible with the prototype |
|---|---|---|---|
| Private key blocks | 17,600 | 14,400 | 0 |
| JWT | 8,400 | 7,200 | 0 |
| Other values after `Bearer` | 4,000 | 4,000 | 0 |
| Passwords in links | 22,000 | 10,738 | 0 |
| Tokens of other providers | 109,200 | 76,924 | 0 |

The prototype was made with this input, so zero shows that the patterns fit the forms and not that they find every real secret. The readable test was tried alone: it accepts none of the 8,000 values after `Bearer`.

### Real diffs

The same 3,428 commits as in the earlier plans: 313 of gcm and 3,115 of 7 other repositories. Every match was read. None is a real credential.

| Rule | Matches | Newly hidden with this plan | What they are |
|---|---|---|---|
| Private keys | 1 | 1 | a key in a test |
| JWT | 0 | 0 | - |
| `Bearer` | 0 | 0 | 127 texts have the word, all with prose, a placeholder or a short test word after it |
| Links | 22 | 13 | the passwords `test`, `via` and `x` of local databases. The other 9 are references. |
| Providers | 0 | 0 | - |

The rule for an apostrophe was counted later, as a pattern alone, on 3,439 commits of the same repositories. It adds no match.

In gcm nothing changes. The real diffs therefore show a low cost, but they do not show a benefit: apart from one test key, these repositories have none of the secrets.

### Public code

The sources of the Rust crates on one computer, 20,833 different files with 250 MB, have more examples of these forms:

| Rule | Matches | Different values | What they are |
|---|---|---|---|
| Private keys | 40 | 36 | keys in tests and documents, in 30 files |
| JWT | 17 | 13 | tests; 4 matches are not hidden today |
| `Bearer` | 34 | 18 | tests of another scanner; 5 of the 18 values are not readable words |
| Links | 146 | 18 | examples; 89 are `root:password@localhost` in one project |
| Providers | 5 | 5 | Vercel keys in the tests of another scanner |

There are 17 more files with a BEGIN line but without key text, and all of them stay visible.

The rule for an apostrophe adds 7 matches in all 90,109 files of these crates, not only the Rust sources. Six are valid links in the tests of URL parsers, and one is a list in a comment.

### Generated texts and time

- On the 4,000 texts of the gcm compatibility test, no range changes. On 300,000 more texts with parts of secrets, 15,770 hide more and none shows more.
- The time stays linear. The slowest of 20 repeated texts takes 21 ms for 400 KB, and 15 ms with 0.4.4.

## What it means for gcm

gcm decides by the line where a finding starts. For a key block this has four effects, and all four were tested with prototypes in gcm `b8ee513`:

- **A block counts as one secret.** One finding for each line would report about 25 secrets for one key.
- **`gcm:allow` works on the BEGIN line.** The finding must therefore start at the end of that line, also if a comment follows. The comment then allows the whole key.
- **`gcm:allow` on a later line must not show a part of the key.** The prototype gets this wrong: a comment on the first key line shows the whole key. The code needs a rule for a comment after a key line, and a test.
- **`gcm:allow` on the first key line, without a BEGIN line.** The finding can only start on the line with the comment. If the block is one finding, gcm drops it and shows the whole key. With the new finding after the comment (step 1), gcm drops only the first one: the line with the comment is visible, and every later key line is hidden. This works without a change of gcm.

A key in `fixtures/` or in a lock file is hidden, as other rule findings are.

## Decisions

The owner decided these points on 2026-12-27. They do not approve the code.

1. **How much of a link is hidden: add the password.** A new rule hides the password in every place. Where 0.4.4 hides the whole link, that stays. Nothing becomes visible. To show the user and the host everywhere is a separate change with its own evidence.
2. **Passwords of local databases,** such as `postgres:test@127.0.0.1`: **hide them.** The cost is 13 texts in 3,428 commits. A local address can also be a tunnel to a real server.
3. **Which providers: all 39 forms.** They caused no false alarm in the real diffs.

## Not in this plan

- `Authorization: Basic`, `curl -u user:password`, and a link with a login but no password, such as `https://token@host`.
- A part of a key without its BEGIN line and its END line, for example a change in the middle of a key.
- Keys in other formats: JWK, PuTTY, and a PEM block that is encoded as base64 again.
- Encrypted JWT with five parts, and links with escaped slashes, `:\/\/`.
- Tokens without a prefix, and rules that need the name of a provider nearby.
- Hint words in other languages, and personal data.

## Checks before the merge

1. Each form and each "stays visible" example of this plan has a test with an invented value. Each condition has a test that fails without it.
2. `scripts/token-values.py` with the SHA-256 above: no secret is visible, in whole or in part.
3. Nothing that 0.4.4 hides becomes visible: on that file, on the files of `scripts/random-values.py`, on the real diffs and on 300,000 generated texts.
4. Every distinct text that is newly hidden in the real diffs and in the public code is read. The number for the real diffs is at most 14. A higher number means that the code and this plan differ.
5. The tests for key blocks cover a replaced key, Windows line ends, a cut inside a line, two blocks, a certificate after a key, a key in comments, and the next file after a cut block.
6. The redacted text is scanned again and has no finding of the new rules.
7. The time stays linear on long lines, and 400 KB take at most 50 ms.
8. The new version is compared in gcm, with the four effects above. That comparison does not change gcm.
9. **An apostrophe in a password.** For `don'tguess` and for a password with an apostrophe at its start, at its end and next to an `@`, no character of the password is visible. Each is tested in a plain link, after `ENDPOINT=`, and in double quotes, backticks and apostrophes, also with the apostrophe written as `\'`. `scripts/token-values.py` has no apostrophe in its passwords, so check 2 does not cover this.
10. **A key without a BEGIN line, and `gcm:allow` on its first key line.** The new version runs in gcm with its present policy, with `# gcm:allow` and `// gcm:allow`, as plain text and as a diff, and with a long and a short last line. Every key line after the comment is hidden. Without the comment, all lines are hidden. A test in leakmask checks that the second finding starts after the line with the comment. If this needs a change of the gcm policy, the work stops and the owner decides.

## Stop

- **A real credential becomes visible.** The stop rule of the 0.4 plan holds without change.
- **A real credential is newly hidden.** It was visible to every tool before, so its owner must know. The work stops, the owner is told where it is, and its value is not written in a public text.

## After the checks

The owner merges. A tag, a release on crates.io, the new version in gcm and any other user of the crate are separate decisions.
