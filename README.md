# leakmask

Offline secret detection and redaction for text in memory, as a small Rust library.

- No network call, telemetry, credential check or file access.
- Three dependencies: `regex`, `serde` and `toml`.
- No setting that scanned text can reach: the scanner knows no allow comment, path or diff header.

## Use

The crate is not on crates.io. Pin a commit:

```toml
[dependencies]
leakmask = { git = "https://github.com/maxkulish/leakmask", rev = "<commit>" }
```

```rust
let scanner = leakmask::Scanner::new()?;        // build once, share between requests

let scan = scanner.scan(text);
scan.is_clean();                                // bool
scan.findings();                                // range, category, detector and rule id
scan.redact("****");                            // the text with each secret replaced

scanner.reject(text)?;                          // error with the number of secrets
```

Application rules are added to the built-in ones. The format is that of [`src/rules.toml`](src/rules.toml):

```rust
let scanner = leakmask::Scanner::builder()
    .rules_toml(include_str!("my-rules.toml"))
    .build()?;
```

An application that wants an exception removes findings in its own code:

```rust
let mut scan = scanner.scan(text);
scan.retain(|finding| finding.detector != leakmask::Detector::EntropyAssignment);
let clean = scan.redact("****");
```

Findings, errors and `Debug` output hold positions and counts, not the scanned text. The result of `redact` holds every secret that the scanner did not find.

## What version 0.5 finds

- Tokens with a fixed form of these providers: 1Password, age, Airtable, Anthropic, AWS, Databricks, DigitalOcean, Doppler, Figma, Fly.io, GitHub, GitLab, Google, Grafana, Groq, Heroku, Hugging Face, Linear, Netlify, Notion, npm, OpenAI, Perplexity, Postman, Pulumi, PyPI, Replicate, Resend, RubyGems, SendGrid, Sentry, Shopify, Slack, Stripe, Supabase, Tavily, Telegram, Vault, Vercel and xAI.
- The key text of a private key block, also in a string, in a comment and in a diff. The `BEGIN` and `END` lines stay. If one of the two lines is missing, the key text beside the other one is replaced.
- JSON Web Tokens with three parts, in every place.
- Values of 16 or more characters after `Bearer`.
- The password of a link, `scheme://user:password@host`, also with an apostrophe, `@`, `/`, `?` or `#` in it.
- Values of 8 or more characters after `password`, `secret`, `token`, `api_key`, `access_key` or `private_key`, followed by `=` or `:`. In quotes, 7 characters are enough. Every such value in a line is found, also in JSON inside a JSON string.
- Random-looking values of 16 or more characters in `NAME = value` at the start of a line.

These are not replaced:

- A `BEGIN` line without key text, a shortened key with `...`, public keys and certificates.
- A placeholder or a readable name after `Bearer`, such as `Bearer <token>`, `Bearer $TOKEN` and `Bearer YOUR_ACCESS_TOKEN`.
- A password in a link that only names one: `${NAME}`, `$NAME` in capital letters, `$$name`, `{name}`, `{{ name }}`, `%(name)s`, `%s`, `<name>` and `****`. The whole link can still be replaced for another reason.
- UUIDs, hashes, numbers, dates and readable words of only letters, such as `CampaignOverviewTable`, after an ordinary name. One long word, such as `misunderstanding`, can be replaced, and so can a name with a word of 16 or more letters or a name in non-Latin letters without signs. Random letters have the same form.
- Readable words joined by signs after an ordinary name: names, paths and code, such as `status = workflow_started_twice`, `path = docs/reviews/2026-report.md` and `files = Vec<IgnorePattern>`.
- A link without a random part, with the limits below. Each part of 8 or more characters must be readable, a number or a date. A hash and a UUID are not. A link with a login, such as `scheme://user:password@host`, is judged as a whole, and its password is replaced in any case.
- A number after `token` or a key name, such as `max_tokens: 1000000000` or `1_000_000_000`. It is replaced after a name with `password` or `secret`, and in quotes also if the name has a word of a passphrase beside `token`, such as `pwd_token`. See the limits below.
- A call after a sensitive name, such as `token = lexer.next_token()`. With a quote in the first argument, as in `Secret::new("...")`, or with other text after it, it is replaced.
- A `::` path of readable words after a sensitive name, such as `token = TokenKind::Identifier`, without quotes.
- An `sk-` name without a digit.

The exceptions for words and numbers do not apply after a name with `pass`, `pwd`, `credential`, `seed`, `mnemonic` or `phrase`.

A quoted value keeps both quotes, so JSON stays valid after redaction.

## Known limits of version 0.5

- **A harmless password in a link that is replaced.** An example such as `postgres://user:password@localhost`, and a reference in another form, such as `#{db_password}` or `%DB_PASSWORD%`. In a list without spaces, such as `['mysql://u:p','a@b.example']`, the text up to the next `@` is replaced.
- **A part of a private key.** Key text without its `BEGIN` line and its `END` line stays visible. So does key text with a line number or a time before each line, and a short last line with other text after it. An application that allows findings by line gets one finding for a block, and it starts at the end of the `BEGIN` line. Without that line, a comment or other text after a key line ends the finding, and the next key line starts a new one.
- **Secrets without a sign before them.** A provider token or the word `Bearer` directly after a letter or a digit is not found, so the second of two joined tokens stays visible. Other text between two lines of a private key can also leave a line visible. A second scan of the redacted text can find such a secret, because the marker then separates it.
- **Harmless text that is replaced.** After a sensitive name, almost every value of 8 or more characters is replaced, also a field such as `tokens = entry.prompt_tokens`. After an ordinary name, one word of 16 or more letters, such as `misunderstanding`, can look random. So can a name with short words or five consonants in a row, as in `HttpServer::DefaultTimeout`, and one with many pairs of letters that are rare in English, as in `windows_aarch64_msvc` or `docs/kafka/workflow.md`. A name with two numbers, such as `react-18-to-19-upgrade` or `fix-1234-bug-5678`, can look like a code. Three parts of the same length in a row, as in `src/user/auth/team/Login.tsx`, look like a generated password.
- **A passphrase of plain words after an ordinary name.** `LOGIN=blue-river-stone-lamp` and `SSH_KEY=blue-river-stone-lamp` stay visible, because a name has the same form. So does a password of words with a digit and signs, such as `Sp1cy#Sandwich!98`. A short random value can also look like words: 0.6% of values of 16 random letters and signs without a digit stay visible, and 0.1% of values of 16 random base64url characters. Random lowercase letters in short groups are the weakest form: 8% of values of `app_` and 12 letters stay visible, 4% of two groups of 8 letters, and 17% of codes with groups of different lengths, such as 4-4-5-4-4. A long value can also have too few different characters to look random: 8% of values of `app_` and 24 letters stay visible, and 92% of values of `customer_database_connection_` and 12 letters. The order of letters is checked only for the Latin letters `a` to `z`, so short groups of random letters in other scripts stay visible. Groups of letters and digits can also look like a name: 11% of codes such as `ABC-1234-XYZ-5678` stay visible, 9% of codes that start with a number, such as `1234-ABC-5678-WXYZ`, and 50% with a word between the numbers, such as `ABC-1234-production-5678-XYZ`. A code with a number that looks like a year, such as `ABC-2026-XYZ-5678`, mostly stays visible.
- **Secrets in a harmless form.** A numeric token, a random value of only letters that looks like words after an ordinary name, and an unquoted password of the form `name.method(` or `name::name` stay visible.
- **A secret in a link.** Signs such as `/`, `.` or `!` can split a secret into parts under 8 characters. Neighbouring parts are judged together, but 2% of values of three parts of 6 random letters and digits stay visible, and 20% with only lowercase letters. A long readable link does not look random as a whole. There, a random value needs 16 letters and digits that often change their kind, without a readable word between them, so one of only lowercase letters stays visible. In the path, 40 hexadecimal characters also stay visible, because they are the full id of a commit. A random name of a host and a value in non-Latin letters can stay visible too.
- **A harmless link that is replaced.** A link with a hash or a UUID can be replaced, and so can one with two numbers or with many pairs of letters that are rare in English, such as `https://github.com/llvm/llvm-project`.
- **A secret in a later argument of a call.** The password in `password = vault.fetch(user,"...")` stays visible, and so does one with a space before its quote.
- **An unquoted value at the end of a string in a JSON string.** The `\` before the closing quote is replaced too, and the JSON is no longer valid.
- **A number without quotes inside a line.** The number in `export DB_PASSWORD=12345678` stays visible. It is replaced in quotes, with `_` as in `12_345_678`, or when the name starts the line.
- **Too much text is replaced after an unquoted value.** `,` `;` `)` and quotes are common in passwords, so they end a value only before a space, the end of the text, another closing sign or `name=`. In `f(password=abcdefgh,other)` the word `other` is replaced too.
- **An unquoted value ends too early at `]` or `}`.** The rest of a password with such a sign stays visible.
- **Random values after an ordinary name.** Without quotes, such a value ends at the first comma, and the rest stays visible.
- **Other assignment signs.** The value in `password := "..."` and `password => "..."` is not found if it has no other sign of a secret.
- **A quote that is never closed.** The value then ends with its line, and the line break is replaced too.

These are not covered at all: `Authorization: Basic`, `curl -u user:password`, a link with a token but no password, such as `https://token@host`, private keys in other formats such as JWK and PuTTY, encrypted JWT with five parts, provider tokens without a fixed form, passwords under 8 characters outside a link, values after `Bearer` that are under 16 characters or have a sign such as `|` in them, links with escaped slashes (`:\/\/`), hint words in languages other than English, and encoded text.

## Licence

Apache-2.0. Some rules are adapted from gitleaks (MIT) and Kingfisher (Apache-2.0): see [THIRD_PARTY.md](THIRD_PARTY.md).
