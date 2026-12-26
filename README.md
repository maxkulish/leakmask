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

## What version 0.2 finds

- Tokens of AWS, Google, GitHub, GitLab, Slack, Stripe, Anthropic, OpenAI and xAI.
- Values of 8 or more characters after `password`, `secret`, `token`, `api_key`, `access_key` or `private_key`, followed by `=` or `:`. In quotes, 7 characters are enough. Every such value in a line is found, also in JSON inside a JSON string.
- Random-looking values of 16 or more characters in `NAME = value` at the start of a line.

A quoted value keeps both quotes, so JSON stays valid after redaction. Everything that version 0.1 hides is still hidden, except those quotes.

## Known limits of version 0.2

- **Harmless text that is replaced.** Examples: `cabinet_id: 1234567890123456`, `Link: https://example.com/a/b`, `max_tokens: 1000000000`. [`tests/known_defects.rs`](tests/known_defects.rs) records each case with its current and its proposed result. The next version fixes them.
- **Too much text is replaced after an unquoted value.** `,` `;` `)` and quotes are common in passwords, so they end a value only before a space, the end of the text, another closing sign or `name=`. In `f(password=abcdefgh,other)` the word `other` is replaced too.
- **An unquoted value ends too early at `]` or `}`.** The rest of a password with such a sign stays visible.
- **Random values after an ordinary name.** Without quotes, such a value ends at the first comma, and the rest stays visible.
- **Other assignment signs.** The value in `password := "..."` and `password => "..."` is not found if it has no other sign of a secret.
- **A quote that is never closed.** The value then ends with its line, and the line break is replaced too.

These are not covered at all: `Bearer` headers, JWT, private key blocks, passwords in connection URLs, tokens of other providers, passwords under 8 characters, hint words in languages other than English, and encoded text.

## Licence

Apache-2.0. Some rules are adapted from gitleaks (MIT) and Kingfisher (Apache-2.0): see [THIRD_PARTY.md](THIRD_PARTY.md).
