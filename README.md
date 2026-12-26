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

## What version 0.1 finds

- Tokens of AWS, Google, GitHub, GitLab, Slack, Stripe, Anthropic, OpenAI and xAI.
- Values of 8 or more characters after `password`, `secret`, `token`, `api_key`, `access_key` or `private_key`, followed by `=` or `:`.
- Random-looking values of 16 or more characters in `NAME = value` at the start of a line.

## Known limits of version 0.1

Version 0.1 is the engine of [gcm](https://github.com/maxkulish/gcm) 0.8.8 with identical results, including its defects. **Do not use it to protect text from untrusted authors yet.** The next version fixes these defects:

- **Secrets that stay visible.** Only one keyword value per line is found. A short value after one keyword, such as `"token": "x"`, hides a password after another keyword in the same line. Repeated characters after an `sk-` or `xai-` key hide the key.
- **Secrets that stay partly visible.** Slack tokens of real length and GitLab routable tokens lose only their first part. A password ends too early at `,`, `;`, `)`, a quote or an escaped quote.
- **Broken output.** A quoted value loses its opening quote and keeps the closing one, so JSON is not valid after redaction.
- **Harmless text that is replaced.** Examples: `cabinet_id: 1234567890123456`, `Link: https://example.com/a/b`, `max_tokens: 1000000000`.

[`tests/known_defects.rs`](tests/known_defects.rs) records each case with its current and its proposed result.

These are not covered at all: `Bearer` headers, JWT, private key blocks, passwords in connection URLs, tokens of other providers, passwords under 8 characters, hint words in languages other than English, and encoded text.

## Licence

Apache-2.0. Some rules are adapted from gitleaks (MIT) and Kingfisher (Apache-2.0): see [THIRD_PARTY.md](THIRD_PARTY.md).
