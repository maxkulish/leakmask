//! Private keys, JSON Web Tokens, `Bearer` values, passwords in links and the
//! tokens of more providers. All values are invented.

use std::sync::LazyLock;

use leakmask::{Category, Detector, Scanner};

static SCANNER: LazyLock<Scanner> = LazyLock::new(|| Scanner::new().unwrap());

const LINE_1: &str = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKB";
const LINE_2: &str = "k9VqpM2rTnW5yXzAeRt6UuIoP3sDfGh7JkLzXcVbNm1QwErTyUiOpAsDfGhJkL8Z";
const LAST: &str = "Qw7ErTyU3io=";

/// Replaces `BEGIN`, `END`, `L1`, `L2` and `LAST` in angle brackets.
fn key(text: &str) -> String {
    text.replace("<BEGIN>", "-----BEGIN PRIVATE KEY-----")
        .replace("<END>", "-----END PRIVATE KEY-----")
        .replace("<L1>", LINE_1)
        .replace("<L2>", LINE_2)
        .replace("<LAST>", LAST)
}

fn check(cases: &[(&str, &str)]) {
    for (input, expected) in cases {
        let (input, expected) = (key(input), key(expected));
        assert_eq!(SCANNER.scan(&input).redact("****"), expected, "{input}");
    }
}

fn check_unchanged(cases: &[&str]) {
    for text in cases {
        check(&[(text, text)]);
    }
}

#[test]
fn a_key_block_is_replaced_between_its_lines() {
    check(&[
        ("<BEGIN>\n<L1>\n<L2>\n<LAST>\n<END>\n", "<BEGIN>****\n<END>\n"),
        ("<BEGIN>\r\n<L1>\r\n<LAST>\r\n<END>\r\n", "<BEGIN>****\r\n<END>\r\n"),
        // a line that starts with a sign of base64
        ("<BEGIN>\n/<L1>\n+<LAST>\n<END>", "<BEGIN>****\n<END>"),
        // in YAML, in a comment and in one line
        ("k: |\n  <BEGIN>\n  <L1>\n  <LAST>\n  <END>", "k: |\n  <BEGIN>****\n  <END>"),
        ("/// <BEGIN>\n/// <L1>\n/// <LAST>\n/// <END>", "/// <BEGIN>****\n/// <END>"),
        ("# <BEGIN>\n# <L1>\n# <LAST>\n# <END>", "# <BEGIN>****\n# <END>"),
        ("<BEGIN> <L1> <L2> <LAST> <END>", "<BEGIN>**** <END>"),
        // in strings, with a written line break
        (r#"{"k": "<BEGIN>\n<L1>\n<LAST>\n<END>\n"}"#, r#"{"k": "<BEGIN>****\n<END>\n"}"#),
        (r#"\"<BEGIN>\\n<L1>\\n<LAST>\\n<END>\""#, r#"\"<BEGIN>****\\n<END>\""#),
        ("\"<BEGIN>\\n\" +\n  \"<L1>\\n\" +\n  \"<LAST>\\n\" +\n  \"<END>\"", "\"<BEGIN>****\\n\" +\n  \"<END>\""),
        ("\"<BEGIN>\\n\\\n  <L1>\\n\\\n  <LAST>\\n\\\n  <END>\"", "\"<BEGIN>****\\n\\\n  <END>\""),
        (r#"["<BEGIN>", "<L1>", "<LAST>", "<END>"]"#, r#"["<BEGIN>****", "<END>"]"#),
        // JSON that writes `/` as `\/`
        (
            r#"{"k": "<BEGIN>\nMIIEvQIBADANBgkqh\/iG9w0BAQEFAASCBKcwgg\/jAgEAAoIBAQC7VJTUt9Us\nQw7E\/rTyU3io=\n<END>"}"#,
            r#"{"k": "<BEGIN>****\n<END>"}"#,
        ),
        (
            r#"\"<BEGIN>\\n\\/IIEvQIBADANBgkqh\\/iG9w0BAQEFAASCBKcwgg\\/jAgEAAoIBAQC7VJTUt9Us\\n<END>\""#,
            r#"\"<BEGIN>****\\n<END>\""#,
        ),
        (
            r#"{"k": "<BEGIN>\nMIIEvQIBADANBgkqhkiG9w0BAQEF\u002BAASCBKcwggSjAgEAAoIBAQC7VJTUt9\nQw7ErTyU3io\u003D\n<END>"}"#,
            r#"{"k": "<BEGIN>****\n<END>"}"#,
        ),
        (
            r#"{"k": "<BEGIN>\nMIIEvQIBADANBgkqhkiG9w0BAQEF\u002fAASCBKcwggSjAgEAAoIBAQC7VJTUt9\nQw7ErTyU3io\u003D\n<END>"}"#,
            r#"{"k": "<BEGIN>****\n<END>"}"#,
        ),
        // fields before the key text
        ("<BEGIN>\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0123456789ABCDEF0123456789ABCDEF\n\n<L1>\n<LAST>\n<END>", "<BEGIN>****\n<END>"),
        // an unknown field stays, and the key text after it does not
        ("<BEGIN>\nKey-Type: x\n\n<L1>\n<LAST>\n<END>", "<BEGIN>\nKey-Type: x\n\n****\n<END>"),
        // short lines are key text if both lines are there
        ("<BEGIN>\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\nBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKB\n<END>", "<BEGIN>****\n<END>"),
        // two blocks, and a certificate
        ("<BEGIN>\n<L1>\n<LAST>\n<END>\n<BEGIN>\n<L2>\n<LAST>\n<END>", "<BEGIN>****\n<END>\n<BEGIN>****\n<END>"),
        ("<BEGIN>\n<L1>\n<END>\n-----BEGIN CERTIFICATE-----\n<L2>\n-----END CERTIFICATE-----", "<BEGIN>****\n<END>\n-----BEGIN CERTIFICATE-----\n<L2>\n-----END CERTIFICATE-----"),
    ]);
    for kind in [
        "RSA PRIVATE KEY",
        "EC PRIVATE KEY",
        "OPENSSH PRIVATE KEY",
        "ENCRYPTED PRIVATE KEY",
    ] {
        let text = format!("-----BEGIN {kind}-----\n{LINE_1}\n{LAST}\n-----END {kind}-----");
        let expected = format!("-----BEGIN {kind}-----****\n-----END {kind}-----");
        check(&[(&text, &expected)]);
    }
    let pgp = "PGP PRIVATE KEY BLOCK-----";
    check(&[(
        &format!("-----BEGIN {pgp}\nVersion: 1\n\n<L1>\n<LAST>\n=Ab3d\n-----END {pgp}"),
        &format!("-----BEGIN {pgp}****\n-----END {pgp}"),
    )]);
    check(&[(
        &format!("-----BEGIN {pgp}\n\n<L1>\n<LAST>\n=Ab3d\nend of file"),
        &format!("-----BEGIN {pgp}****\nend of file"),
    )]);
}

#[test]
fn a_part_of_a_key_block_is_replaced() {
    check(&[
        // without an END line the next file of a diff stays
        (
            "+<BEGIN>\n+<L1>\n+<L2>\ndiff --git a/x b/x\n--- a/x\n+++ b/x\n@@ -1 +1 @@\n+hello",
            "+<BEGIN>****\ndiff --git a/x b/x\n--- a/x\n+++ b/x\n@@ -1 +1 @@\n+hello",
        ),
        (
            "+<BEGIN>\n+<L1>\n+<LAST>\n fn last() {}",
            "+<BEGIN>****\n fn last() {}",
        ),
        ("<BEGIN>\n<L1>\n\nnext\nword", "<BEGIN>****\n\nnext\nword"),
        ("<BEGIN>\n<L1>\n<LAST>\nword", "<BEGIN>****\nword"),
        // a cut inside a line
        ("<BEGIN>\n<L1>\nk9VqpM2rTnW5", "<BEGIN>****"),
        ("<BEGIN>\n<L1>[cut]", "<BEGIN>****[cut]"),
        // the shortest line
        (
            "<BEGIN>\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSj",
            "<BEGIN>****",
        ),
        // other text after a key line
        (
            "<BEGIN>\n<L1> some more words\n<LAST>\n<END>",
            "<BEGIN>****\n<END>",
        ),
        ("<BEGIN>\n<L1> some more words\n<L2>", "<BEGIN>****"),
        (
            "<BEGIN>\n<L1> some more words\nword",
            "<BEGIN>**** some more words\nword",
        ),
        (
            "<L1>\n<L2> some more words\n<LAST>\n<END>",
            "**** some more words\n****\n<END>",
        ),
        // other text ends a block that is cut, also if another block follows
        (
            "<BEGIN>\n<L1>\nword\nother\nlet x = 1;\n<L2>\n<END>",
            "<BEGIN>****\nother\nlet x = 1;\n****\n<END>",
        ),
        // without a BEGIN line
        ("<L1>\n<L2>\n<LAST>\n<END>", "****\n<END>"),
        ("let x = 1;\n<L1>\n<LAST>\n<END>", "let x = 1;\n****\n<END>"),
        ("VJTUt9Us8cKB1234\n<L1>\n<LAST>\n<END>", "****\n<END>"),
        ("word\n<L1>\n<LAST>\n<END>", "word\n****\n<END>"),
        // a changed key between lines that did not change
        (
            " <BEGIN>\n-<L1>\n-<LAST>\n+<L2>\n+<LAST>\n <END>",
            " <BEGIN>****\n <END>",
        ),
        // two parts of one file
        (
            "+<BEGIN>\n+<L1>\n@@ -9,4 +9,4 @@ x\n <L2>\n <LAST>\n <END>",
            "+<BEGIN>****\n@@ -9,4 +9,4 @@ x\n ****\n <END>",
        ),
    ]);
}

/// The line of a finding decides in an application with allow comments.
#[test]
fn a_comment_in_a_key_block_covers_only_its_own_line() {
    let starts = |text: &str| -> Vec<usize> {
        let text = key(text);
        let scan = SCANNER.scan(&text);
        let lines = |at: usize| text[..at].matches('\n').count();
        scan.findings()
            .iter()
            .map(|f| lines(f.range.start))
            .collect()
    };
    for comment in ["# gcm:allow", "// gcm:allow"] {
        // with a BEGIN line there is one finding, and it starts there
        for text in [
            "<BEGIN> #\n<L1>\n<L2>\n<LAST>\n<END>",
            "<BEGIN>\n<L1> #\n<L2>\n<LAST>\n<END>",
            "<BEGIN>\n<L1>\n<L2>\n<LAST> #\n<END>",
            "<BEGIN>\n<L1> #\n<L2>\n<LAST>",
        ] {
            assert_eq!(starts(&text.replace('#', comment)), [0], "{text}");
        }
        // without it, the line after the comment starts a new one
        for (text, expected) in [
            ("<L1> #\n<L2>\n<LAST>\n<END>", vec![0, 1]),
            ("<L1> #\n<LAST>\n<END>", vec![0, 1]),
            ("<L1> some words #\n<L2>\n<LAST>\n<END>", vec![0, 1]),
            ("<L1> #\n<L2> #\n<LAST>\n<END>", vec![0, 1, 2]),
            ("<L1>\n<LAST> #\n<END>", vec![0]),
            ("+<L1> #\n+<L2>\n+<LAST>\n+<END>", vec![0, 1]),
        ] {
            let text = text.replace('#', comment);
            assert_eq!(starts(&text), expected, "{text}");
            let redacted = SCANNER.scan(&key(&text)).redact("****").into_owned();
            for line in [LINE_1, LINE_2, LAST] {
                assert!(!redacted.contains(line), "{redacted}");
            }
        }
    }
    check(&[
        ("<BEGIN> # x\n<L1>\n<LAST>\n<END>", "<BEGIN> # x****\n<END>"),
        ("<L1> # x\n<LAST>\n<END>", "**** # x\n****\n<END>"),
    ]);
}

#[test]
fn text_without_a_private_key_stays() {
    check_unchanged(&[
        "text.contains(\"<BEGIN>\")\nlet x = 5;",
        "<BEGIN>\nMIIEpAIBAAKCAQEA...\n<END>",
        "<BEGIN>\n...\n<END>",
        "<BEGIN>\nabcdefgh\nabcdefgh\n<END>",
        "<BEGIN>\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggS",
        "word\nother\n<END>",
        "-----BEGIN PUBLIC KEY-----\n<L1>\n<LAST>\n-----END PUBLIC KEY-----",
        "-----BEGIN CERTIFICATE-----\n<L1>\n<LAST>\n-----END CERTIFICATE-----",
    ]);
}

#[test]
fn json_web_tokens_are_replaced_everywhere() {
    let parts = [
        "eyJhbGciOiJIUzI1NiJ9",
        "eyJzdWIiOiIxMjM0In0",
        "Zx9Q2mLk-P0wEr5Ty_8UiO",
    ];
    let token = parts.join(".");
    let unsigned = format!("{}.{}.", parts[0], parts[1]);
    for (before, after) in [
        ("", ""),
        ("see ", " here"),
        ("Bearer ", ""),
        ("f(\"", "\")"),
        (r"\n", ""),
    ] {
        for token in [&token, &unsigned] {
            check(&[(
                &format!("{before}{token}{after}"),
                &format!("{before}****{after}"),
            )]);
        }
    }
    check_unchanged(&[
        "see eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0",
        "see eyJhbGciOiJ.eyJzdWIiOiIxMjM0In0.Zx9Q2mLk",
        "see eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiI.Zx9Q2mLk",
        "see eyJhbGciOiJIUzI1NiJ9.abJzdWIiOiIxMjM0In0.Zx9Q2mLk",
    ]);
}

#[test]
fn values_after_bearer_are_replaced() {
    check(&[
        (
            "Authorization: Bearer Zx9Q2mLkP0wEr5Ty",
            "Authorization: Bearer ****",
        ),
        (
            "authorization: bearer Zx9Q2mLkP0wEr5Ty8UiO==",
            "authorization: bearer ****",
        ),
        (
            "-H \"Authorization: BEARER  a.b_c~d+e/f-0123456789\" x",
            "-H \"Authorization: BEARER  ****\" x",
        ),
        (
            "see Bearer 5e7c0ded-feed-4bad-9ace-0ddba11c0de5",
            "see Bearer ****",
        ),
    ]);
    check_unchanged(&[
        "Authorization: Bearer <token>",
        "Authorization: Bearer {token}",
        "Authorization: Bearer $TOKEN",
        "Authorization: Bearer %s",
        "Authorization: Bearer YOUR_ACCESS_TOKEN",
        "Authorization: Bearer xxxxxxxxxxxxxxxxxxxxxxxx",
        // one character too short
        "Authorization: Bearer Zx9Q2mLkP0wEr5T",
        "see bearer authentication-middleware",
        "the forbearer Zx9Q2mLkP0wEr5Ty8UiO",
    ]);
}

#[test]
fn the_password_of_a_link_is_replaced() {
    check(&[
        (
            "see postgres://app:abc@db.example.com/x",
            "see postgres://app:****@db.example.com/x",
        ),
        (
            "see redis://:abc@db.example.com",
            "see redis://:****@db.example.com",
        ),
        (
            "see a://u:abc@h b://u:abc@h",
            "see a://u:****@h b://u:****@h",
        ),
        (
            "see postgres://postgres:test@127.0.0.1:5432/x",
            "see postgres://postgres:****@127.0.0.1:5432/x",
        ),
        ("see a://u:ключ@h", "see a://u:****@h"),
        // signs in the password
        ("see a://u:p@ss@h/x@y", "see a://u:****@h/x@y"),
        ("see a://u:pa/ss@h/x@y", "see a://u:****@h/x@y"),
        ("see a://u:p?a#ss@w@h/x@y", "see a://u:****@h/x@y"),
        ("see a://u:123456/x@h", "see a://u:****@h"),
        ("see a://u:12345@h", "see a://u:****@h"),
        // an e-mail address or `user@server` as the user
        (
            "see a://u@s.example:abc@h/x@y",
            "see a://u@s.example:****@h/x@y",
        ),
        ("see a://u@s:p@ss@h", "see a://u@s:****@h"),
        // a value in a reference, and a name in lower case
        ("see a://u:${PASS:-abc}@h", "see a://u:****@h"),
        ("see a://u:$abc@h", "see a://u:****@h"),
        // more than the password in a list without spaces
        (
            "['mysql://u:p','a@b.example']",
            "['mysql://u:****@b.example']",
        ),
    ]);
}

#[test]
fn an_apostrophe_does_not_end_the_password_of_a_link() {
    for password in [
        "don'tguess",
        "'start",
        "end'",
        "a'@'b",
        "a'@b",
        "a@'b",
        "a''b",
        r"don\'tguess",
    ] {
        for scheme in ["postgres", "https"] {
            for (before, after) in [
                ("see ", " x"),
                ("ENDPOINT=", ""),
                ("f(\"", "\")"),
                ("`", "`"),
                ("f('", "')"),
            ] {
                for path in ["", "/app"] {
                    let text =
                        format!("{before}{scheme}://app:{password}@db.example.com{path}{after}");
                    let scan = SCANNER.scan(&text);
                    let start = text.find("app:").unwrap() + 4;
                    let secret = start..start + password.len();
                    assert!(
                        scan.ranges()
                            .iter()
                            .any(|r| r.start <= secret.start && secret.end <= r.end),
                        "{text}"
                    );
                    let expected =
                        format!("{before}{scheme}://app:****@db.example.com{path}{after}");
                    if before != "ENDPOINT=" {
                        assert_eq!(scan.redact("****"), expected);
                    }
                }
            }
        }
    }
}

#[test]
fn links_without_a_password_stay() {
    check_unchanged(&[
        "see http://localhost:5173/@vite/client",
        "see http://localhost:5173?a=x@y",
        "see http://localhost:51730/x@y",
        "f(\"http://a:b\",\"x@y\")",
        "`http://a:b`,`x@y`",
        "see http://[::1]:8080/x@y",
        "see http://localhost:${PORT}/x@y",
        "see https://example.com/a:b/x@1.2",
        "see git+ssh://git@example.com:org/repo@v1",
        "see ssh://git@example.com:22/x@y",
        "see postgres://app:@db.example.com",
        "see postgres://app:abc db@example.com",
        "f(\"http://a:b\", \"x@y\")",
        "`http://a:b`, `x@y`",
        // references
        "see a://u:${DB_PASSWORD}@h",
        "see a://u:$DB_PASSWORD@h",
        "see a://u:$$name@h",
        "see a://u:{password}@h",
        "see a://u:{}@h",
        "see a://u:{{ .Values.password }}@h",
        "see a://u:{{.Values.password}}@h",
        "see a://u:%(password)s@h",
        "see a://<user>:<password>@h",
        "see a://u:%s@h",
        "see a://u:****@h",
    ]);
}

fn repeat(alphabet: &str, len: usize) -> String {
    alphabet.chars().cycle().take(len).collect()
}

/// The shortest token of each form. The prefix is never next to its token here,
/// because GitHub checks for tokens in source code.
#[test]
fn each_provider_token_has_a_rule() {
    let hex = |len| repeat("3f9a0c7e52b81d64", len);
    let mixed = |len| repeat("7kQz9RbX2mLw4TvN8sHd", len);
    let upper = |len| repeat("7KQZ9RBX", len);
    let digits = |len| repeat("4827391056", len);
    let cases = [
        ("1password-service-account", "ops_eyJ", mixed(100)),
        (
            "age-secret-key",
            "AGE-SECRET-KEY-1",
            repeat("QPZRY9X8GF2TVDW0", 58),
        ),
        (
            "airtable-token",
            "pat",
            format!("{}.{}", mixed(14), hex(64)),
        ),
        ("databricks-token", "dapi", hex(32)),
        ("digitalocean-token", "dop_v1_", hex(64)),
        ("digitalocean-token", "doo_v1_", hex(64)),
        ("digitalocean-token", "dor_v1_", hex(64)),
        ("doppler-token", "dp.pt.", mixed(40)),
        ("doppler-token", "dp.st.", mixed(40)),
        ("doppler-token", "dp.ct.", mixed(40)),
        ("doppler-token", "dp.sa.", mixed(40)),
        ("figma-token", "figd_", mixed(38)),
        ("fly-token", "fo1_", mixed(43)),
        ("fly-token", "fm1a_", mixed(100)),
        ("fly-token", "fm1r_", mixed(100)),
        ("fly-token", "fm2_", mixed(100)),
        ("gitlab-deploy-or-runner-token", "gldt-", mixed(20)),
        ("gitlab-deploy-or-runner-token", "glrt-", mixed(20)),
        ("google-oauth-access-token", "ya29.", mixed(20)),
        ("google-oauth-access-token", "ya29.c.", mixed(20)),
        ("google-oauth-client-secret", "GOCSPX-", mixed(28)),
        ("grafana-token", "glc_", mixed(32)),
        (
            "grafana-token",
            "glsa_",
            format!("{}_{}", mixed(32), hex(8)),
        ),
        ("groq-api-key", "gsk_", mixed(52)),
        ("heroku-api-key", "HRKU-AA", mixed(58)),
        ("hugging-face-token", "hf_", mixed(34)),
        ("hugging-face-token", "api_org_", mixed(34)),
        ("linear-api-key", "lin_api_", mixed(40)),
        ("netlify-token", "nfp_", mixed(40)),
        ("notion-token", "ntn_", digits(11) + &mixed(35)),
        ("npm-token", "npm_", mixed(36)),
        ("perplexity-api-key", "pplx-", mixed(48)),
        (
            "postman-api-key",
            "PMAK-",
            format!("{}-{}", hex(24), hex(34)),
        ),
        ("pulumi-token", "pul-", hex(40)),
        ("pypi-token", "pypi-AgEIcHlwaS5vcmc", mixed(50)),
        ("replicate-token", "r8_", mixed(37)),
        (
            "resend-api-key",
            "re_",
            format!("{}_{}", mixed(8), mixed(24)),
        ),
        ("rubygems-api-key", "rubygems_", hex(48)),
        (
            "sendgrid-api-key",
            "SG.",
            format!("{}.{}", mixed(22), mixed(43)),
        ),
        ("sentry-token", "sntryu_", hex(64)),
        ("sentry-token", "sntrys_eyJpYXQiO", mixed(40)),
        ("shopify-token", "shpat_", hex(32)),
        ("shopify-token", "shpca_", hex(32)),
        ("shopify-token", "shppa_", hex(32)),
        ("shopify-token", "shpss_", hex(32)),
        (
            "slack-app-token",
            "xapp-",
            format!("1-{}-{}-{}", upper(11), digits(13), hex(20)),
        ),
        ("stripe-test-key", "sk_test_", mixed(16)),
        ("stripe-test-key", "rk_test_", mixed(16)),
        ("supabase-secret-key", "sb_secret_", mixed(31)),
        ("supabase-secret-key", "sbp_", hex(40)),
        ("tavily-api-key", "tvly-", mixed(32)),
        ("tavily-api-key", "tvly-dev-", mixed(32)),
        (
            "telegram-bot-token",
            "",
            format!("{}:A{}", digits(10), mixed(34)),
        ),
        ("vault-token", "hvs.", mixed(24)),
        ("vault-token", "hvb.", mixed(90)),
        ("vercel-token", "vcp_", mixed(56)),
        ("vercel-token", "vci_", mixed(56)),
        ("vercel-token", "vca_", mixed(56)),
        ("vercel-token", "vcr_", mixed(56)),
        ("vercel-token", "vck_", mixed(56)),
    ];
    for (id, prefix, rest) in &cases {
        let token = format!("{prefix}{rest}");
        let text = format!("use {token} here");
        let scan = SCANNER.scan(&text);
        assert_eq!(scan.redact("****"), "use **** here", "{id} {prefix}");
        assert!(scan.findings().iter().any(|f| f.rule_id == Some(id)
            && f.category == Category::ProviderToken
            && f.detector == Detector::Rule));

        let short = format!("use {} here", &token[..token.len() - 1]);
        assert!(
            SCANNER.scan(&short).is_clean(),
            "{id} {prefix} is too short"
        );
    }
    for name in ["services", "workflows", "triggers"] {
        let link = |len| format!("see https://hooks.slack.com/{name}/{} here", mixed(len));
        assert_eq!(
            SCANNER.scan(&link(40)).redact("****"),
            format!("see https://hooks.slack.com/{name}/**** here")
        );
        assert!(SCANNER.scan(&link(39)).is_clean());
    }
    // one repeated character
    check_unchanged(&["see hvs.aaaaaaaaaaaaaaaaaaaaaaaa"]);
    check_unchanged(&["see gldt-aaaaaaaaaaaaaaaaaaaa"]);
}

#[test]
fn redacted_text_has_no_new_finding() {
    let text = key(
        "<BEGIN>\n<L1>\n<END>\n<L1> # x\n<L2>\n<END>\nsee a://u:abc@h/x\nBearer Zx9Q2mLkP0wEr5Ty8UiO\n",
    );
    for marker in ["****", "[REDACTED: secret]"] {
        let redacted = SCANNER.scan(&text).redact(marker).into_owned();
        assert_eq!(redacted.matches(marker).count(), 5, "{redacted}");
        assert!(SCANNER.scan(&redacted).is_clean(), "{redacted}");
    }
}

/// Each text would take minutes if every mark or link read the rest of it again.
#[test]
fn many_marks_and_links_take_linear_time() {
    for unit in [
        "<BEGIN>",
        "<BEGIN>\n",
        "<END>\n",
        "<L1> # x\n",
        "://a:b",
        "://a:b/c",
        "eyAAAAAAAAAAAA.",
        "bearer ",
    ] {
        let unit = key(unit);
        for (before, after) in [("", ""), ("<BEGIN>\n", ""), ("", "\n<END>"), ("", "@@")] {
            let text = key(before) + &unit.repeat(300_000 / unit.len()) + &key(after);
            SCANNER.scan(&text);
        }
        let text = unit.repeat(150_000 / unit.len()) + &"@".repeat(150_000);
        SCANNER.scan(&text);
    }
}
