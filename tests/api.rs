//! The public API as a consumer uses it.

use leakmask::{Category, Detector, Scanner};

const GITHUB: &str = concat!("ghp", "_0123456789abcdefghijklmnopqrstuvwxyz");
const MARKER: &str = "****";

const ACME_RULES: &str = r#"
[[rules]]
id = "acme-key"
regex = 'acme_[0-9a-f]{12}'
"#;

fn scanner() -> Scanner {
    Scanner::new().unwrap()
}

#[test]
fn a_finding_names_its_pass_category_and_rule() {
    let scanner = scanner();
    let cases = [
        (
            GITHUB,
            Category::ProviderToken,
            Detector::Rule,
            Some("github-token"),
        ),
        (
            "password=abcdefgh",
            Category::NamedCredential,
            Detector::NamedAssignment,
            None,
        ),
        (
            "x password=abcdefgh",
            Category::NamedCredential,
            Detector::Keyword,
            None,
        ),
        (
            "GITLAB=3cjcjg988jrskbxx",
            Category::HighEntropy,
            Detector::EntropyAssignment,
            None,
        ),
        (
            "auth: Zx9Q2mLkP0wEr5Ty8UiO",
            Category::NamedCredential,
            Detector::Rule,
            Some("generic-api-key"),
        ),
        (
            "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEA",
            Category::PrivateKey,
            Detector::Rule,
            Some("private-key"),
        ),
        (
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.Zx9Q2mLk",
            Category::JsonWebToken,
            Detector::Rule,
            Some("json-web-token"),
        ),
        (
            "Bearer Zx9Q2mLkP0wEr5Ty8UiO",
            Category::BearerToken,
            Detector::Rule,
            Some("bearer-token"),
        ),
        (
            "see postgres://app:abc@db.example.com",
            Category::LinkPassword,
            Detector::Rule,
            Some("link-password"),
        ),
    ];
    for (text, category, detector, rule_id) in cases {
        assert!(
            scanner
                .scan(text)
                .findings()
                .iter()
                .any(|f| f.category == category && f.detector == detector && f.rule_id == rule_id),
            "{category:?} {detector:?} {rule_id:?} missing: {:?}",
            scanner.scan(text)
        );
    }
}

#[test]
fn application_rule_finds_what_no_other_detector_finds() {
    let text = "see acme_0123456789ab";
    assert!(scanner().scan(text).is_clean());

    let custom = Scanner::builder().rules_toml(ACME_RULES).build().unwrap();
    let scan = custom.scan(text);
    assert_eq!(scan.findings().len(), 1);
    assert_eq!(scan.findings()[0].rule_id, Some("acme-key"));
    assert_eq!(scan.findings()[0].category, Category::Custom);
    assert_eq!(scan.redact(MARKER), "see ****");
    assert!(
        !custom.scan(GITHUB).is_clean(),
        "built-in rules stay active"
    );
}

#[test]
fn without_builtin_rules_only_the_provider_rules_are_off() {
    let custom = Scanner::builder()
        .without_builtin_rules()
        .rules_toml(ACME_RULES)
        .build()
        .unwrap();
    assert_eq!(custom.rule_count(), 1);
    assert!(custom.scan(GITHUB).is_clean());
    assert!(!custom.scan("acme_0123456789ab").is_clean());
    assert!(!custom.scan("password=abcdefgh").is_clean());
    assert!(!custom.scan("GITLAB=3cjcjg988jrskbxx").is_clean());
}

#[test]
fn reject_counts_merged_secrets() {
    let text = format!("token={GITHUB}\nAWS=AKIAABCDEFGHIJKLMNOP\n");
    let scanner = scanner();
    assert!(scanner.scan(&text).findings().len() > 2);
    let err = scanner.reject(&text).unwrap_err();
    assert_eq!(err.count, 2);
    assert_eq!(
        err.to_string(),
        "the text contains 2 credential-like value(s)"
    );
}

#[test]
fn retain_removes_a_finding_before_the_merge() {
    let scanner = scanner();
    let mut scan = scanner.scan("GITLAB=3cjcjg988jrskbxx\npassword=abcdefgh");
    scan.retain(|f| f.detector != Detector::EntropyAssignment);
    assert_eq!(
        scan.redact(MARKER),
        "GITLAB=3cjcjg988jrskbxx\npassword=****"
    );
}

/// The policy of an application in the text has no effect here.
#[test]
fn allow_comments_and_diff_headers_do_not_suppress_detection() {
    let scanner = scanner();
    let secrets = [GITHUB, "password=abcdefgh", "GITLAB=3cjcjg988jrskbxx"];
    let headers = [
        "diff --git a/fixtures/x b/fixtures/x\n",
        "diff --git a/Cargo.lock b/Cargo.lock\n--- a/Cargo.lock\n+++ b/Cargo.lock\n",
        "@@ -1 +1 @@\n",
        "# gcm:allow\n",
    ];
    for secret in secrets {
        for header in headers {
            assert!(
                !scanner.scan(&format!("{header}{secret}")).is_clean(),
                "{header:?}"
            );
        }
        for comment in ["# gcm:allow", "// gcm:allow", "# gitleaks:allow", "# nosec"] {
            assert!(
                !scanner.scan(&format!("{secret} {comment}")).is_clean(),
                "{comment:?}"
            );
        }
    }
    for prefix in ["+++ ", "--- ", "@@ ", "index "] {
        assert!(
            !scanner
                .scan(&format!("{prefix}password=abcdefgh"))
                .is_clean(),
            "{prefix:?}"
        );
    }
}

#[test]
fn diagnostics_do_not_contain_the_scanned_text() {
    let scanner = scanner();
    let text = "password=abcdefgh";
    let shown = format!(
        "{:?} {:?} {:?} {}",
        scanner,
        scanner.scan(text),
        scanner.reject(text),
        scanner.reject(text).unwrap_err()
    );
    assert!(!shown.contains("abcdefgh"), "{shown}");
    assert!(!shown.contains("password"), "{shown}");
}

#[test]
fn ranges_stay_on_char_boundaries() {
    let scanner = scanner();
    let parts = [
        "ключ",
        "🔐",
        "é",
        "password=",
        "пароль: ",
        "\"",
        "'",
        ",",
        " ",
        "\n",
        "abcdefgh",
        GITHUB,
    ];
    let mut seed = 7u64;
    for _ in 0..5_000 {
        let mut text = String::new();
        for _ in 0..8 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            text.push_str(parts[(seed % parts.len() as u64) as usize]);
        }
        for finding in scanner.scan(&text).findings() {
            assert!(text.get(finding.range.clone()).is_some());
        }
        scanner.scan(&text).redact(MARKER);
    }
}

#[test]
fn ordinary_messages_stay_unchanged() {
    let scanner = scanner();
    for text in [
        "Добрый день! Не могу войти в кабинет, пишет ошибку. Подскажите, что делать?",
        "Доброго дня! Не приходить звіт за листопад, перевірте, будь ласка.",
        "Hello, the dashboard shows an empty chart for November. Can you check it?",
        "id = 550e8400-e29b-41d4-a716-446655440000",
    ] {
        assert_eq!(scanner.scan(text).redact(MARKER), text);
    }
}

#[test]
fn one_scanner_serves_many_threads() {
    let scanner = scanner();
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| assert!(!scanner.scan(GITHUB).is_clean()));
        }
    });
}
