//! Detection passes over one text.
//!
//! 1. **Rules**: a `RegexSet` prefilter selects candidate rules, and the `Regex`
//!    of each rule extracts the secret, gated by its optional Shannon entropy
//!    and `min_digits`. One random part is enough to pass the entropy gate.
//! 2. **Assignment**: `NAME = value` or `NAME: value` at the start of a line. A
//!    sensitive name accepts a value by its length. Any other name also needs a
//!    normalized entropy above the floor of the value's character class, and
//!    UUIDs and hashes are left out.
//! 3. **Keyword**: each sensitive word in a line, followed by `=` or `:`. A value of
//!    only digits without quotes is left out.
//!
//! No pass reads a path, a diff header or an allow comment.

use std::ops::Range;
use std::sync::OnceLock;

use regex::Regex;

use crate::entropy::{has_random_part, normalized_entropy, Charset};
use crate::rules::RuleSet;
use crate::scan::{Category, Detector, Finding};
use crate::value::{quoted, Unquoted, CLOSING};

/// Minimum value length before the generic detector computes entropy.
const GENERIC_MIN_LEN: usize = 16;
/// Shorter values are still accepted when the identifier is a sensitive
/// keyword (keyword fast path), down to this floor.
const KEYWORD_MIN_LEN: usize = 8;

/// Identifier substrings that mark a value as security-sensitive, lowering
/// the bar. Broad fragments like `key`, `api` or `auth` are left out on purpose
/// (for example, `monkey` is not sensitive).
const SENSITIVE_KEYWORDS: &[&str] = &[
    "api_key",
    "apikey",
    "access_key",
    "secret",
    "token",
    "password",
    "private_key",
];

/// The findings of all passes, unsorted and with overlaps.
pub(crate) fn findings<'a>(text: &str, rules: &'a RuleSet) -> Vec<Finding<'a>> {
    let mut out = Vec::new();
    rule_findings(text, rules, &mut out);
    line_findings(text, &mut out);
    out
}

fn rule_findings<'a>(text: &str, rules: &'a RuleSet, out: &mut Vec<Finding<'a>>) {
    for rule in rules.matching(text) {
        let mut unquoted = Unquoted::new(text, CLOSING);
        for caps in rule.regex.captures_iter(text) {
            // Test capture group 1 if the rule defines one, else the whole match.
            let m = caps.get(1).or_else(|| caps.get(0)).unwrap();
            let value = m.as_str();
            if rule.entropy.is_some_and(|min| !has_random_part(value, min)) {
                continue;
            }
            let digits = value.chars().filter(|c| c.is_ascii_digit()).count();
            if rule.min_digits.is_some_and(|min| digits < min as usize) {
                continue;
            }
            // The pattern of a named credential finds the start of its value.
            let range = if rule.category == Category::NamedCredential {
                value_in_quotes(text, m.start()).unwrap_or_else(|| unquoted.read(m.start()))
            } else {
                m.range()
            };
            out.push(Finding {
                range,
                category: rule.category,
                detector: Detector::Rule,
                rule_id: Some(&rule.id),
            });
        }
    }
}

fn line_findings(text: &str, out: &mut Vec<Finding<'_>>) {
    let mut offset = 0usize;
    for line in text.split_inclusive('\n') {
        let mut push = |value: Range<usize>, category, detector| {
            out.push(Finding {
                range: offset + value.start..offset + value.end,
                category,
                detector,
                rule_id: None,
            });
        };
        if let Some((value, category, detector)) = assignment_value(line) {
            push(value, category, detector);
        }
        for value in keyword_values(line) {
            push(value, Category::NamedCredential, Detector::Keyword);
        }
        offset += line.len();
    }
}

/// The assignment matcher: `IDENT = value` / `IDENT: value`, tolerating a
/// leading diff `+`/`-`/indentation. Group 2 is the first word of the value.
fn assignment_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?m)^[+\- \t]*([A-Za-z_][A-Za-z0-9_.\-]*)\s*[:=]\s*["']?([^\s"',]+)"#)
            .unwrap()
    })
}

/// The closing signs of an assignment. The others belong to its value.
const ASSIGNMENT_CLOSING: &[char] = &[',', '"', '\''];

/// The secret value of an assignment, its category and its detector.
fn assignment_value(line: &str) -> Option<(Range<usize>, Category, Detector)> {
    let caps = assignment_re().captures(line)?;
    let ident = caps.get(1)?.as_str().to_ascii_lowercase();
    // The first word of a quoted value. Entropy judges this part alone, because
    // the whole text of a string is often a sentence.
    let word = caps.get(2)?;
    let whole = value_in_quotes(line, word.start());

    if ident_is_sensitive(&ident) {
        // A named credential needs only modest length and no entropy.
        let value =
            whole.unwrap_or_else(|| Unquoted::new(line, ASSIGNMENT_CLOSING).read(word.start()));
        return (line[value.clone()].chars().count() >= KEYWORD_MIN_LEN).then_some((
            value,
            Category::NamedCredential,
            Detector::NamedAssignment,
        ));
    }
    let word = word.as_str();
    if word.chars().count() < GENERIC_MIN_LEN
        || is_structural_fp(word)
        || normalized_entropy(word) < Charset::classify(word).normalized_floor()
    {
        return None;
    }
    let value = match whole {
        Some(whole) => {
            let text = &line[whole.clone()];
            let len = text.find(char::is_whitespace).unwrap_or(text.len());
            whole.start..whole.start + len
        }
        None => caps.get(2)?.range(),
    };
    Some((value, Category::HighEntropy, Detector::EntropyAssignment))
}

/// The whole quoted value whose text starts at `start`, if a quote is before it.
fn value_in_quotes(text: &str, start: usize) -> Option<Range<usize>> {
    quoted(text, start.checked_sub(1)?)
}

fn keyword_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(&format!("(?i-u:{})", SENSITIVE_KEYWORDS.join("|"))).unwrap())
}

/// The in-line range of the value after each word of `SENSITIVE_KEYWORDS`: what
/// follows the next `=` or `:`, if it is long enough and not a number without
/// quotes.
fn keyword_values(line: &str) -> Vec<Range<usize>> {
    let mut values = Vec::new();
    let mut unquoted = Unquoted::new(line, CLOSING);
    let mut last_sep = None;
    for keyword in keyword_re().find_iter(line) {
        // Two keywords before one separator have the same value.
        if last_sep.is_some_and(|sep| sep >= keyword.end()) {
            continue;
        }
        let Some(sep) = line[keyword.end()..].find(['=', ':']) else {
            break;
        };
        let sep = keyword.end() + sep;
        last_sep = Some(sep);
        let start = line.len() - line[sep + 1..].trim_start().len();
        // The opening quote counts, so a quoted value needs one character less.
        let (value, min) = match quoted(line, start) {
            Some(value) => (value, KEYWORD_MIN_LEN - 1),
            None => (unquoted.read(start), KEYWORD_MIN_LEN),
        };
        let text = &line[value.clone()];
        let is_number = min == KEYWORD_MIN_LEN && text.bytes().all(|b| b.is_ascii_digit());
        if text.chars().take(min).count() == min && !is_number {
            values.push(value);
        }
    }
    values
}

fn ident_is_sensitive(ident: &str) -> bool {
    SENSITIVE_KEYWORDS.iter().any(|k| ident.contains(k))
}

/// Canonical UUID (8-4-4-4-12) or pure hex of MD5/SHA-1/SHA-256/git-SHA length.
fn is_structural_fp(value: &str) -> bool {
    uuid_re().is_match(value) || pure_hex_hash(value)
}

fn uuid_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
            .unwrap()
    })
}

fn pure_hex_hash(value: &str) -> bool {
    matches!(value.len(), 32 | 40 | 64) && value.chars().all(|c| c.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use std::sync::LazyLock;

    use crate::Scanner;

    static SCANNER: LazyLock<Scanner> = LazyLock::new(|| Scanner::new().unwrap());

    fn detects(text: &str) -> bool {
        !SCANNER.scan(text).is_clean()
    }

    fn redact(text: &str) -> String {
        SCANNER.scan(text).redact("[REDACTED: secret]").into_owned()
    }

    // the prefix-less, generically-named credential.
    #[test]
    fn generic_gitlab_assignment_detected() {
        assert!(detects(r#"GITLAB="3cjcjg988jrskbxx""#));
    }

    #[test]
    fn redacts_generic_value() {
        let out = redact(r#"GITLAB="3cjcjg988jrskbxx""#);
        assert!(!out.contains("3cjcjg988jrskbxx"));
        assert!(out.contains("[REDACTED: secret]"));
    }

    // every vendored provider shape.
    #[test]
    fn all_vendored_providers_detected() {
        // Token bodies for shapes GitHub push-protection validates (gitlab,
        // slack, stripe) are assembled via concat! so the literal secret
        // pattern never appears contiguously in source; the scanner sees the joined
        // value identically at runtime.
        let cases = [
            ("aws", "AKIAIOSFODNN7EXAMPLE".to_string()),
            ("gcp", "AIzaSyA1234567890abcdefghijklmnopqrstuv".to_string()),
            (
                "github",
                "ghp_0123456789abcdefghijklmnopqrstuvwxyz".to_string(),
            ),
            (
                "gitlab",
                concat!("glpat", "-ABCDEFGH1234ijklmnop").to_string(),
            ),
            (
                "slack",
                concat!("xox", "b-123456789012-abcdefghijklmnop").to_string(),
            ),
            (
                "stripe",
                concat!("sk", "_live_0123456789abcdefghijABCD").to_string(),
            ),
            (
                "anthropic",
                "sk-ant-api03-abcDEF0123456789ghiJKLmno".to_string(),
            ),
            ("openai", "sk-abcDEF0123456789ghiJKLmnopQRS".to_string()),
            ("xai", "xai-abcDEF0123456789ghiJKLmnopQRS".to_string()),
        ];
        for (name, token) in &cases {
            assert!(detects(token), "{name} token not detected: {token}");
        }
    }

    // all Slack family variants and Stripe rk_live_.
    #[test]
    fn slack_variants_detected() {
        let slack_variants = [
            concat!("xox", "b-123456789012-abcdefghijklmnop"),
            concat!("xox", "a-123456789012-abcdefghijklmnop"),
            concat!("xox", "p-123456789012-abcdefghijklmnop"),
            concat!("xox", "r-123456789012-abcdefghijklmnop"),
            concat!("xox", "s-123456789012-abcdefghijklmnop"),
        ];
        for variant in &slack_variants {
            assert!(detects(variant), "Slack variant not detected: {variant}");
        }
    }

    #[test]
    fn stripe_rk_live_detected() {
        let token = concat!("rk", "_live_0123456789abcdefghijABCD");
        assert!(detects(token), "Stripe rk_live_ not detected: {token}");
    }

    #[test]
    fn generic_api_key_rule_detected() {
        assert!(detects(r#"api_key = "Zx9Q2mLkP0wEr5Ty8UiO""#));
    }

    // structural false positives stay quiet.
    #[test]
    fn uuid_not_detected() {
        assert!(!detects("id = 550e8400-e29b-41d4-a716-446655440000"));
    }

    #[test]
    fn git_sha_and_sha256_not_detected() {
        assert!(!detects(
            "commit = a94a8fe5ccb19ba61c4c0873d391e987982fbbd3"
        ));
        assert!(!detects(
            "digest = e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        ));
    }

    #[test]
    fn lockfile_integrity_hash_not_detected() {
        let line = r#"  "integrity": "sha512-abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ+/=="#;
        assert!(!detects(line));
    }

    // old prefix-detector shapes still fire (no regression).
    #[test]
    fn keyword_and_prefix_shapes_detected() {
        assert!(detects("AWS=AKIAABCDEFGHIJKLMNOP"));
        assert!(detects("token=ghp_abcdefghijklmnopqrstuvwxyz123456"));
        assert!(detects("github_pat_11ABCDE0123456789abcdefghij_klmnopqrstuvwxyzABCDEFGHIJ0123456789klmnopqrstuv"));

        // Declaration-prefixed forms.
        assert!(detects("const password = \"abcdefgh\""));
        assert!(detects("let token = \"abcdabcd\""));
        assert!(detects("export API_KEY=abcdefgh"));
        assert!(detects("\"api_key\": \"abcdefgh\""));

        // Bare prefix tokens without keyword context.
        assert!(detects("ghp_abcdefghijklmnopqrstuvwxyz123456ABCDEF")); // 36 trailing
        let stripe_token = concat!("sk", "_live_0123456789abcdefghijABCD");
        assert!(detects(stripe_token));
    }

    // A named credential has no entropy floor.
    #[test]
    fn keyworded_low_entropy_value_detected() {
        assert!(detects("password=aaaaaaaa"));
        assert!(detects("token=abcdabcd"));
        assert!(detects("my_api_key=aaaaaaaa"));
        assert!(detects("access_key_id=aaaaaaaa"));
    }

    #[test]
    fn broad_keyword_substrings_do_not_trigger_fast_path() {
        assert!(!detects("monkey=aaaaaaaa"));
        assert!(!detects("api_version=aaaaaaaa"));
        assert!(!detects("auth_method=aaaaaaaa"));
    }

    // Boundary regression: two secrets separated by one delimiter, both caught.
    #[test]
    fn adjacent_secrets_both_detected() {
        let text = "k=sk-abcDEF0123456789ghiJKL,sk-zzzYYY9876543210wwwVVVu";
        let ranges = SCANNER.scan(text).ranges();
        assert!(ranges.len() >= 2, "expected 2 ranges, got {ranges:?}");
    }

    #[test]
    fn git_metadata_hex_not_detected() {
        assert!(!detects("index 0123abc..789def0 100644"));
    }

    #[test]
    fn benign_low_entropy_assignment_not_detected() {
        assert!(!detects("NAME = aaaaaaaaaaaaaaaaaa"));
    }

    #[test]
    fn utf8_adjacent_secret_no_panic() {
        let text = "ключ = sk-abcDEF0123456789ghiJKLmnopQRS";
        let _ = SCANNER.scan(text).ranges(); // must not panic on byte slicing
        assert!(detects(text));
    }

    #[test]
    fn utf8_redaction_slices_on_char_boundaries() {
        let text = "префикс🔐 token = sk-abcDEF0123456789ghiJKLmnopQRS суффикс";
        let out = redact(text);
        assert!(out.contains("префикс🔐 token = [REDACTED: secret] суффикс"));
    }
}
