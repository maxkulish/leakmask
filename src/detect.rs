//! Detection passes over one text.
//!
//! 1. **Rules**: a `RegexSet` prefilter selects candidate rules, and the `Regex`
//!    of each rule extracts the secret, gated by its optional Shannon entropy
//!    and `min_digits`. One random part is enough to pass the entropy gate. For a
//!    private key and the password of a link, the pattern finds only the start.
//! 2. **Assignment**: `NAME = value` or `NAME: value` at the start of a line. A
//!    sensitive name accepts a value by its length. Any other name also needs a
//!    normalized entropy above the floor of the value's character class. UUIDs,
//!    hashes, numbers, dates, plain words, words joined by signs and links without
//!    a random part are left out.
//! 3. **Keyword**: each sensitive word in a line, followed by `=` or `:`. A value of
//!    only digits without quotes is left out after every name.
//!
//! After a sensitive name, a call and a `::` path in program code are left out. A
//! number is left out unless the name contains `secret` or a word of a passphrase.
//!
//! No pass reads a path, a diff header or an allow comment.

use std::borrow::Cow;
use std::ops::Range;
use std::sync::OnceLock;

use regex::Regex;

use crate::entropy::{has_random_part, normalized_entropy, Charset};
use crate::key::key_text;
use crate::link::Passwords;
use crate::rules::RuleSet;
use crate::scan::{Category, Detector, Finding};
use crate::value::{is_call, quoted, Unquoted, CLOSING};
use crate::words::{
    has_mixed_parts, is_date, is_path, is_readable, is_split_random, is_type_name, is_words,
};

/// Minimum value length before the generic detector computes entropy.
const GENERIC_MIN_LEN: usize = 16;
/// Shorter values are still accepted when the identifier is a sensitive
/// keyword (keyword fast path), down to this floor.
const KEYWORD_MIN_LEN: usize = 8;

/// A random value in a link can have signs that split it into parts, so shorter
/// parts count.
const LINK_PART_MIN_LEN: usize = 8;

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

/// Identifier substrings that keep words and numbers hidden, because a passphrase
/// or a PIN has the same form.
const PASSPHRASE_KEYWORDS: &[&str] = &["pass", "pwd", "credential", "seed", "mnemonic", "phrase"];

/// The findings of all passes, unsorted and with overlaps.
pub(crate) fn findings<'a>(text: &str, rules: &'a RuleSet) -> Vec<Finding<'a>> {
    let mut out = Vec::new();
    rule_findings(text, rules, &mut out);
    line_findings(text, &mut out);
    out
}

fn rule_findings<'a>(text: &str, rules: &'a RuleSet, out: &mut Vec<Finding<'a>>) {
    for rule in rules.matching(text) {
        let mut push = |range| {
            out.push(Finding {
                range,
                category: rule.category,
                detector: Detector::Rule,
                rule_id: Some(&rule.id),
            });
        };
        if rule.category == Category::PrivateKey {
            let marks = rule.regex.find_iter(text).map(|mark| mark.range());
            key_text(text, marks).into_iter().for_each(push);
            continue;
        }
        let mut unquoted = Unquoted::new(text, CLOSING);
        let mut passwords = Passwords::new(text);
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
            let range = match rule.category {
                Category::LinkPassword => passwords.read(m.end(), value.contains('@')),
                Category::BearerToken => is_bearer_token(value).then(|| m.range()),
                // The pattern of a named credential finds the start of its value.
                Category::NamedCredential => value_in_quotes(text, m.start()).or_else(|| {
                    let value = unquoted.read(m.start());
                    (!is_code(text, &value)).then_some(value)
                }),
                _ => Some(m.range()),
            };
            range.into_iter().for_each(&mut push);
        }
    }
}

/// Whether the value after `Bearer` can be a token. A name such as
/// `YOUR_ACCESS_TOKEN` and a row of one sign are placeholders.
fn is_bearer_token(value: &str) -> bool {
    let first = value.chars().next();
    !value.chars().all(|c| Some(c) == first) && !is_readable(value)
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

/// The signs inside one part of a link.
const WORD_SIGNS: &[char] = &['-', '_', '%', '~', '+'];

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
        let mut unquoted = Unquoted::new(line, ASSIGNMENT_CLOSING);
        let is_quoted = whole.is_some();
        let value = whole.unwrap_or_else(|| unquoted.read(word.start()));
        let text = &line[value.clone()];
        let harmless = is_number(text, is_quoted) && !can_be_number(&ident)
            || !is_quoted && is_code(line, &value);
        return (text.chars().count() >= KEYWORD_MIN_LEN && !harmless).then_some((
            value,
            Category::NamedCredential,
            Detector::NamedAssignment,
        ));
    }
    let word = word.as_str();
    if word.chars().count() < GENERIC_MIN_LEN || is_structural_fp(word) {
        return None;
    }
    let is_quoted = whole.is_some();
    let value = match whole {
        Some(whole) => {
            let text = &line[whole.clone()];
            let len = text.find(char::is_whitespace).unwrap_or(text.len());
            whole.start..whole.start + len
        }
        None => caps.get(2)?.range(),
    };
    let text = &line[value.clone()];
    let path = link_path(text);
    // A long readable link does not look random as a whole, so its parts count too.
    if !is_disordered(word) && !has_mixed_parts(&path, GENERIC_MIN_LEN) {
        return None;
    }
    let can_be_words = !PASSPHRASE_KEYWORDS.iter().any(|k| ident.contains(k));
    let is_plain = is_type_name(text.trim_end_matches(CLOSING))
        || is_digits(text) && (!is_quoted || is_number(text, true));
    if is_date(text)
        || can_be_words && (is_plain || is_words(text))
        || link_parts(text).is_some_and(|mut parts| !parts.any(is_random))
            && !has_random_query(text)
            && !is_split_random(&path)
    {
        return None;
    }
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
/// follows the next `=` or `:`, if it is long enough and neither a number nor
/// code. After `password` and `secret`, a number counts if it is in quotes or has
/// `_` between its digits.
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
        // The whole name, so `PWD_TOKEN` is the name of a password.
        let before = line[..keyword.start()]
            .trim_end_matches(|c: char| c.is_ascii_alphanumeric() || "_.-".contains(c));
        let name = line[before.len()..sep].to_ascii_lowercase();
        // The opening quote counts, so a quoted value needs one character less.
        let (value, min, harmless) = match quoted(line, start) {
            Some(value) => {
                let harmless = is_number(&line[value.clone()], true) && !can_be_number(&name);
                (value, KEYWORD_MIN_LEN - 1, harmless)
            }
            None => {
                let value = unquoted.read(start);
                let text = &line[value.clone()];
                let harmless = is_digits(text)
                    || is_number(text, false) && !can_be_number(&name)
                    || is_code(line, &value);
                (value, KEYWORD_MIN_LEN, harmless)
            }
        };
        if line[value.clone()].chars().take(min).count() == min && !harmless {
            values.push(value);
        }
    }
    values
}

fn ident_is_sensitive(ident: &str) -> bool {
    SENSITIVE_KEYWORDS.iter().any(|k| ident.contains(k))
}

/// Whether a number after this lowercase name can be a secret. After `token` and
/// the key names it is a limit or an id, such as `max_tokens`.
fn can_be_number(name: &str) -> bool {
    name.contains("secret") || PASSPHRASE_KEYWORDS.iter().any(|k| name.contains(k))
}

/// Whether the unquoted value in this range is a call or a `::` path.
fn is_code(text: &str, range: &Range<usize>) -> bool {
    let value = &text[range.clone()];
    is_call(value) || is_path(text, value, range.start)
}

/// Only digits, with or without closing signs after them.
fn is_digits(value: &str) -> bool {
    let rest = value.trim_start_matches(|c: char| c.is_ascii_digit());
    rest.len() < value.len() && rest.chars().all(|c| CLOSING.contains(&c))
}

/// Only digits, or groups of three digits as in `1_048_576`. Closing signs after
/// them belong to a quoted value, but not to an unquoted one.
fn is_number(value: &str, is_quoted: bool) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    let closing: &[char] = if is_quoted { &[] } else { CLOSING };
    RE.get_or_init(|| Regex::new("^(?:[0-9]+|[0-9]{1,3}(?:_[0-9]{3})+)$").unwrap())
        .is_match(value.trim_end_matches(closing))
}

fn is_disordered(value: &str) -> bool {
    normalized_entropy(value) >= Charset::classify(value).normalized_floor()
}

/// Whether a part of a link can be a secret. A part of 8 or more characters must
/// be readable, a number or a date. From 16 characters on, the part and each word
/// in it must also be a type name or not look random. Hashes and UUIDs count,
/// because the secret of a webhook link can have that form.
fn is_random(part: &str) -> bool {
    let is_secret =
        |word: &str| word.len() >= GENERIC_MIN_LEN && !is_type_name(word) && is_disordered(word);
    part.len() >= LINK_PART_MIN_LEN
        && !is_digits(part)
        && !is_date(part)
        && (!is_readable(part) || is_secret(part) || part.split(WORD_SIGNS).any(is_secret))
}

/// Whether a link has a long value in its query that is not readable. Each part
/// between its `/` or `.` can be too short for `is_random`.
fn has_random_query(link: &str) -> bool {
    let is_code = |c: char| c.is_ascii_alphanumeric() || "+/=-_.%~".contains(c);
    link.split(['?', '&', '#']).skip(1).any(|field| {
        let value = field.split_once('=').map_or(field, |(_, value)| value);
        let value = value.trim_end_matches(CLOSING);
        value.len() >= GENERIC_MIN_LEN
            && value.chars().all(is_code)
            && !is_digits(value)
            && !is_readable(value)
    })
}

/// The text of a link after its host, empty for other text. An escape such as
/// `%D0` becomes a sign, because it is a letter of another script. An escape of an
/// ASCII sign stays, because base64 has `%2B`, `%2F` and `%3D`. The lines
/// in `#L12-L56` at the end are not two numbers of a code.
fn link_path(link: &str) -> Cow<'_, str> {
    static HARMLESS: OnceLock<Regex> = OnceLock::new();
    let harmless = HARMLESS.get_or_init(|| {
        Regex::new("%[89A-Fa-f][0-9A-Fa-f]|#L[0-9]{1,5}(?:-L[0-9]{1,5})?[^0-9A-Za-z]*$").unwrap()
    });
    let rest = link.split_once("://").map_or("", |(_, rest)| rest);
    let path = rest.find(['/', '?', '#']).map_or("", |at| &rest[at..]);
    harmless.replace_all(path, "%")
}

/// The parts of a link, or `None` for other text and for a link with a login
/// (`scheme://user:password@host`), whose password can be short.
fn link_parts(value: &str) -> Option<impl Iterator<Item = &str>> {
    let (scheme, rest) = value.split_once("://")?;
    let is_scheme = scheme.starts_with(|c: char| c.is_ascii_alphabetic())
        && scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "+.-".contains(c));
    let host = rest.split(['/', '?', '#']).next()?;
    // An unescaped `/` can be a part of the password. An `@` after the host and
    // without a `:` before it belongs to a path.
    let has_login =
        host.contains('@') || rest.rfind('@').is_some_and(|at| rest[..at].contains(':'));
    (is_scheme && !has_login)
        .then(|| rest.split(|c: char| !(c.is_ascii_alphanumeric() || WORD_SIGNS.contains(&c))))
}

/// Canonical UUID (8-4-4-4-12) or pure hex of MD5/SHA-1/SHA-256/git-SHA length.
fn is_structural_fp(value: &str) -> bool {
    (value.len() == UUID_LEN && uuid_re().is_match(value)) || pure_hex_hash(value)
}

const UUID_LEN: usize = 36;

/// A UUID anywhere in a text.
fn uuid_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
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
