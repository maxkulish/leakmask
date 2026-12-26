//! The exact text after redaction.

use leakmask::Scanner;

fn check(cases: &[(&str, &str)]) {
    let scanner = Scanner::new().unwrap();
    for (input, expected) in cases {
        assert_eq!(scanner.scan(input).redact("****"), *expected, "{input}");
    }
}

/// Provider tokens of real length, and tokens that touch other text.
#[test]
fn provider_tokens_are_replaced_whole() {
    check(&[
        // a token directly after a letter of another script
        (
            concat!("ключ", "ghp", "_0123456789abcdefghijklmnopqrstuvwxyz"),
            "ключ****",
        ),
        // Slack bot token of real length
        (
            concat!("xox", "b-123456789012-1234567890123-AbCdEfGhIjKlMnOpQrStUvWx"),
            "****",
        ),
        // Slack user token of real length
        (
            concat!("xox", "p-123456789012-123456789012-1234567890123-0123456789abcdef0123456789abcdef"),
            "****",
        ),
        // GitLab routable token
        (
            concat!("glpat", "-Ab3dE5fG7hJ9kL2mN4pQ6rS8tU1vWxYz0.01.1a2b3c4d5"),
            "****",
        ),
        // repeated characters after an sk- key lower its entropy
        (
            "sk-Ab3dE5fG7hJ9kL2mN4pQ6rS8tU1v____________________________________________________________",
            "****",
        ),
        // repeated characters after an xai- key lower its entropy
        (
            "xai-Ab3dE5fG7hJ9kL2mN4pQaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "****",
        ),
    ]);
}

/// Several names in one line, and a value that starts with a digit.
#[test]
fn every_keyword_value_in_a_line_is_replaced() {
    check(&[
        // a short value after one keyword hides another keyword
        (
            r#"{"token": "x", "password": "hunter2hunter2"}"#,
            r#"{"token": "x", "password": "****"}"#,
        ),
        // the same in the other order
        (
            r#"{"password": "hunter2hunter2", "token": "x"}"#,
            r#"{"password": "****", "token": "x"}"#,
        ),
        // the same without quotes
        (
            "const password=abcdefgh token=x",
            "const password=**** token=x",
        ),
        // one keyword value per line
        (
            r#"{"password":"firstfirst","token":"secondsecond","secret":"thirdthird"}"#,
            r#"{"password":"****","token":"****","secret":"****"}"#,
        ),
        // the same keyword twice in a line
        (
            "a password=firstfirst b password=secondsecond",
            "a password=**** b password=****",
        ),
        // a value inside a line that starts with a digit
        ("x password=1hunter2hunter", "x password=****"),
    ]);
}

/// Both quotes stay, also when they are escaped.
#[test]
fn quotes_stay_and_the_text_between_them_is_replaced() {
    check(&[
        // JSON inside a JSON string
        (
            r#"{"body":"{\"password\":\"hunter2hunter2\"}"}"#,
            r#"{"body":"{\"password\":\"****\"}"}"#,
        ),
        // escaped quote in a JSON password
        (
            r#"{"password": "abcdefgh\"IJKLMNOP"}"#,
            r#"{"password": "****"}"#,
        ),
        // the opening quote is replaced and the closing quote stays
        (
            r#"{"password": "hunter2hunter2"}"#,
            r#"{"password": "****"}"#,
        ),
        // the opening quote counts for the length, as it did in version 0.1
        (r#"password="hunter2""#, r#"password="****""#),
        ("password=hunter2", "password=hunter2"),
        // the first word decides, and the next words of a string stay
        (
            r#"x = "3cjcjg988jrskbxx,3cjc is a key""#,
            r#"x = "**** is a key""#,
        ),
        // a value that only the generic rule finds
        (
            r#"x auth="Zx9Q2mLkP0wEr5Ty8UiO, tail" y"#,
            r#"x auth="****" y"#,
        ),
    ]);
}

/// A sign inside a password does not end it.
#[test]
fn unquoted_values_continue_over_a_sign_inside_them() {
    check(&[
        // an early comma makes the first part too short
        ("DB_PASSWORD=p@ss,w0rd1234", "DB_PASSWORD=****"),
        // comma in a password
        ("password=abcdefgh,IJKLMNOP", "password=****"),
        // bracket in a password
        ("x password=abcdefgh)IJKLMNOP", "x password=****"),
        // semicolon in a password
        ("x password=abcdefgh;IJKL", "x password=****"),
        // quote in a password
        ("password=abcdefgh'IJKL", "password=****"),
        // dot in a value that only the generic rule finds
        ("x auth=Zx9Q2mLkP0wEr5Ty8UiO.tailTAIL99", "x auth=****"),
        // symbol in a value that only the generic rule finds
        ("x passwd=Zx9Q2mLkP0wEr5Ty8UiO!tail", "x passwd=****"),
        // the next argument, and the end of a call
        (
            "f(password=abcdefgh,user=bob); g(token=abcdabcd);",
            "f(password=****,user=bob); g(token=****);",
        ),
        // a brace still ends a value
        ("x {password=abcdefgh}/tail", "x {password=****}/tail"),
    ]);
}

/// Each value here reaches the end of the text. Reading every one of them again
/// would take minutes instead of a moment.
#[test]
fn many_names_in_one_long_line_take_linear_time() {
    let scanner = Scanner::new().unwrap();
    for unit in ["token:", "!auth=Zx9Q2mLkP0wEr5Ty8UiO", "token:\\\""] {
        let text = unit.repeat(300_000 / unit.len());
        assert!(!scanner.scan(&text).is_clean(), "{unit}");
    }
}
