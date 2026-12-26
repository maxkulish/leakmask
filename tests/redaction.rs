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
