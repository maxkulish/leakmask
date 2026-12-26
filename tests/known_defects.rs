//! Confirmed defects of version 0.1, which has the behaviour of gcm 0.8.8.
//!
//! Each case records what the scanner does now and a proposed correct result. A
//! fix makes its case fail: then move the case to a regression test that
//! asserts the correct result.

use leakmask::Scanner;

struct Case {
    id: &'static str,
    input: &'static str,
    now: &'static str,
    proposed: &'static str,
}

fn check(cases: &[Case]) {
    let scanner = Scanner::new().unwrap();
    for case in cases {
        let out = scanner.scan(case.input).redact("****");
        assert_eq!(out, case.now, "{}: the recorded behaviour changed", case.id);
        assert_ne!(case.now, case.proposed, "{}: this is not a defect", case.id);
    }
}

/// The secret stays fully visible.
#[test]
fn missed_secrets() {
    check(&[
        Case {
            id: "a short value after one keyword hides another keyword",
            input: r#"{"token": "x", "password": "hunter2hunter2"}"#,
            now: r#"{"token": "x", "password": "hunter2hunter2"}"#,
            proposed: r#"{"token": "x", "password": "****"}"#,
        },
        Case {
            id: "the same in the other order",
            input: r#"{"password": "hunter2hunter2", "token": "x"}"#,
            now: r#"{"password": "hunter2hunter2", "token": "x"}"#,
            proposed: r#"{"password": "****", "token": "x"}"#,
        },
        Case {
            id: "the same without quotes",
            input: "const password=abcdefgh token=x",
            now: "const password=abcdefgh token=x",
            proposed: "const password=**** token=x",
        },
        Case {
            id: "one keyword value per line",
            input: r#"{"password":"firstfirst","token":"secondsecond","secret":"thirdthird"}"#,
            now: r#"{"password":"firstfirst","token":"secondsecond","secret":****"}"#,
            proposed: r#"{"password":"****","token":"****","secret":"****"}"#,
        },
        Case {
            id: "the same keyword twice in a line",
            input: "a password=firstfirst b password=secondsecond",
            now: "a password=**** b password=secondsecond",
            proposed: "a password=**** b password=****",
        },
        Case {
            id: "repeated characters after an sk- key lower its entropy",
            input: "sk-Ab3dE5fG7hJ9kL2mN4pQ6rS8tU1v____________________________________________________________",
            now: "sk-Ab3dE5fG7hJ9kL2mN4pQ6rS8tU1v____________________________________________________________",
            proposed: "****",
        },
        Case {
            id: "repeated characters after an xai- key lower its entropy",
            input: "xai-Ab3dE5fG7hJ9kL2mN4pQaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            now: "xai-Ab3dE5fG7hJ9kL2mN4pQaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            proposed: "****",
        },
        Case {
            id: "a value inside a line that starts with a digit",
            input: "x password=1hunter2hunter",
            now: "x password=1hunter2hunter",
            proposed: "x password=****",
        },
        Case {
            id: "JSON inside a JSON string",
            input: r#"{"body":"{\"password\":\"hunter2hunter2\"}"}"#,
            now: r#"{"body":"{\"password\":\"hunter2hunter2\"}"}"#,
            proposed: r#"{"body":"{\"password\":\"****\"}"}"#,
        },
        Case {
            id: "an early comma makes the first part too short",
            input: "DB_PASSWORD=p@ss,w0rd1234",
            now: "DB_PASSWORD=p@ss,w0rd1234",
            proposed: "DB_PASSWORD=****",
        },
        Case {
            id: "a token directly after a letter of another script",
            input: concat!("ключ", "ghp", "_0123456789abcdefghijklmnopqrstuvwxyz"),
            now: concat!("ключ", "ghp", "_0123456789abcdefghijklmnopqrstuvwxyz"),
            proposed: "ключ****",
        },
    ]);
}

/// The end of the secret stays visible.
#[test]
fn partly_visible_secrets() {
    check(&[
        Case {
            id: "Slack bot token of real length",
            input: concat!(
                "xox",
                "b-123456789012-1234567890123-AbCdEfGhIjKlMnOpQrStUvWx"
            ),
            now: "****vWx",
            proposed: "****",
        },
        Case {
            id: "Slack user token of real length",
            input: concat!(
                "xox",
                "p-123456789012-123456789012-1234567890123-0123456789abcdef0123456789abcdef"
            ),
            now: "****89abcdef0123456789abcdef",
            proposed: "****",
        },
        Case {
            id: "GitLab routable token",
            input: concat!("glpat", "-Ab3dE5fG7hJ9kL2mN4pQ6rS8tU1vWxYz0.01.1a2b3c4d5"),
            now: "****6rS8tU1vWxYz0.01.1a2b3c4d5",
            proposed: "****",
        },
        Case {
            id: "comma in a password",
            input: "password=abcdefgh,IJKLMNOP",
            now: "password=****,IJKLMNOP",
            proposed: "password=****",
        },
        Case {
            id: "bracket in a password",
            input: "x password=abcdefgh)IJKLMNOP",
            now: "x password=****)IJKLMNOP",
            proposed: "x password=****",
        },
        Case {
            id: "semicolon in a password",
            input: "x password=abcdefgh;IJKL",
            now: "x password=****;IJKL",
            proposed: "x password=****",
        },
        Case {
            id: "quote in a password",
            input: "password=abcdefgh'IJKL",
            now: "password=****'IJKL",
            proposed: "password=****",
        },
        Case {
            id: "escaped quote in a JSON password",
            input: r#"{"password": "abcdefgh\"IJKLMNOP"}"#,
            now: r#"{"password": ****"IJKLMNOP"}"#,
            proposed: r#"{"password": "****"}"#,
        },
        Case {
            id: "dot in a value that only the generic rule finds",
            input: "x auth=Zx9Q2mLkP0wEr5Ty8UiO.tailTAIL99",
            now: "x auth=****.tailTAIL99",
            proposed: "x auth=****",
        },
        Case {
            id: "symbol in a value that only the generic rule finds",
            input: "x passwd=Zx9Q2mLkP0wEr5Ty8UiO!tail",
            now: "x passwd=****!tail",
            proposed: "x passwd=****",
        },
    ]);
}

/// The secret is hidden, and the text around it breaks.
#[test]
fn broken_output() {
    check(&[Case {
        id: "the opening quote is replaced and the closing quote stays",
        input: r#"{"password": "hunter2hunter2"}"#,
        now: r#"{"password": ****"}"#,
        proposed: r#"{"password": "****"}"#,
    }]);
}

/// Harmless text is replaced.
#[test]
fn over_detection() {
    let unchanged = [
        (
            "numeric id",
            "cabinet_id: 1234567890123456",
            "cabinet_id: ****",
        ),
        ("link", "Link: https://example.com/a/b", "Link: ****"),
        (
            "code identifier",
            "component = CampaignOverviewTable",
            "component = ****",
        ),
        (
            "number after a sensitive name",
            "max_tokens: 1000000000",
            "max_tokens: ****",
        ),
        ("branch name", "sk-refactor-the-login-page-flow", "****"),
        (
            "function call",
            "let token = lexer.next_token();",
            "let token = ****);",
        ),
    ];
    check(&unchanged.map(|(id, input, now)| Case {
        id,
        input,
        now,
        proposed: input,
    }));
}
