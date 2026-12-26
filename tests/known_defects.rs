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
    check(&[Case {
        id: "an early comma makes the first part too short",
        input: "DB_PASSWORD=p@ss,w0rd1234",
        now: "DB_PASSWORD=p@ss,w0rd1234",
        proposed: "DB_PASSWORD=****",
    }]);
}

/// The end of the secret stays visible.
#[test]
fn partly_visible_secrets() {
    check(&[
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
