//! Confirmed defects of version 0.2. All of them hide harmless text.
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
