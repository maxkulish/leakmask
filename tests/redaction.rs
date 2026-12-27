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

/// Numbers, links, type names, branch names and calls are not secrets.
#[test]
fn harmless_text_stays() {
    for text in [
        // numeric id
        "cabinet_id: 1234567890123456",
        // link
        "Link: https://example.com/a/b",
        // code identifier
        "component = CampaignOverviewTable",
        "component = CampaignOverviewTable;",
        "Link: https://example.com/a/CampaignOverviewTable",
        "Link: https://q7.dev/a?next=/Workflow/ProjectDashboard/SummaryView",
        "Link: https://q7.dev/Workflow/Board?campaign=1234567890123456",
        "Link: https://q7.dev/Workflow/Board?ids=a1:b2:c3:d4:Panel:Quick",
        "Link: https://q7.dev/Workflow/Board/2026-12-28",
        "Link: https://q7.dev/Workflow/Board/commit/1a2b3c4",
        "Link: https://q7.dev/a/uB4kM9.pT6wR.river/lamp?x=field",
        "Link: https://q7.dev/a/uB4kM9.garden.pT6wR2/lamp",
        "Link: https://q7x.k8s.a1b.x86.dev/Workflow/Board",
        // links with escapes and with many short parts
        "Link: https://q7.dev/wiki/%D0%9A%D0%B8%D1%97%D0%B2_%D0%9A%D0%B8%D1%97%D0%B2",
        "Link: https://q7.dev/wiki/%FF%FF%FF%FF_Workflow_Board",
        "Link: https://q7.dev/abs/2102.09692/Workflow/Board",
        "Link: https://q7.dev/Board/garden71/stone42/river8/lamp",
        "Link: https://q7.dev/a/b/blob/v1.2.3/db/io.rs#L10-L20",
        "Link: https://github.com/q7/lamp/blob/dev/src/lib.rs#L12-L56",
        // a long link with a random host, with the full id of a commit, and with a
        // short random part
        "Link: https://ub4km9pt6wr2hj8s.example.com/api/integrations/webhooks/production/services",
        "Link: https://example.com/api/v1/integrations/webhooks/commit/5f2c8a1e9b0d4c7f6a3e8b1d2c5f9a0e1b7d3c6a",
        "Link: https://example.com/api/v1/integrations/webhooks/production/uB4kM9.pT6wR2",
        "Link: https://example.com/api/v1/integrations/webhooks/production/terms-of-service",
        // number after a sensitive name
        "max_tokens: 1000000000",
        "max_tokens = 1000000000;",
        r#"{"max_tokens": "1000000000"}"#,
        // branch name
        "sk-refactor-the-login-page-flow",
        // function call
        "let token = lexer.next_token();",
        "token = self.lexer.next_token(ctx);",
        "x auth = OauthBridgeModule5xyz::login();",
    ] {
        check(&[(text, text)]);
    }
}

/// Words joined by signs, dates, and paths and numbers after a sensitive name.
#[test]
fn names_paths_code_and_dates_stay() {
    for text in [
        "status = workflow_started_twice",
        "status = workflow_internationally_shared",
        "status = workflow_started_twice2,",
        "path = docs/reviews/2026-report.md",
        "file: src/redaction/entropy.rs:128-140",
        "button = add-new-row-button-Width",
        "files = Vec<IgnorePattern>",
        "    std::fs::write(root.join(\"a\"))",
        "kind = RequestKind::DefaultTimeout",
        "note = \"ключ_от_дома_клиента\"",
        // dates
        "created_at: 2026-12-28T19:45:37Z",
        "created_at = \"2026-12-28T19:45:37.845Z\"",
        // rare pairs of letters, but not enough of them close together
        "name = webJobKeyQueueView",
        "path = docs/plans/workflow_review.toml",
        "name = windows_x86_64_gnullvm",
        // two numbers with common pairs between them, one number, short numbers,
        // years and a date
        "branch = clo-594-gro-817-review",
        "branch = clo-595-gxd-panel-review",
        "branch = lamp-48-gxd-2-river-field",
        "name = lamp-1987-gxd-73-river",
        "name = lamp-2026-gxd-73-river",
        "name = lamp-2026-12-27-gxd-review-81",
        "name = 2026-12-27-gxd-27-river-lamp",
        "name = lamp-2026-12-27-14-30-gxd-review",
        "name = garden-24.04-gxd-river",
        "name = garden-1042-24-gxd-river",
        // after a sensitive name
        "max_tokens = 1_000_000_000;",
        "f(max_tokens: 1_048_576)",
        "let token = TokenKind::Identifier;",
        "use crate::token::TokenStream;",
    ] {
        check(&[(text, text)]);
    }
}

/// Secrets that look like the harmless text above.
#[test]
fn secrets_in_the_form_of_harmless_text_are_replaced() {
    check(&[
        // a number after a password name
        ("password: 12345678", "password: ****"),
        (
            r#"{"token_secret": "12345678"}"#,
            r#"{"token_secret": "****"}"#,
        ),
        // only letters after a sensitive name
        ("password = CampaignOverview", "password = ****"),
        // closing signs inside the quotes belong to the value
        (r#"API_KEY="826413;)""#, r#"API_KEY="****""#),
        (r#"{"token":"56827190]"}"#, r#"{"token":"****"}"#),
        (r#"LOGIN="6590862979893011;)""#, r#"LOGIN="****""#),
        (r#"PWD_TOKEN="5957979032466470""#, r#"PWD_TOKEN="****""#),
        (
            r#"{"pwd_token":"5957979032466470"}"#,
            r#"{"pwd_token":"****"}"#,
        ),
        // a number is only the first part of the value
        (r#"id = "1234567890123456'hunter2'""#, r#"id = "****""#),
        // a random value in a long readable link
        (
            "Hook: https://example.com/api/v1/integrations/webhooks/production?sig=5f2c8a1e9b0d4c7f6a3e8b1d2c5f9a0e",
            "Hook: ****",
        ),
        (
            "Hook: https://example.com/api/v1/integrations/webhooks/production/Zx9Q2mLkP0wEr5Ty8UiO",
            "Hook: ****",
        ),
        (
            "Hook: https://example.com/api/v1/integrations/webhooks/production/garden7stone4lamprive",
            "Hook: ****",
        ),
        (
            "Hook: https://example.com/api/v1/integrations/webhooks/production/k7q2x9m4z8w3r6t1y5u0p7s2d9f4g8h3j6l1c5v0",
            "Hook: ****",
        ),
        (
            r#"Hook: "https://example.com/api/v1/integrations/webhooks/production?ids=1,2&sig=Zx9Q2mLkP0wEr5Ty8UiO""#,
            r#"Hook: "****""#,
        ),
        // base64 with escaped signs
        (
            "Hook: https://example.com/api/v1/integrations/webhooks/production?sig=uB4kM9p%2BT6wR2h%2F",
            "Hook: ****",
        ),
        (
            "Hook: https://example.com/api/v1/integrations/webhooks/production/uB4kM9p%2BT6wR2h%2F",
            "Hook: ****",
        ),
        // a signature in the form of the full id of a commit
        (
            "Hook: https://example.com/api/v1/integrations/webhooks/production?sig=5f2c8a1e9b0d4c7f6a3e8b1d2c5f9a0e1b7d3c6a",
            "Hook: ****",
        ),
        (
            "Hook: https://example.com/api/v1/integrations/webhooks/production#5f2c8a1e9b0d4c7f6a3e8b1d2c5f9a0e1b7d3c6a",
            "Hook: ****",
        ),
        // a value that starts like a line of code
        (
            "Hook: https://example.com/api/v1/integrations/webhooks/production#L10&sig=5f2c8a1e9b0d4c7f6a3e8b1d2c5f9a0e1b7d3c6a",
            "Hook: ****",
        ),
        (
            "Hook: https://example.com/api/v1/integrations/webhooks/production#L1-5f2c8a1e9b0d4c7f6a3e8b1d2c5f9a0e1b7d3c6a",
            "Hook: ****",
        ),
        (
            "Hook: https://example.com/api/v1/integrations/webhooks/production#L7kQ2xR9mZ4wT6yB",
            "Hook: ****",
        ),
        // a random value that signs split into parts of less than 8 characters
        ("Hook: https://q7.dev/lamp/uB4kM9.db.pT6wR2/lamp", "Hook: ****"),
        ("Hook: https://q7.dev/lamp/uB4kM9.pT6wR2/lamp", "Hook: ****"),
        ("Hook: https://q7.dev/a?sig=uB4kM9!pT6wR2!hJ8sL3", "Hook: ****"),
        ("Hook: https://q7.dev/lamp/uBaMeT.oTaReN/Panel42", "Hook: ****"),
        ("Hook: https://q7.dev/a/xkqzvb.wjtrpf.gdhkxb", "Hook: ****"),
        ("Hook: https://q7.dev/a?sig=hant.mure.lopi.sate", "Hook: ****"),
        ("Hook: https://q7.dev/a/GXD-1234/river-5678", "Hook: ****"),
        // a part of 8 or more characters that breaks only another condition
        ("Hook: https://q7.dev/Board/Panel98/angstroms", "Hook: ****"),
        ("Hook: https://q7.dev/a/Gardenorange1987+Dragonriver", "Hook: ****"),
        // links with a random part, with a hash and with a login
        (
            "Hook: https://q7.example/v1/aBoKeLuMiTaRoZeNuPi",
            "Hook: ****",
        ),
        ("Hook: https://q7.example/v1/kanerilotasomine", "Hook: ****"),
        (
            "Hook: https://q7.example/x?sig=c14a2a6a66c466652426ac7c33004ccc&v=Zk4Lm8-QPnR",
            "Hook: ****",
        ),
        (
            "Hook: https://q7.example/x/bhafzuB-9mukxy-zavpyknew",
            "Hook: ****",
        ),
        (
            "Hook: https://q7.dev/a?sig=account_restolanipudev42",
            "Hook: ****",
        ),
        (
            "Hook: https://Q7.dev/B98?WZ=36&sig=account_access_code_restolanipudby42",
            "Hook: ****",
        ),
        ("Hook: https://q7.dev/a?sig=hanzubero_mukelpi", "Hook: ****"),
        (
            "Hook: https://q7.dev/a?sig=5bc95e.e44d6b.6d2a10",
            "Hook: ****",
        ),
        (
            "Hook: https://q7.dev/a?sig=Vx3kQ9b/Zp7wR2t/mK5h%3D",
            "Hook: ****",
        ),
        // signs between short parts
        (
            "Hook: https://q7.example/h?code=tNuhwMgl3dA.N-VAAlVSvlM",
            "Hook: ****",
        ),
        (
            "Hook: https://q7.example/h?sig=Vx3kQ9b/Zp7wR2t/mK5hL8c/Yd4==",
            "Hook: ****",
        ),
        (
            "Hook: https://q7.example/h/aqgqjI8luyEjvK/VezXQWA==",
            "Hook: ****",
        ),
        (
            "Hook: https://q7.example/h?url.sig=VN/1Z2GMQIu/wUK9PdHBibEGQSk=;",
            "Hook: ****",
        ),
        (
            "Hook: https://hooks.example.com/services/T01234567/AbCd1fGh2jKlMn3pQrStUvWx",
            "Hook: ****",
        ),
        (
            "Hook: https://q7.example/v1/hook_0123456789abcdef0123456789abcdef/zK4",
            "Hook: ****",
        ),
        (
            "DB_URL=postgres://user:hunter2x@db.example/app",
            "DB_URL=****",
        ),
        ("DSN: https://a1b2c3d4@sentry.example/1234567", "DSN: ****"),
        (
            "Repo: git+https://a1b2c3d4e5f6@git.example/team/app@v1.2",
            "Repo: ****",
        ),
        (
            "Hook: https://q7.example/Hx/hook_1b4e28ba-2fa1-41d2-883f-0016d3cca427/zK4w",
            "Hook: ****",
        ),
        // a call with the secret in its arguments
        (
            r#"password = Secret::new("hunter2hunter2")"#,
            r#"password = ****")"#,
        ),
        (
            "let token = lexer.next(password=abcdefgh);",
            "let token = ****);",
        ),
        // more than a call
        ("password=a.b(c)Zx9Q2mLkP0wEr5Ty", "password=****"),
        ("DB_PASSWORD=Tr.ub4(dour&3xyzLONG", "DB_PASSWORD=****"),
    ]);
}

/// Values that break one condition of the words, paths, dates and numbers above.
/// Their pairs of letters are common, except in the cases for rare pairs, so that
/// only the named condition hides them.
#[test]
fn values_that_only_resemble_words_are_replaced() {
    for text in [
        // a sign, but not between two words
        "SETTING={sidebarCollapsedPanel}",
        "SETTING=2026/sidebarCollapsed",
        // a sign of a login, a link or encoded text
        "SETTING=river:stone_garden",
        "SETTING=river@stone_garden",
        "SETTING=river=stone_garden",
        "SETTING=river+stone_garden",
        "SETTING=river%stone_garden",
        // short runs in short parts, and a long number
        "SETTING=aB-dE-gH-Kx-mNo-Rt",
        "SETTING=release_20261_river",
        "SETTING=src/river/stone.rs:123456",
        // a number after a name that is not a file
        "SETTING=stone-garden:48213",
        "SETTING=stone.garden:48213",
        "SETTING=stone-river.lamp:48213",
        "SETTING=team/stone.garden:48213",
        "SETTING=stone-garden::4821",
        // only letters, in short runs and with five consonants in a row
        "SETTING=aBoKeLuMiTaRoZeNuPi",
        "SETTING=aBoKeLuMiTaRoZeNuPi;",
        "SETTING=sidebarAngstromsPanel",
        // only letters of one case, or with one capital letter
        "SETTING=kanerilotasomine",
        "SETTING=KANERILOTASOMINE;",
        "SETTING=Kanerilotasomine",
        "SETTING=kanerilotasomin;",
        "SETTING=йцукенгшщзхфывапр",
        "SETTING=kanerilötasomine",
        // the same beside a word
        "SETTING=app_kanerilotasomine",
        "SETTING=app-KANERILOTASOMINE",
        "SETTING=kanerilotasomine_app",
        "SETTING=app_йцукенгшщзхфывапр",
        "SETTING=app_йцукенгШЩЗХФЫВАП",
        // rare pairs of letters: in one group, in capital letters, after readable
        // words, in several short groups and in a link
        "SETTING=app_hbazenkncico",
        "SETTING=APP_LUOMGEQNSEPU",
        "SETTING=customer_database_pubnakiahlry",
        "SETTING=river_uoeUoeLamp",
        "SETTING=osty-yowt-reoog-yanb-xkme",
        "SETTING=https://q7.example/h/ujohbwiqkoje",
        // words in other scripts have no check of their letters
        "SETTING=СиняРічкаТихий);",
        "SETTING=garüsoti-ßvelamure",
        "SETTING=сУшпів-ЬБйїяйР-КСЖвУшпі",
        // a long number beside a word
        "SETTING=48213sidebarPanelLamp",
        // a readable prefix before a random part
        "SETTING=garden-service_k7Qx9Z",
        "SETTING=garden_service_stone_qWeRtZ",
        "SETTING=docs_fixup2026worm",
        // letters and digits in two parts, and a word with five consonants in
        // a row
        "SETTING=river7-stone_garden-lamp4",
        "SETTING=garden_river_angstroms",
        // groups of the same length
        "SETTING=hanteb-mukero-savpil",
        "SETTING=hant-mure-lopi-sate",
        "SETTING=lat-der-min-sel-pro",
        "SETTING=ключhafzuB-9mukxy-zavpyk",
        "SETTING=app-hanteb-mukero-savpil",
        "SETTING=hanteb-mukero-savpil-prod",
        "SETTING=app-hant-mure-lopi-sate",
        // a passphrase after the name of one
        "SMTP_PASS=quick-horse-battery-lamp",
        "SMTP_PASS=BlueRiverStoneLamp",
        "SMTP_PASS=4821374950162738",
        "DB_PWD=blue.river.stone.lamp",
        "credentials: blue_river_stone_lamp",
        "WALLET_SEED=blue-river-stone-lamp",
        "MNEMONIC=blue-river-stone-lamp",
        "RECOVERY_PHRASE=blue-river-stone-lamp",
        // not a date
        "SETTING=2026-13-28T19:45:37Z",
        // two numbers with rare pairs of letters between them
        "SETTING=ABC-1234-XYZ-5678",
        "SETTING=lamp-48-gxd-73-river",
        "SETTING=lamp-48-gxd-20-river",
        "SETTING=qiv-8134-uli-4253",
        // rare pairs only after both numbers, neighbouring numbers, and letters and
        // a number in one part
        "SETTING=lamp-481-river-734-gxd",
        "SETTING=gxd-1234-5678-river",
        "SETTING=gxd-7-1234-river-5678",
        "SETTING=lamp-GXD1234-river-5678",
        // numbers after a sensitive name
        "password: 12_345_678",
        "x DB_PASSWORD=12_345_678",
        "f(client_secret: 12_345_678",
        "token: 12345_678",
        "token: 12_34_56_78",
        // paths after a sensitive name
        "token = Kind::k7Qx9ZmLp2",
        "token = river:Identifier",
        "password::____________",
        "password=:riverstone",
        "password:\u{a0}:riverstone",
        "token = \"TokenKind::Identifier\"",
    ] {
        let sep = text.find(['=', ':']).unwrap() + 1;
        let start = text.len() - text[sep..].trim_start().trim_start_matches('"').len();
        let end = if text.ends_with('"') { "\"" } else { "" };
        check(&[(text, &format!("{}****{end}", &text[..start]))]);
    }
}

/// Each value here reaches the end of the text. Reading every one of them again
/// would take minutes instead of a moment.
#[test]
fn many_names_in_one_long_line_take_linear_time() {
    let scanner = Scanner::new().unwrap();
    for unit in [
        "token:",
        "!auth=Zx9Q2mLkP0wEr5Ty8UiO",
        "token:\\\"",
        "token:a.b(",
        "token:a::",
        "token::",
    ] {
        let text = unit.repeat(300_000 / unit.len()) + "\"x";
        assert!(!scanner.scan(&text).is_clean(), "{unit}");
    }
}
