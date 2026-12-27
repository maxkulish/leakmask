//! Harmless text that looks random only to entropy: words joined by signs, and
//! dates.
//!
//! Entropy sees the set of characters, and a long name has many. Their order
//! tells more: a name has long runs of one kind of character, and a random value
//! changes the kind every one or two characters.

use std::sync::OnceLock;

use regex::Regex;

/// The mean length of the runs in readable text.
const MIN_MEAN_RUN: usize = 3;
/// The longest number in readable text. A year has 4 digits.
const MAX_DIGITS: usize = 4;
/// A part of this length must be a word on its own.
const LONG_PART: usize = 6;
/// No long word has this many consonants in a row.
const MAX_CONSONANTS: usize = 5;
/// Random letters of one case have the same form as one long word. In other
/// scripts, letters of both cases count together, because `MAX_CONSONANTS` and
/// `COMMON_PAIRS` know only ASCII letters.
const MAX_LETTERS: usize = 15;
/// A longer path is not checked, which keeps the time linear for
/// `token::token::token::...`.
const MAX_PATH_LEN: usize = 256;
/// Groups of this length are a generated password also beside other text.
/// Shorter ones occur in names, such as `add-new-row-button`.
const LONG_GROUP: usize = 4;
/// For each first letter, the letters that often follow it in an English word:
/// the 210 most common pairs of a dictionary, from `scripts/letter-pairs.py`.
/// They are 31% of all pairs.
const COMMON_PAIRS: [&str; 26] = [
    "bcdegilmnprstu",    // a
    "aeiloru",           // b
    "aehiklortuy",       // c
    "aeiloru",           // d
    "acdefgilmnoprstux", // e
    "aeilou",            // f
    "aeiloru",           // g
    "aeiory",            // h
    "abcdefglmnoprstvz", // i
    "",                  // j
    "ei",                // k
    "aeilotuy",          // l
    "abeiopuy",          // m
    "acdefginostu",      // n
    "abcdgilmnoprstuvw", // o
    "aehilorstu",        // p
    "u",                 // q
    "acdeimnoprstuy",    // r
    "acehilmopstuy",     // s
    "aehilortuy",        // t
    "abcdilmnprst",      // u
    "aei",               // v
    "aeio",              // w
    "",                  // x
    "lps",               // y
    "e",                 // z
];
/// The score at which letters are random. A rare pair adds 2 and a common pair
/// takes 1 away, so four rare pairs close together are enough.
const MAX_PAIR_SCORE: usize = 7;
/// What a number between signs adds to the score, if it is not a year. One
/// number is common in a name, and two with random letters beside them are a
/// code such as `ABC-1234-XYZ-5678`.
const NUMBER_SCORE: usize = 4;
/// One digit is a version or a counter.
const MIN_NUMBER: usize = 2;
/// The same for a number directly after another one. Dates, times and versions
/// have two digits there.
const MIN_NEXT_NUMBER: usize = 3;
/// Neighbouring parts of a link with short runs are one random value from this
/// length on. One such part can be the short id of a commit.
const MIN_SPLIT_LEN: usize = 12;
const COMMIT_LEN: usize = 40;

/// Whether `value` is two or more words with signs between them, such as
/// `pushed_to_remote`, `docs/release.md:12` or `fs::write(root.join(`.
///
/// `=`, `@`, `%`, `+` and a single `:` are not allowed: they belong to logins,
/// links, encoded text and other assignments. Only a path to a file can have a
/// line number after it, because `name:12345` can be a login.
pub(crate) fn is_words(value: &str) -> bool {
    static LINE_NUMBER: OnceLock<Regex> = OnceLock::new();
    static FILE: OnceLock<Regex> = OnceLock::new();
    let line_number =
        LINE_NUMBER.get_or_init(|| Regex::new(r":[0-9]{1,5}(?:-[0-9]{1,5})?[`,;).\]]*$").unwrap());
    let file = FILE.get_or_init(|| Regex::new(r"/[^:]*\.[A-Za-z][A-Za-z0-9]{0,3}$").unwrap());

    // The first `:` of `name::path` is the sign of the assignment.
    let mut text = value.strip_prefix(':').unwrap_or(value);
    if let Some(number) = line_number.find(text) {
        text = &text[..number.start()];
        if !file.is_match(text) {
            return false;
        }
    }
    let words = parts(text).filter(|part| part.contains(char::is_alphabetic));
    words.count() >= 2
        && !text.replace("::", "").contains(['=', '@', '%', '+', ':'])
        && is_readable(text)
}

/// Whether the value at `start` is a path of readable words such as
/// `Kind::Password`. The first `:` of `token::Kind` is before the value.
pub(crate) fn is_path(text: &str, value: &str, start: usize) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        let name = "_*[A-Za-z][A-Za-z0-9_]*";
        Regex::new(&format!(r"^(?:{name})?(?:::{name})+[,;)\]}}]*$")).unwrap()
    });
    let after_name = value.starts_with(':') && text[..start].ends_with(':');
    let path = if after_name {
        &text[start - 1..start + value.len()]
    } else {
        value
    };
    path.len() <= MAX_PATH_LEN
        && (after_name || !path.starts_with(':'))
        && re.is_match(path)
        && is_readable(path)
}

/// An ISO 8601 date, with or without a time.
pub(crate) fn is_date(value: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        let date = "[0-9]{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12][0-9]|3[01])";
        let time = r"(?:[01][0-9]|2[0-4]):[0-5][0-9](?::[0-6][0-9](?:\.[0-9]+)?)?";
        let zone = "(?:Z|[+-][0-9]{2}:?[0-9]{2})?";
        Regex::new(&format!(r#"^{date}(?:T{time}{zone})?[`,;)\]}}"']*$"#)).unwrap()
    })
    .is_match(value)
}

/// Whether the characters of `text` have the order of words. Every long part
/// must be a word, so a readable prefix cannot cover a random part. No part has
/// both ASCII and other letters, and the letters follow each other as in English.
pub(crate) fn is_readable(text: &str) -> bool {
    let (mut len, mut count, mut mixed) = (0, 0, 0);
    for part in parts(text) {
        let digits = part.split(|c: char| !c.is_ascii_digit());
        let is_mixed = !part.is_ascii() && part.contains(|c: char| c.is_ascii_alphabetic());
        if is_mixed
            || digits.map(str::len).max() > Some(MAX_DIGITS)
            || part.chars().count() >= LONG_PART && !is_word(part)
        {
            return false;
        }
        len += part.chars().count();
        count += runs(part).0;
        let has_digit = part.contains(|c: char| c.is_ascii_digit());
        mixed += usize::from(has_digit && part.contains(char::is_alphabetic));
    }
    len >= MIN_MEAN_RUN * count
        && mixed <= 1
        && !has_equal_groups(text)
        && !has_random_letters(text)
        && !has_random_code(text)
}

/// Whether `value` is two or more words of only letters, such as
/// `CampaignOverviewTable`. One long word is not enough, because random letters
/// of one case have the same form. Only ASCII letters count, because
/// `MAX_CONSONANTS` knows no others.
pub(crate) fn is_type_name(value: &str) -> bool {
    value.chars().all(|c| c.is_ascii_alphabetic()) && runs(value).0 >= 2 && is_readable(value)
}

/// Letters in long runs, but not too long, with digits only at the start or the
/// end.
fn is_word(part: &str) -> bool {
    let word = part.trim_matches(|c: char| c.is_ascii_digit());
    let is_consonant = |c: char| c.is_ascii_alphabetic() && !"aeiouyAEIOUY".contains(c);
    let consonants = word.split(|c| !is_consonant(c)).map(str::len).max();
    let len = word.chars().count();
    let (count, longest) = runs(word);
    let letters = if word.is_ascii() { longest } else { len };
    !word.is_empty()
        && word.chars().all(char::is_alphabetic)
        && len >= MIN_MEAN_RUN * count
        && letters <= MAX_LETTERS
        && consonants < Some(MAX_CONSONANTS)
}

/// Three or more groups of the same length, the form of a generated password
/// such as `xxxx-xxxx-xxxx-xxxx`. Long groups count also with other groups before
/// or after them, as in `app-xxxxxx-xxxxxx-xxxxxx`.
fn has_equal_groups(text: &str) -> bool {
    let lens: Vec<usize> = parts(text).map(|part| part.chars().count()).collect();
    lens.len() >= 3 && lens.iter().all(|len| *len == lens[0])
        || lens
            .windows(3)
            .any(|w| w[0] >= LONG_GROUP && w[0] == w[1] && w[1] == w[2])
}

/// Whether many rare pairs of letters are close together, as in `app_xkqzvbwjtrpf`.
/// The score goes on from word to word, because a random group can be short. It
/// never falls below zero, so readable words cannot cover a random group after
/// them. Only pairs of ASCII letters count, and none from a small to a capital
/// letter, where a new word starts.
fn has_random_letters(text: &str) -> bool {
    let mut score = 0;
    parts(text).any(|part| add_pairs(&mut score, part))
}

/// Whether two numbers have random letters beside them, as in the code
/// `ABC-1234-XYZ-5678` or `ABC1234-XYZ-5678`. Common pairs lower the score of the
/// first number, so `clo-594-and-clo-595` is a name. A year does not count, and
/// neither does a short number after another one, as in a date. `24.04` is one
/// number. Letters after the second number need a higher score, because `review`
/// has a rare pair.
fn has_random_code(text: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"[0-9]+(?:\.[0-9]+)*|[A-Za-z]+").unwrap());
    let (mut score, mut numbers, mut min) = (0, 0, MIN_NUMBER);
    re.find_iter(text).any(|part| {
        let part = part.as_str();
        if !part.starts_with(|c: char| c.is_ascii_digit()) {
            min = MIN_NUMBER;
            add_pairs(&mut score, part);
            return numbers >= 2 && score > MAX_PAIR_SCORE;
        }
        if part.len() >= min && !is_year(part) {
            (score, numbers) = (score + NUMBER_SCORE, numbers + 1);
        }
        min = MIN_NEXT_NUMBER;
        numbers >= 2 && score >= MAX_PAIR_SCORE
    })
}

/// Adds the pairs of letters in `part` to `score`. Returns whether the letters
/// were random at any point.
fn add_pairs(score: &mut usize, part: &str) -> bool {
    let mut is_random = false;
    for pair in part.as_bytes().windows(2) {
        let is_word = pair.iter().all(u8::is_ascii_alphabetic)
            && !(pair[0].is_ascii_lowercase() && pair[1].is_ascii_uppercase());
        if is_word {
            let [first, second] = [pair[0], pair[1]].map(|b| b.to_ascii_lowercase());
            let common = COMMON_PAIRS[usize::from(first - b'a')].as_bytes();
            *score = if common.contains(&second) {
                score.saturating_sub(1)
            } else {
                *score + 2
            };
        }
        is_random |= *score >= MAX_PAIR_SCORE;
    }
    is_random
}

fn is_year(number: &str) -> bool {
    number.len() == 4 && (number.starts_with("19") || number.starts_with("20"))
}

/// Whether the path or the query of a link holds a random value that signs split
/// into short parts, such as `aB3dE5.fG7hJ9.kL2mN4`.
pub(crate) fn is_split_random(path: &str) -> bool {
    has_random_letters(path) || has_random_code(path) || has_mixed_parts(path, MIN_SPLIT_LEN)
}

/// Whether neighbouring parts with short runs or with a digit inside, such as
/// `aB3dE5`, have `min` or more characters together. One or two characters of one
/// kind say nothing, so `db` neither counts nor ends the value. The full id of a
/// commit does not count in a path, but a signature in a query can have its form.
pub(crate) fn has_mixed_parts(text: &str, min: usize) -> bool {
    let is_commit =
        |part: &str| part.len() == COMMIT_LEN && part.bytes().all(|b| b.is_ascii_hexdigit());
    let (path, query) = text.split_at(text.find(['?', '#']).unwrap_or(text.len()));
    let path = parts(path).map(|part| (part, is_commit(part)));
    let mut mixed = 0;
    path.chain(parts(query).map(|part| (part, false)))
        .any(|(part, is_commit)| {
            let len = part.chars().count();
            let count = runs(part).0;
            let word = part.trim_matches(|c: char| c.is_ascii_digit());
            let is_mixed =
                len < MIN_MEAN_RUN * count || word.contains(|c: char| c.is_ascii_digit());
            if is_commit || !is_mixed {
                mixed = 0;
            } else if count > 1 {
                mixed += len;
            }
            mixed >= min
        })
}

/// The text between the signs.
fn parts(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c: char| !c.is_alphanumeric())
        .filter(|part| !part.is_empty())
}

/// The number of runs of one kind of character, and the length of the longest. A capital letter belongs to the
/// small letters after it: `HTTPServer2` has the runs `HTTP`, `Server` and `2`.
fn runs(part: &str) -> (usize, usize) {
    #[derive(Clone, Copy, PartialEq)]
    enum Kind {
        Capital,
        Small,
        Digit,
        Other,
    }
    let (mut count, mut len, mut longest) = (0, 0, 0);
    let (mut before, mut last) = (None, None);
    for c in part.chars() {
        let kind = match c {
            '0'..='9' => Kind::Digit,
            _ if c.is_uppercase() => Kind::Capital,
            _ if c.is_lowercase() => Kind::Small,
            _ => Kind::Other,
        };
        if last == Some(Kind::Capital) && kind == Kind::Small && before == last {
            // The last capital letter starts this run.
            (count, len) = (count + 1, 2);
        } else if last == Some(kind) || last == Some(Kind::Capital) && kind == Kind::Small {
            len += 1;
        } else {
            (count, len) = (count + 1, 1);
        }
        longest = longest.max(len);
        (before, last) = (last, Some(kind));
    }
    (count, longest)
}

#[cfg(test)]
mod tests {
    use super::runs;

    #[test]
    fn a_capital_letter_belongs_to_the_word_after_it() {
        for (part, expected) in [
            ("pushed", (1, 6)),
            ("PushedRemote", (2, 6)),
            ("HTTPServer2", (3, 6)),
            ("aB3dE5", (6, 1)),
            ("ключ", (1, 4)),
            ("НовыйКлюч", (2, 5)),
            ("", (0, 0)),
        ] {
            assert_eq!(runs(part), expected, "{part}");
        }
    }
}
