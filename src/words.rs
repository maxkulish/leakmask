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
/// A longer path is not checked, which keeps the time linear for
/// `token::token::token::...`.
const MAX_PATH_LEN: usize = 256;
/// Groups of this length are a generated password also beside other text.
/// Shorter ones occur in names, such as `add-new-row-button`.
const LONG_GROUP: usize = 4;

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
/// must be a word, so a readable prefix cannot cover a random part.
fn is_readable(text: &str) -> bool {
    let (mut len, mut runs, mut mixed) = (0, 0, 0);
    for part in parts(text) {
        let digits = part.split(|c: char| !c.is_ascii_digit());
        if digits.map(str::len).max() > Some(MAX_DIGITS)
            || part.chars().count() >= LONG_PART && !is_word(part)
        {
            return false;
        }
        len += part.chars().count();
        runs += run_count(part);
        let has_digit = part.contains(|c: char| c.is_ascii_digit());
        mixed += usize::from(has_digit && part.contains(char::is_alphabetic));
    }
    len >= MIN_MEAN_RUN * runs && mixed <= 1 && !has_equal_groups(text)
}

/// Whether `value` is two or more words of only letters, such as
/// `CampaignOverviewTable`. One long word is not enough, because random letters
/// of one case have the same form.
pub(crate) fn is_type_name(value: &str) -> bool {
    value.chars().all(char::is_alphabetic) && run_count(value) >= 2 && is_word(value)
}

/// Letters in long runs, with digits only at the start or the end.
fn is_word(part: &str) -> bool {
    let word = part.trim_matches(|c: char| c.is_ascii_digit());
    let is_consonant = |c: char| c.is_ascii_alphabetic() && !"aeiouyAEIOUY".contains(c);
    let consonants = word.split(|c| !is_consonant(c)).map(str::len).max();
    !word.is_empty()
        && word.chars().all(char::is_alphabetic)
        && word.chars().count() >= MIN_MEAN_RUN * run_count(word)
        && consonants < Some(MAX_CONSONANTS)
}

/// Three or more groups of the same length, the form of a generated password
/// such as `xxxx-xxxx-xxxx-xxxx`. Long groups count also with other groups before
/// or after them, as in `app-xxxxxx-xxxxxx-xxxxxx`. Letters of another script
/// that touch such a password do not belong to its groups.
fn has_equal_groups(text: &str) -> bool {
    let is_equal = |groups: Vec<&str>| {
        let lens: Vec<usize> = groups.iter().map(|group| group.chars().count()).collect();
        let all_equal = lens.len() >= 3 && lens.iter().all(|len| *len == lens[0]);
        all_equal
            || lens
                .windows(3)
                .any(|w| w[0] >= LONG_GROUP && w[0] == w[1] && w[1] == w[2])
    };
    let ascii = text
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|group| !group.is_empty());
    is_equal(parts(text).collect()) || is_equal(ascii.collect())
}

/// The text between the signs.
fn parts(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c: char| !c.is_alphanumeric())
        .filter(|part| !part.is_empty())
}

/// The number of runs of one kind of character. A capital letter belongs to the
/// small letters after it: `HTTPServer2` has the runs `HTTP`, `Server` and `2`.
fn run_count(part: &str) -> usize {
    #[derive(Clone, Copy, PartialEq)]
    enum Kind {
        Capital,
        Small,
        Digit,
        Other,
    }
    let mut count = 0;
    let (mut before, mut last) = (None, None);
    for c in part.chars() {
        let kind = match c {
            'A'..='Z' => Kind::Capital,
            'a'..='z' => Kind::Small,
            '0'..='9' => Kind::Digit,
            _ => Kind::Other,
        };
        let continues = last == Some(kind)
            || last == Some(Kind::Capital) && kind == Kind::Small && before != last;
        count += usize::from(!continues);
        (before, last) = (last, Some(kind));
    }
    count
}

#[cfg(test)]
mod tests {
    use super::run_count;

    #[test]
    fn a_capital_letter_belongs_to_the_word_after_it() {
        for (part, runs) in [
            ("pushed", 1),
            ("PushedRemote", 2),
            ("HTTPServer2", 3),
            ("aB3dE5", 6),
            ("ключ", 1),
            ("", 0),
        ] {
            assert_eq!(run_count(part), runs, "{part}");
        }
    }
}
