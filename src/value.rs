//! Where a value after `=` or `:` starts and ends.

use std::ops::Range;
use std::sync::OnceLock;

use regex::Regex;

/// The signs that can end a value without quotes.
pub(crate) const CLOSING: &[char] = &[',', ';', ')', ']', '}', '"', '\''];

/// Reads values without quotes. Such a value ends at a space. It also ends at a
/// closing sign, but `,` `;` `)` and quotes are common in passwords: they end it
/// only before a space, the end of the text, another closing sign or `name=`.
pub(crate) struct Unquoted<'a> {
    text: &'a str,
    closing: &'static [char],
    /// The end of the last value. A value that starts inside it has the same
    /// end, which keeps the time linear for `token:token:token:...`.
    end: usize,
    /// The first quote at or after the last call that was checked, for the same
    /// reason.
    quote: usize,
}

impl<'a> Unquoted<'a> {
    pub(crate) fn new(text: &'a str, closing: &'static [char]) -> Self {
        Self {
            text,
            closing,
            end: 0,
            quote: 0,
        }
    }

    /// The value at `start`, which must not be before that of the last call.
    pub(crate) fn read(&mut self, start: usize) -> Range<usize> {
        if start >= self.end {
            let rest = &self.text[start..];
            let len = rest.char_indices().find(|&(i, c)| {
                c.is_whitespace()
                    || self.closing.contains(&c)
                        && (matches!(c, ']' | '}') || is_boundary(&rest[i + 1..]))
            });
            self.end = len.map_or(self.text.len(), |(i, _)| start + i);
        }
        start..self.end
    }

    /// Whether the value that `read` returned last is a call in program code:
    /// `name.method(` or `name::method(`. A call with a quote in its arguments is
    /// not one, because `Secret::new("...")` holds the secret itself.
    pub(crate) fn is_call(&mut self, value: &Range<usize>) -> bool {
        let Some(call) = call_re().find(&self.text[value.clone()]) else {
            return false;
        };
        let arguments = value.start + call.end();
        if arguments > self.quote {
            let rest = &self.text[arguments..];
            self.quote = arguments + rest.find(['"', '\'', '`']).unwrap_or(rest.len());
        }
        self.quote >= value.end
    }
}

fn call_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^[A-Za-z_][A-Za-z0-9_]*(?:(?:\.|::)[A-Za-z_][A-Za-z0-9_]*)+\(").unwrap()
    })
}

/// Whether no value continues with `rest`, the text after a closing sign.
fn is_boundary(rest: &str) -> bool {
    let Some(next) = rest.chars().next() else {
        return true;
    };
    let name = rest.trim_start_matches(|c: char| c.is_ascii_alphanumeric() || "_-.".contains(c));
    next.is_whitespace()
        || CLOSING.contains(&next)
        || (next.is_ascii_alphabetic() || next == '_') && name.starts_with('=')
}

/// The text between the quotes of the quoted value at `start`, or `None` if
/// there is no quote. A value without a closing quote ends with its line, and
/// the line break belongs to it.
///
/// The quotes can be escaped, as in JSON inside a JSON string. Such a value ends
/// at a quote with the same escaping, or where the outer string ends.
pub(crate) fn quoted(text: &str, start: usize) -> Option<Range<usize>> {
    let bytes = text.as_bytes();
    let escapes = backslashes(&bytes[start..]);
    let quote = *bytes.get(start + escapes)?;
    if !matches!(quote, b'"' | b'\'') {
        return None;
    }
    let level = nesting(escapes)?;
    let open = start + escapes + 1;
    let mut at = open;
    while at < bytes.len() && bytes[at] != b'\n' {
        let run = backslashes(&bytes[at..]);
        at += run;
        if bytes.get(at) == Some(&quote) {
            match closing(run, level) {
                Closing::Value => return Some(open..at - escapes),
                Closing::OuterString => return Some(open..at),
                Closing::None => {}
            }
        }
        if run == 0 || bytes.get(at) == Some(&quote) {
            at += 1;
        }
    }
    Some(open..(at + 1).min(bytes.len()))
}

fn backslashes(bytes: &[u8]) -> usize {
    bytes.iter().take_while(|&&b| b == b'\\').count()
}

/// How many strings are around a quote with this number of backslashes before
/// it: 0, 1, 3 and 7 backslashes for 0, 1, 2 and 3 strings.
fn nesting(mut backslashes: usize) -> Option<u32> {
    let mut level = 0;
    while backslashes % 2 == 1 {
        backslashes /= 2;
        level += 1;
    }
    (backslashes == 0).then_some(level)
}

enum Closing {
    Value,
    OuterString,
    None,
}

/// What a quote with this number of backslashes before it closes, for a value
/// inside `level` strings. Reading one string halves the backslashes, and a
/// quote after an even number of them ends that string.
fn closing(mut backslashes: usize, level: u32) -> Closing {
    for _ in 0..level {
        if backslashes.is_multiple_of(2) {
            return Closing::OuterString;
        }
        backslashes /= 2;
    }
    if backslashes.is_multiple_of(2) {
        Closing::Value
    } else {
        Closing::None
    }
}

#[cfg(test)]
mod tests {
    use super::{quoted, Unquoted, CLOSING};

    #[test]
    fn unquoted_value_continues_over_a_sign_inside_it() {
        for (text, value) in [
            ("ab,cd;ef)gh'ij\"kl mn", "ab,cd;ef)gh'ij\"kl"),
            ("ab, cd", "ab"),
            ("ab,\"cd\"", "ab"),
            ("ab);", "ab"),
            ("ab,user=cd", "ab"),
            ("ab,1=cd", "ab,1=cd"),
            ("ab]cd", "ab"),
            ("ab}cd", "ab"),
            ("ab,ключ", "ab,ключ"),
            ("ab,", "ab"),
            (", ab", ""),
        ] {
            let range = Unquoted::new(text, CLOSING).read(0);
            assert_eq!(&text[range], value, "{text}");
        }
    }

    #[test]
    fn quoted_value_ends_at_its_own_quote() {
        for (text, value) in [
            (r#""ab" c"#, "ab"),
            (r#"'a"b' c"#, r#"a"b"#),
            (r#""a\"b" c"#, r#"a\"b"#),
            (r#""a\\" c"#, r"a\\"),
            (r#"\"ab\" c"#, "ab"),
            (r#"\"a\\\"b\" c"#, r#"a\\\"b"#),
            (r#"\\\"ab\\\" c"#, "ab"),
            (r#"\"ab" c"#, "ab"),
            ("\"ab\nc\"", "ab\n"),
            (r#""ключ"#, "ключ"),
            (r#""""#, ""),
        ] {
            assert_eq!(quoted(text, 0).map(|r| &text[r]), Some(value), "{text}");
        }
        for text in ["ab", "", r"\ab", r#"\\"ab""#] {
            assert_eq!(quoted(text, 0), None, "{text}");
        }
    }
}
