//! Where a value after `=` or `:` starts and ends.

use std::ops::Range;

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
        if backslashes % 2 == 0 {
            return Closing::OuterString;
        }
        backslashes /= 2;
    }
    if backslashes % 2 == 0 {
        Closing::Value
    } else {
        Closing::None
    }
}

#[cfg(test)]
mod tests {
    use super::quoted;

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
