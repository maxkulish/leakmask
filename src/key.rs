//! Private key blocks: a BEGIN line, key text and an END line.

use std::iter::Peekable;
use std::ops::Range;
use std::sync::OnceLock;

use regex::Regex;

/// The shortest line of key text. Real lines have 64 to 76 characters, and only
/// the last one is shorter.
const MIN_LINE: usize = 40;
/// A shorter piece directly before key text is the end of a line that was cut.
const MIN_CUT_LINE: usize = 16;

/// The signs before the key text of a line, after it, and between two parts.
const OPENING: &str = "\"'`,\\-*#;>|([";
const OPENING_OR_BASE64: &str = "\"'`,\\-*#;>|([+/";
const CLOSING: &str = "\"'`,\\;)]";
const JOINTS: &str = "\"'`,\\;)]+";

/// The key text of every block, for the BEGIN and END marks of `text` in their
/// order.
///
/// A block with a BEGIN line is one finding that starts at the end of that line.
/// An application that allows findings by line then decides about the whole block
/// there, and a comment on a later line has no effect. Without a BEGIN line, a
/// comment or other text after a key line ends the finding and the next key line
/// starts a new one, so such a comment can only allow its own line.
pub(crate) fn key_text(text: &str, marks: impl Iterator<Item = Range<usize>>) -> Vec<Range<usize>> {
    let mut found = Vec::new();
    let mut marks: Peekable<_> = marks.peekable();
    let is_begin = |mark: &Range<usize>| text[mark.clone()].starts_with("-----BEGIN");
    // The end of the last mark or finding.
    let mut done = 0;
    while let Some(mark) = marks.next() {
        if is_begin(&mark) {
            let next = marks.peek();
            let limit = next.map_or(text.len(), |next| next.start);
            let is_closed = next.is_some_and(|next| !is_begin(next));
            done = mark.end;
            if let Some(range) = after_begin(text, mark.end..limit, is_closed) {
                done = range.end;
                found.push(range);
            }
        } else {
            before_end(text, done..mark.start, &mut found);
            done = mark.end;
        }
    }
    found
}

/// The key text after a BEGIN mark. `is_closed` says that an END mark follows.
/// Then every line up to it can be short. In a block that was cut, only the last
/// line can, so the next file of a diff is not a part of the key.
fn after_begin(text: &str, range: Range<usize>, is_closed: bool) -> Option<Range<usize>> {
    let mut lines = lines(text, range.clone());
    let first = lines.next()?;
    let (start, mut cut_end) = match read_line(text, first.clone()) {
        Line::Key(key) if key.is_long => (range.start, Some(key.range.end)),
        _ => (first.end, None),
    };
    let mut closed_end = cut_end;
    let mut len = cut_end.map_or(0, |end| end - start);
    let (mut can_end, mut is_past_cut, mut is_complete) = (true, false, true);
    for line in lines {
        let key = match read_line(text, line) {
            Line::Blank { is_empty } => {
                can_end &= !is_empty;
                continue;
            }
            Line::Header if len == 0 => continue,
            Line::Key(key) => key,
            Line::Header | Line::Other => {
                is_complete = false;
                break;
            }
        };
        len += key.range.len();
        closed_end = Some(key.range.end);
        let is_last = cut_end.is_some() && (can_end || key.is_checksum);
        is_past_cut |= !key.is_long && !is_last;
        if !is_past_cut {
            can_end = key.is_long && !key.is_followed;
            cut_end = closed_end;
        }
    }
    let end = if is_closed && is_complete && len >= MIN_LINE {
        closed_end
    } else {
        cut_end
    };
    end.map(|end| start..end)
}

/// Adds the key text directly before an END mark that has no BEGIN mark.
fn before_end(text: &str, range: Range<usize>, found: &mut Vec<Range<usize>>) {
    let mut keys = Vec::new();
    let lines: Vec<_> = lines(text, range).collect();
    for line in lines.into_iter().rev() {
        match read_line(text, line) {
            Line::Blank { .. } => {}
            Line::Key(key) => keys.push(key),
            Line::Header | Line::Other => break,
        }
    }
    keys.reverse();
    let Some(first) = keys.iter().position(|key| key.is_long) else {
        return;
    };
    let first = match first.checked_sub(1) {
        Some(cut) if keys[cut].range.len() >= MIN_CUT_LINE => cut,
        _ => first,
    };
    let mut start = None;
    let mut end = 0;
    for key in &keys[first..] {
        let from = *start.get_or_insert(key.range.start);
        end = key.range.end;
        if key.has_comment || key.is_followed {
            found.push(from..end);
            start = None;
        }
    }
    found.extend(start.map(|start| start..end));
}

enum Line {
    /// No key text and nothing else than signs. `is_empty` is false for a line
    /// that only joins two parts of a string.
    Blank {
        is_empty: bool,
    },
    /// A field before the key text, such as `Proc-Type: 4,ENCRYPTED`.
    Header,
    Key(Key),
    Other,
}

struct Key {
    range: Range<usize>,
    is_long: bool,
    /// The last line of a PGP key.
    is_checksum: bool,
    has_comment: bool,
    /// Other text follows in the same line.
    is_followed: bool,
}

/// The lines of a text. A line break can also be written, as `\n` or `\\n`.
fn lines(text: &str, range: Range<usize>) -> impl Iterator<Item = Range<usize>> + '_ {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"(?:\\+r)?\\+n|\\+r|\r?\n").unwrap());
    let mut start = range.start;
    let ends = re
        .find_iter(&text[range.clone()])
        .map(move |found| (range.start + found.start(), range.start + found.end()))
        .chain([(range.end, range.end)]);
    ends.map(move |(end, next)| {
        let line = start..end;
        start = next;
        line
    })
}

fn read_line(text: &str, line: Range<usize>) -> Line {
    static HEADER: OnceLock<Regex> = OnceLock::new();
    static CHUNK: OnceLock<Regex> = OnceLock::new();
    let header = HEADER.get_or_init(|| {
        Regex::new(r"^\W*(?:Proc-Type|DEK-Info|Version|Comment|Hash|Charset|MessageID):").unwrap()
    });
    let chunk = CHUNK.get_or_init(|| {
        Regex::new(r"^(?:(?:[A-Za-z0-9+/]|\\+/|\\+u00(?:2[BbFf]|3[Dd]))+={0,2}|=[A-Za-z0-9+/]{4})")
            .unwrap()
    });
    // The length of the base64 characters at the start of a text. JSON can have
    // `\/` for `/`, and `\u002B` for `+`. Signs alone are the start of a line in
    // a diff or of a comment.
    let chunk_len = |at: usize| {
        let found = chunk.find(&text[at..line.end]).map_or("", |m| m.as_str());
        if found.contains(|c: char| c.is_ascii_alphanumeric()) {
            found.len()
        } else {
            0
        }
    };
    let skip = |at: usize, signs: &str| {
        let rest = &text[at..line.end];
        line.end
            - rest
                .trim_start_matches(|c: char| c.is_whitespace() || signs.contains(c))
                .len()
    };

    let mut start = skip(line.start, OPENING);
    if chunk_len(start) == 0 {
        // A diff sign or `//` before other signs.
        start = skip(start, OPENING_OR_BASE64);
    }
    let mut len = chunk_len(start);
    if len == 0 {
        let whole = &text[line.clone()];
        let is_empty = whole.chars().all(|c| c.is_whitespace() || "+-".contains(c));
        return if skip(start, JOINTS) == line.end {
            Line::Blank { is_empty }
        } else {
            Line::Other
        };
    }
    let is_checksum = text[start..].starts_with('=');
    let mut end = start;
    let mut is_long = false;
    let (mut has_comment, mut is_followed) = (false, false);
    // A line can hold several lines of the key with spaces or quotes between them.
    while len > 0 {
        end += len;
        is_long |= len >= MIN_LINE;
        let mut next = skip(end, CLOSING);
        if chunk_len(next) == 0 {
            next = skip(next, JOINTS);
        }
        len = chunk_len(next);
        let is_last = || skip(next + len, JOINTS) == line.end;
        if len >= MIN_LINE || is_long && len > 0 && is_last() {
            end = next;
            continue;
        }
        let rest = &text[next..line.end];
        has_comment = ["#", "//", "/*"].iter().any(|sign| rest.starts_with(sign));
        is_followed = !rest.is_empty() && !has_comment;
        break;
    }
    if is_long || !is_followed {
        Line::Key(Key {
            range: start..end,
            is_long,
            is_checksum,
            has_comment,
            is_followed,
        })
    } else if header.is_match(&text[line]) {
        Line::Header
    } else {
        Line::Other
    }
}
