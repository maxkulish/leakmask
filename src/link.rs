//! The password of a link, `scheme://user:password@host`.

use std::ops::Range;
use std::sync::OnceLock;

use regex::Regex;

/// Reads the passwords of one text. The positions of the last call are kept, so
/// the time stays linear for `://a:b://a:b...`.
pub(crate) struct Passwords<'a> {
    text: &'a str,
    /// The end of the last link.
    link_end: usize,
    /// The first `@` after the last password that has no `@` in its first part.
    at: usize,
    /// The last `@` before the next sign that ends a login.
    last_at: usize,
}

impl<'a> Passwords<'a> {
    pub(crate) fn new(text: &'a str) -> Self {
        Self {
            text,
            link_end: 0,
            at: 0,
            last_at: 0,
        }
    }

    /// The password at `start`, which must not be before that of the last call.
    ///
    /// It ends at the last `@` before a `/`, `?` or `#`. Without an `@` there, the
    /// sign can be a part of the password, and the next `@` of the link counts. An
    /// apostrophe is valid in a link and never ends a password.
    ///
    /// The user can be an e-mail address. `user@host:path` has the same form, so
    /// after a user with an `@` only the first rule applies.
    pub(crate) fn read(&mut self, start: usize, has_at_in_user: bool) -> Option<Range<usize>> {
        let login = login(&self.text[start..]);
        let end = match login.rfind('@') {
            Some(at) => start + at,
            None if has_at_in_user || is_port(login) || is_reference(login) => return None,
            None => self.next_at(start)?,
        };
        let password = &self.text[start..end];
        (!password.is_empty() && !is_reference(password)).then_some(start..end)
    }

    fn next_at(&mut self, start: usize) -> Option<usize> {
        let find = |from: usize, signs: fn(char) -> bool| {
            let rest = &self.text[from..];
            from + rest.find(signs).unwrap_or(rest.len())
        };
        if self.link_end < start {
            self.link_end = find(start, ends_link);
        }
        if self.at < start {
            self.at = find(start, |c| c == '@');
            let rest = login(&self.text[self.at..]);
            self.last_at = self.at + rest.rfind('@').unwrap_or(0);
        }
        (self.at < self.link_end).then_some(self.last_at)
    }
}

fn ends_link(c: char) -> bool {
    c.is_whitespace() || matches!(c, '"' | '`')
}

/// The text before the next `/`, `?` or `#` of a link.
fn login(rest: &str) -> &str {
    let end = rest.find(|c| ends_link(c) || matches!(c, '/' | '?' | '#'));
    &rest[..end.unwrap_or(rest.len())]
}

fn is_port(text: &str) -> bool {
    (1..=5).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_digit())
}

/// Whether the text only names a password that is somewhere else, or has the form
/// of a hidden one. `${NAME:-value}` is not a reference, because it holds a value.
fn is_reference(text: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        let name = "[A-Za-z_][A-Za-z0-9_.]*";
        Regex::new(&format!(
            r"^(?:\$?\{{{name}\}}|\{{\}}|\{{\{{[^{{}}]*\}}\}}|\$[A-Z_][A-Z0-9_]*|\$\${name}|%\({name}\)s|%s|<[^<>]*>|\*+)$"
        ))
        .unwrap()
    })
    .is_match(text)
}
