//! Findings of one text, and the redaction of that text.

use std::borrow::Cow;
use std::fmt;
use std::ops::Range;

/// What kind of secret a finding is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Category {
    /// A token whose form names its provider, such as a GitHub token.
    ProviderToken,
    /// The text of a private key, without its BEGIN and END lines.
    PrivateKey,
    /// A JSON Web Token.
    JsonWebToken,
    /// A value after the word `Bearer`.
    BearerToken,
    /// The password in `scheme://user:password@host`.
    LinkPassword,
    /// A value after a name such as `password` or `api_key`.
    NamedCredential,
    /// A random-looking value after any other name.
    HighEntropy,
    /// A match of an application rule.
    Custom,
}

/// Which detection pass produced a finding. One value can have several
/// findings from different passes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Detector {
    /// A built-in or application rule. [`Finding::rule_id`] names it.
    Rule,
    /// `NAME = value` at the start of a line, where the name is sensitive.
    NamedAssignment,
    /// `NAME = value` at the start of a line, where only the entropy of the
    /// value is suspicious.
    EntropyAssignment,
    /// A sensitive word anywhere in a line, followed by `=` or `:` and a value.
    Keyword,
}

/// One detected secret. Holds its position and none of its content.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Finding<'a> {
    /// Byte range in the scanned text, on `char` boundaries.
    pub range: Range<usize>,
    pub category: Category,
    pub detector: Detector,
    /// The id of the matching rule, if [`Detector::Rule`] produced the finding.
    pub rule_id: Option<&'a str>,
}

/// The findings of one text, together with that text.
#[derive(Clone)]
pub struct Scan<'a> {
    text: &'a str,
    findings: Vec<Finding<'a>>,
}

impl<'a> Scan<'a> {
    pub(crate) fn new(text: &'a str, mut findings: Vec<Finding<'a>>) -> Self {
        findings.sort_by_key(|finding| finding.range.start);
        Self { text, findings }
    }

    /// No secret was found.
    pub fn is_clean(&self) -> bool {
        self.findings.is_empty()
    }

    /// All findings in the order of their start. They can overlap.
    pub fn findings(&self) -> &[Finding<'a>] {
        &self.findings
    }

    /// Keeps only the findings for which `keep` returns true, visiting them in
    /// the order of their start. This is the place for the policy of an
    /// application, such as an allow comment.
    pub fn retain(&mut self, keep: impl FnMut(&Finding<'a>) -> bool) {
        self.findings.retain(keep);
    }

    /// The byte ranges of all secrets, sorted and merged with [`merge_ranges`].
    pub fn ranges(&self) -> Vec<Range<usize>> {
        merge_ranges(self.findings.iter().map(|f| f.range.clone()).collect())
    }

    /// The text with `replacement` in the place of each merged range. The
    /// result contains every secret that the scanner did not find.
    pub fn redact(&self, replacement: &str) -> Cow<'a, str> {
        if self.is_clean() {
            return Cow::Borrowed(self.text);
        }
        let mut out = String::with_capacity(self.text.len());
        let mut cursor = 0;
        for range in self.ranges() {
            out.push_str(&self.text[cursor..range.start]);
            out.push_str(replacement);
            cursor = range.end;
        }
        out.push_str(&self.text[cursor..]);
        Cow::Owned(out)
    }
}

impl fmt::Debug for Scan<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Scan")
            .field("text_len", &self.text.len())
            .field("findings", &self.findings)
            .finish()
    }
}

/// Sorts ranges and merges those that overlap or touch, so that one secret
/// gives one replacement and counts once.
pub fn merge_ranges(mut ranges: Vec<Range<usize>>) -> Vec<Range<usize>> {
    ranges.sort_by_key(|r| r.start);
    let mut merged: Vec<Range<usize>> = Vec::new();
    for range in ranges {
        match merged.last_mut() {
            Some(last) if range.start <= last.end => {
                last.end = last.end.max(range.end);
            }
            _ => merged.push(range),
        }
    }
    merged
}
