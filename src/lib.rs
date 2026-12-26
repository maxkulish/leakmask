//! Offline secret detection and redaction for text in memory.
//!
//! The scanner makes no network call, reads no environment variable and writes
//! no file. It knows nothing about paths, diffs or allow comments: a caller
//! that wants an exception removes findings with [`Scan::retain`].
//!
//! ```
//! use leakmask::Scanner;
//!
//! let scanner = Scanner::new()?;
//!
//! let scan = scanner.scan("password=correct-horse");
//! assert!(!scan.is_clean());
//! assert_eq!(scan.redact("****"), "password=****");
//!
//! assert!(scanner.reject("nothing to see here").is_ok());
//! # Ok::<(), leakmask::RuleError>(())
//! ```
//!
//! Version 0.2 has known limits. The README lists them, and
//! `tests/known_defects.rs` records the harmless text that it replaces.

mod detect;
mod entropy;
mod rules;
mod scan;
mod value;

use std::fmt;

use rules::RuleSet;

pub use rules::RuleError;
pub use scan::{merge_ranges, Category, Detector, Finding, Scan};

/// A compiled scanner. Build it once and share it: it is `Send`, `Sync` and
/// cheap to clone.
#[derive(Clone)]
pub struct Scanner {
    rules: RuleSet,
}

impl Scanner {
    /// A scanner with the built-in rules.
    pub fn new() -> Result<Self, RuleError> {
        Self::builder().build()
    }

    /// Configures a scanner with additional rules.
    pub fn builder() -> ScannerBuilder {
        ScannerBuilder {
            builtin: true,
            packs: Vec::new(),
        }
    }

    /// Finds all secrets in `text`. The result keeps the text that it belongs
    /// to, so a finding cannot be applied to another text.
    pub fn scan<'a>(&'a self, text: &'a str) -> Scan<'a> {
        Scan::new(text, detect::findings(text, &self.rules))
    }

    /// Returns an error if `text` contains a secret.
    pub fn reject(&self, text: &str) -> Result<(), SecretsFound> {
        match self.scan(text).ranges().len() {
            0 => Ok(()),
            count => Err(SecretsFound { count }),
        }
    }

    /// The number of provider and application rules.
    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }
}

impl fmt::Debug for Scanner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Scanner")
            .field("rule_count", &self.rule_count())
            .finish()
    }
}

/// Collects the rules of a [`Scanner`].
#[derive(Clone, Debug)]
pub struct ScannerBuilder {
    builtin: bool,
    packs: Vec<String>,
}

impl ScannerBuilder {
    /// Adds application rules in the format of the built-in `rules.toml`. The
    /// built-in rules stay active.
    ///
    /// Unknown fields are ignored, so check the spelling of `entropy` and
    /// `min_digits`.
    ///
    /// ```
    /// let scanner = leakmask::Scanner::builder()
    ///     .rules_toml(r#"
    ///         [[rules]]
    ///         id = "acme-key"
    ///         regex = 'acme_[0-9a-f]{12}'
    ///     "#)
    ///     .build()?;
    /// assert_eq!(scanner.scan("see acme_0123456789ab").redact("****"), "see ****");
    /// # Ok::<(), leakmask::RuleError>(())
    /// ```
    pub fn rules_toml(mut self, pack: impl Into<String>) -> Self {
        self.packs.push(pack.into());
        self
    }

    /// Leaves out the built-in provider rules. The assignment, entropy and
    /// keyword detectors stay active, because they are not rules.
    pub fn without_builtin_rules(mut self) -> Self {
        self.builtin = false;
        self
    }

    /// Compiles all rules.
    pub fn build(self) -> Result<Scanner, RuleError> {
        RuleSet::compile(self.builtin, &self.packs).map(|rules| Scanner { rules })
    }
}

/// A text was rejected. Holds the number of secrets and none of their content.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct SecretsFound {
    /// Secrets after overlapping findings are merged.
    pub count: usize,
}

impl fmt::Display for SecretsFound {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "the text contains {} credential-like value(s)",
            self.count
        )
    }
}

impl std::error::Error for SecretsFound {}
