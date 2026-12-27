//! Data-driven detection rules.
//!
//! The built-in TOML pack is embedded at build time. All packs of a scanner are
//! compiled into one [`regex::RegexSet`] (the prefilter) plus one
//! [`regex::Regex`] per rule, which extracts the secret.

use std::fmt;

use regex::{Regex, RegexSet};
use serde::Deserialize;

use crate::scan::Category;

const BUILTIN_RULES: &str = include_str!("rules.toml");

/// The category of a built-in rule. It decides how `detect::rule_findings` reads
/// the secret after the pattern has matched.
fn builtin_category(id: &str) -> Category {
    match id {
        "generic-api-key" => Category::NamedCredential,
        "private-key" => Category::PrivateKey,
        "json-web-token" => Category::JsonWebToken,
        "bearer-token" => Category::BearerToken,
        "link-password" => Category::LinkPassword,
        _ => Category::ProviderToken,
    }
}

/// A rule as written in a TOML pack. Unknown fields are ignored.
#[derive(Deserialize)]
struct RawRule {
    id: String,
    regex: String,
    entropy: Option<f64>,
    min_digits: Option<u32>,
}

#[derive(Deserialize)]
struct RawPack {
    #[serde(default)]
    rules: Vec<RawRule>,
}

/// A compiled rule.
#[derive(Clone)]
pub(crate) struct Rule {
    pub(crate) id: String,
    pub(crate) regex: Regex,
    pub(crate) entropy: Option<f64>,
    pub(crate) min_digits: Option<u32>,
    pub(crate) category: Category,
}

/// All rules of a scanner.
#[derive(Clone)]
pub(crate) struct RuleSet {
    set: RegexSet,
    rules: Vec<Rule>,
}

impl RuleSet {
    pub(crate) fn compile(builtin: bool, packs: &[String]) -> Result<Self, RuleError> {
        let mut rules = Vec::new();
        if builtin {
            compile_pack(BUILTIN_RULES, &mut rules, builtin_category)?;
        }
        for pack in packs {
            compile_pack(pack, &mut rules, |_| Category::Custom)?;
        }
        let set = RegexSet::new(rules.iter().map(|rule| rule.regex.as_str())).map_err(|e| {
            RuleError::InvalidSet {
                message: e.to_string(),
            }
        })?;
        Ok(Self { set, rules })
    }

    /// Rules that match somewhere in `text`, found in one pass.
    pub(crate) fn matching(&self, text: &str) -> impl Iterator<Item = &Rule> {
        self.set
            .matches(text)
            .into_iter()
            .map(move |i| &self.rules[i])
    }

    pub(crate) fn len(&self) -> usize {
        self.rules.len()
    }
}

fn compile_pack(
    pack: &str,
    rules: &mut Vec<Rule>,
    category: impl Fn(&str) -> Category,
) -> Result<(), RuleError> {
    let pack: RawPack = toml::from_str(pack).map_err(|e| RuleError::InvalidToml {
        message: e.to_string(),
    })?;
    for raw in pack.rules {
        let regex = Regex::new(&raw.regex).map_err(|e| RuleError::InvalidRegex {
            rule_id: raw.id.clone(),
            message: e.to_string(),
        })?;
        rules.push(Rule {
            category: category(&raw.id),
            id: raw.id,
            regex,
            entropy: raw.entropy,
            min_digits: raw.min_digits,
        });
    }
    Ok(())
}

/// A rule pack is not usable. The message can quote the pack, which is
/// configuration, and never a scanned text.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RuleError {
    /// The pack is not valid TOML, or a rule lacks a required field.
    InvalidToml { message: String },
    /// The pattern of one rule does not compile.
    InvalidRegex { rule_id: String, message: String },
    /// The patterns do not compile together, for example because of their size.
    InvalidSet { message: String },
}

impl fmt::Display for RuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RuleError::InvalidToml { message } => {
                write!(f, "secret rule pack: invalid TOML: {message}")
            }
            RuleError::InvalidRegex { rule_id, message } => {
                write!(f, "secret rule '{rule_id}': invalid regex: {message}")
            }
            RuleError::InvalidSet { message } => {
                write!(f, "secret rule pack: failed to build RegexSet: {message}")
            }
        }
    }
}

impl std::error::Error for RuleError {}

#[cfg(test)]
mod tests {
    use super::*;

    fn builtin() -> RuleSet {
        RuleSet::compile(true, &[]).expect("built-in rule pack must compile")
    }

    #[test]
    fn builtin_pack_compiles_with_expected_corpus() {
        assert_eq!(builtin().len(), 54);
    }

    #[test]
    fn malformed_regex_is_a_clear_error_not_a_panic() {
        let bad = r#"
[[rules]]
id = "broken"
regex = "([unclosed"
"#;
        let err = RuleSet::compile(false, &[bad.to_string()]).err().unwrap();
        assert!(matches!(&err, RuleError::InvalidRegex { rule_id, .. } if rule_id == "broken"));
        assert!(err
            .to_string()
            .starts_with("secret rule 'broken': invalid regex: "));
    }

    #[test]
    fn invalid_toml_is_a_clear_error() {
        let err = RuleSet::compile(true, &["[[rules".to_string()])
            .err()
            .unwrap();
        assert!(err
            .to_string()
            .starts_with("secret rule pack: invalid TOML: "));
    }

    #[test]
    fn empty_pack_degrades_gracefully() {
        let rules = RuleSet::compile(false, &["# attribution header only\n".to_string()]).unwrap();
        assert_eq!(rules.len(), 0);
        assert_eq!(rules.matching("anything").count(), 0);
    }

    #[test]
    fn regexset_prefilter_selects_only_matching_rules() {
        // concat! so the literal token never appears contiguously (GitHub push protection).
        let line = format!(
            "export GITLAB_TOKEN={}",
            concat!("glpat", "-ABCDEFGH1234ijklmnop")
        );
        let rules = builtin();
        let hits: Vec<&str> = rules.matching(&line).map(|r| r.id.as_str()).collect();
        assert!(hits.contains(&"gitlab-pat"), "hits: {hits:?}");
        assert!(!hits.contains(&"slack-token"), "hits: {hits:?}");
    }
}
