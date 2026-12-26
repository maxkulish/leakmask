//! Charset-aware Shannon entropy for the assignment detector.
//!
//! Shannon entropy of a length-`L` string is bounded by `log2(L)`, so a raw
//! threshold (e.g. base64 ≈ 4.5) is mathematically unreachable for the short
//! (16-22 char) tokens that matter most. We therefore gate primarily on
//! length-normalized entropy `H / log2(L)`, with the raw value as a secondary
//! floor only where it is reachable.

/// Character class of a candidate secret value, ordered by superset:
/// `Hex` ⊂ `Alnum` ⊂ `Base64`. Classified hex-first so a hex token does not
/// inherit the stricter base64 threshold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Charset {
    /// `[0-9a-fA-F]` only.
    Hex,
    /// Letters + digits (base36-ish), no `+`/`/`/`-`/`_`.
    Alnum,
    /// Base64/base64url alphabet (`A-Za-z0-9+/=-_`).
    Base64,
}

impl Charset {
    /// Classify a value by its widest required character class, hex first.
    pub fn classify(value: &str) -> Self {
        let mut all_hex = true;
        let mut all_alnum = true;
        for c in value.chars() {
            if !c.is_ascii_hexdigit() {
                all_hex = false;
            }
            if !c.is_ascii_alphanumeric() {
                all_alnum = false;
            }
        }
        if all_hex {
            Charset::Hex
        } else if all_alnum {
            Charset::Alnum
        } else {
            Charset::Base64
        }
    }

    /// Normalized-entropy floor for this class: the ratio `H / log2(L)` a value
    /// must clear. Wider alphabets demand a higher ratio (more disorder) before
    /// we believe the value is a random secret rather than prose/identifiers.
    pub fn normalized_floor(self) -> f64 {
        match self {
            Charset::Hex => 0.60,
            Charset::Alnum => 0.72,
            Charset::Base64 => 0.78,
        }
    }
}

/// Realized Shannon entropy (bits/symbol) over the string's own characters.
///
/// Computed over `chars()`, never bytes: a multi-byte UTF-8 sequence must count
/// as one symbol, not inflate the score as several high-value bytes.
pub fn shannon_entropy(value: &str) -> f64 {
    let mut counts = std::collections::HashMap::new();
    let mut total = 0usize;
    for c in value.chars() {
        *counts.entry(c).or_insert(0usize) += 1;
        total += 1;
    }
    if total == 0 {
        return 0.0;
    }
    let total = total as f64;
    counts
        .values()
        .map(|&n| {
            let p = n as f64 / total;
            -p * p.log2()
        })
        .sum()
}

/// The part of a value that can pass the entropy gate of a rule alone.
const PART_LEN: usize = 20;

/// Whether `value` reaches `min` bits, as a whole, in any `PART_LEN` characters
/// in a row, or in any prefix of at least that length. Characters added to a
/// value of that length cannot make it fail.
pub fn has_random_part(value: &str, min: f64) -> bool {
    // The running sums carry a rounding error far below this.
    let min = min - 1e-9;
    let chars: Vec<char> = value.chars().collect();
    let (mut prefix, mut part) = (Counter::default(), Counter::default());
    for (i, &c) in chars.iter().enumerate() {
        prefix.add(c);
        part.add(c);
        if i >= PART_LEN {
            part.remove(chars[i - PART_LEN]);
        }
        if i + 1 >= PART_LEN && (prefix.entropy() >= min || part.entropy() >= min) {
            return true;
        }
    }
    prefix.entropy() >= min
}

/// Shannon entropy of a changing set of characters, in constant time per change.
#[derive(Default)]
struct Counter {
    counts: std::collections::HashMap<char, u32>,
    total: u32,
    /// The sum of `n * log2(n)` over all counts.
    sum: f64,
}

impl Counter {
    fn add(&mut self, c: char) {
        let n = self.counts.entry(c).or_insert(0);
        self.sum -= n_log_n(*n);
        *n += 1;
        self.sum += n_log_n(*n);
        self.total += 1;
    }

    fn remove(&mut self, c: char) {
        if let Some(n) = self.counts.get_mut(&c) {
            self.sum -= n_log_n(*n);
            *n -= 1;
            self.sum += n_log_n(*n);
            self.total -= 1;
        }
    }

    fn entropy(&self) -> f64 {
        if self.total == 0 {
            return 0.0;
        }
        let total = f64::from(self.total);
        total.log2() - self.sum / total
    }
}

fn n_log_n(n: u32) -> f64 {
    let n = f64::from(n.max(1));
    n * n.log2()
}

/// Length-normalized entropy `H / log2(L)` in `[0, 1]` (1.0 when every char is
/// distinct). Length-invariant, so it works for short and long values alike.
/// Returns 0.0 for values too short to normalize (`len < 2`).
pub fn normalized_entropy(value: &str) -> f64 {
    let len = value.chars().count();
    if len < 2 {
        return 0.0;
    }
    shannon_entropy(value) / (len as f64).log2()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn calibration_value_clears_its_charset_floor() {
        // A prefix-less GitLab token of 16 characters must be detectable. Measured H ≈ 3.33, normalized ≈ 0.83 (verified offline).
        let v = "3cjcjg988jrskbxx";
        let h = shannon_entropy(v);
        let norm = normalized_entropy(v);
        assert!((h - 3.328).abs() < 0.01, "H was {h}");
        assert!((norm - 0.832).abs() < 0.01, "norm was {norm}");
        assert_eq!(Charset::classify(v), Charset::Alnum);
        assert!(
            norm >= Charset::Alnum.normalized_floor(),
            "the value must clear the alnum floor"
        );
    }

    #[test]
    fn benign_low_entropy_value_stays_below_floor() {
        let v = "aaaaaaaaaaaaaaaa"; // 16 identical chars: H = 0
        assert_eq!(shannon_entropy(v), 0.0);
        assert!(normalized_entropy(v) < Charset::Alnum.normalized_floor());
    }

    #[test]
    fn added_characters_do_not_lower_the_result() {
        let random = "Ab3dE5fG7hJ9kL2mN4pQ";
        let filler = "a".repeat(5_000);
        assert!(shannon_entropy(&format!("{random}{filler}")) < 3.0);
        for value in [
            random.to_string(),
            format!("{random}{filler}"),
            format!("{filler}{random}"),
            format!("{filler}{random}{filler}"),
        ] {
            assert!(has_random_part(&value, 3.0));
        }
        assert!(!has_random_part(&filler, 3.0));
        assert!(!has_random_part("", 3.0));
    }

    #[test]
    fn classifier_is_hex_before_base64() {
        assert_eq!(Charset::classify("deadbeef0123"), Charset::Hex);
        assert_eq!(Charset::classify("abcXYZ789"), Charset::Alnum);
        assert_eq!(Charset::classify("ab+/cd=="), Charset::Base64);
    }

    #[test]
    fn entropy_counts_chars_not_bytes() {
        // Multi-byte chars must not inflate the score beyond log2(len).
        let v = "токентокен"; // 10 Cyrillic chars, 5 distinct
        assert!(shannon_entropy(v) <= (10f64).log2() + 1e-9);
    }
}
