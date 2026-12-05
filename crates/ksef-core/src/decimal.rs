//! Comparison of decimal numbers written as text (design §2.8, §4).
//!
//! Amounts stay their original text everywhere (`1230.10`), so a range filter must compare text,
//! not floats. [`parse`] accepts plain decimals with an optional sign and fraction
//! (`-12`, `1230.10`, `+0.5`) and, for robustness, an exponent (`1.2e3`), which JSON allows.

use std::cmp::Ordering;

/// Longest number text accepted, so a hostile exponent cannot make comparisons expensive.
const MAX_LEN: usize = 64;
/// Largest absolute exponent accepted.
const MAX_EXP: i64 = 1000;

/// A parsed decimal: sign, digits without leading zeros and the power of ten of the last digit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decimal {
    negative: bool,
    /// Significant digits (ASCII), no leading or trailing zeros; empty for zero.
    digits: Vec<u8>,
    /// Value = digits × 10^exp.
    exp: i64,
}

impl Decimal {
    /// Position of the most significant digit (10^n), for magnitude comparison.
    fn magnitude(&self) -> i64 {
        self.exp + i64::try_from(self.digits.len()).unwrap_or(i64::MAX) - 1
    }

    fn cmp_abs(&self, other: &Self) -> Ordering {
        match (self.digits.is_empty(), other.digits.is_empty()) {
            (true, true) => return Ordering::Equal,
            (true, false) => return Ordering::Less,
            (false, true) => return Ordering::Greater,
            (false, false) => {}
        }
        self.magnitude()
            .cmp(&other.magnitude())
            // Same magnitude: compare digit by digit; a shorter run is padded with zeros, and
            // since trailing zeros are stripped, the longer one is greater when the prefix ties.
            .then_with(|| self.digits.cmp(&other.digits))
    }
}

impl Ord for Decimal {
    fn cmp(&self, other: &Self) -> Ordering {
        let neg_a = self.negative && !self.digits.is_empty();
        let neg_b = other.negative && !other.digits.is_empty();
        match (neg_a, neg_b) {
            (false, true) => Ordering::Greater,
            (true, false) => Ordering::Less,
            (false, false) => self.cmp_abs(other),
            (true, true) => other.cmp_abs(self),
        }
    }
}

impl PartialOrd for Decimal {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Parses a decimal number. Returns `None` for anything else (empty, letters, `NaN`, two dots…).
#[must_use]
pub fn parse(s: &str) -> Option<Decimal> {
    let s = s.trim();
    if s.is_empty() || s.len() > MAX_LEN {
        return None;
    }
    let (negative, rest) = match s.as_bytes()[0] {
        b'-' => (true, &s[1..]),
        b'+' => (false, &s[1..]),
        _ => (false, s),
    };
    let (mantissa, exp) = match rest.find(['e', 'E']) {
        Some(i) => {
            let e: i64 = rest[i + 1..].parse().ok()?;
            if e.abs() > MAX_EXP {
                return None;
            }
            (&rest[..i], e)
        }
        None => (rest, 0),
    };
    let (int, frac) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    if (int.is_empty() && frac.is_empty())
        || !int.bytes().chain(frac.bytes()).all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let mut digits: Vec<u8> = int.bytes().chain(frac.bytes()).collect();
    let mut exp = exp - i64::try_from(frac.len()).ok()?;
    while digits.last() == Some(&b'0') {
        digits.pop();
        exp += 1;
    }
    let lead = digits.iter().take_while(|&&b| b == b'0').count();
    digits.drain(..lead);
    Some(Decimal {
        negative,
        digits,
        exp,
    })
}

/// Compares two decimal texts; `None` if either does not parse.
#[must_use]
pub fn compare(a: &str, b: &str) -> Option<Ordering> {
    Some(parse(a)?.cmp(&parse(b)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use Ordering::{Equal, Greater, Less};

    #[test]
    fn compares_without_floats() {
        assert_eq!(compare("1230.10", "1230.1"), Some(Equal));
        assert_eq!(compare("1230.10", "1230.11"), Some(Less));
        assert_eq!(compare("100", "99.999"), Some(Greater));
        assert_eq!(compare("0.0", "-0"), Some(Equal));
        assert_eq!(compare("-5", "-4.99"), Some(Less));
        assert_eq!(compare("-5", "3"), Some(Less));
        assert_eq!(compare("007.50", "7.5"), Some(Equal));
        assert_eq!(compare(".5", "0.5"), Some(Equal));
        assert_eq!(compare("1.2e3", "1200"), Some(Equal));
        assert_eq!(compare("1E-2", "0.01"), Some(Equal));
        assert_eq!(compare("+12", "12.0"), Some(Equal));
        assert_eq!(compare("0", "0.0001"), Some(Less));
        assert_eq!(compare("10", "9"), Some(Greater));
        assert_eq!(compare("1.05", "1.1"), Some(Less));
        // Beyond f64 precision: a float would call these equal.
        assert_eq!(
            compare("12345678901234567890.01", "12345678901234567890.02"),
            Some(Less)
        );
    }

    #[test]
    fn rejects_non_numbers() {
        for s in [
            "", "-", ".", "1.2.3", "abc", "NaN", "1,5", "1e", "1e99999", "--1", "1 2",
        ] {
            assert!(parse(s).is_none(), "{s:?}");
        }
        assert!(parse(&"9".repeat(65)).is_none());
    }
}
