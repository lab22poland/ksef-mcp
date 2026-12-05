//! Cleaning of seller-controlled text before it is shown (design §4, ADR-0011).
//!
//! Invoice names, numbers and notes come from the seller. Before they reach a terminal or an
//! agent, control characters (which could carry terminal escape sequences) and Unicode bidi
//! controls (which can make text read differently from what it is) are removed, whitespace runs
//! become one space, and the text is capped at a number of characters.

use serde::Serialize;

/// Cleaned text and whether it was cut.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Cleaned {
    /// The cleaned text.
    pub text: String,
    /// Whether the text was longer than the cap.
    pub truncated: bool,
}

/// Whether `c` is a bidi formatting character: embeddings and overrides (U+202A–U+202E),
/// isolates (U+2066–U+2069), and the implicit marks LRM, RLM and ALM.
#[must_use]
pub fn is_bidi_control(c: char) -> bool {
    matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200E}' | '\u{200F}' | '\u{061C}')
}

/// Removes control and bidi characters, collapses whitespace and caps the result at `max_chars`
/// characters (an ellipsis is not added; [`Cleaned::truncated`] says the text was cut).
#[must_use]
pub fn clean(s: &str, max_chars: usize) -> Cleaned {
    let mut text = String::with_capacity(s.len().min(max_chars * 4));
    let mut count = 0;
    let mut pending_space = false;
    let mut truncated = false;
    for c in s.chars() {
        if c.is_whitespace() {
            pending_space = !text.is_empty();
            continue;
        }
        if c.is_control() || is_bidi_control(c) {
            continue;
        }
        let needed = 1 + usize::from(pending_space);
        if count + needed > max_chars {
            truncated = true;
            break;
        }
        if pending_space {
            text.push(' ');
            count += 1;
            pending_space = false;
        }
        text.push(c);
        count += 1;
    }
    Cleaned { text, truncated }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_controls_and_bidi() {
        let c = clean("ACME\u{1b}[31m sp.\u{202E}z o.o.\u{2066}\u{7}", 100);
        assert_eq!(c.text, "ACME[31m sp.z o.o.");
        assert!(!c.truncated);
    }

    #[test]
    fn collapses_whitespace() {
        assert_eq!(clean("  a\t\n b  \r\n", 100).text, "a b");
        assert_eq!(clean("", 10).text, "");
    }

    #[test]
    fn caps_by_characters() {
        let c = clean("Zażółć gęślą", 6);
        assert_eq!(c.text, "Zażółć");
        assert!(c.truncated);
        let c = clean("ab cd", 3);
        assert_eq!(c.text, "ab");
        assert!(c.truncated);
        let c = clean("abc", 3);
        assert!(!c.truncated);
    }
}
