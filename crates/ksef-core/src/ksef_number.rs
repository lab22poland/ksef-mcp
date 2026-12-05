//! KSeF invoice numbers (`KsefNumber` in the OpenAPI document).
//!
//! Pattern: `^([1-9](\d[1-9]|[1-9]\d)\d{7})-(20[2-9][0-9]|2[1-9]\d{2}|[3-9]\d{3})(0[1-9]|1[0-2])`
//! `(0[1-9]|[12]\d|3[01])-([0-9A-F]{6})-?([0-9A-F]{6})-([0-9A-F]{2})$`, 35 characters in KSeF 2.0
//! and 36 (with the optional dash) for numbers from KSeF 1.0. Checked by hand to avoid a regex crate.

/// Whether `s` is a syntactically valid KSeF number. A valid number contains only `[0-9A-F-]`,
/// so it is also safe as a file name.
#[must_use]
pub fn is_valid(s: &str) -> bool {
    let b = s.as_bytes();
    if !(35..=36).contains(&b.len()) {
        return false;
    }
    let digits = |r: &[u8]| r.iter().all(u8::is_ascii_digit);
    let hex = |r: &[u8]| r.iter().all(|c| matches!(c, b'0'..=b'9' | b'A'..=b'F'));
    let num = |r: &[u8]| r.iter().fold(0_u32, |n, c| n * 10 + u32::from(c - b'0'));

    // NIP: first digit 1-9, second and third digits not both zero.
    let nip = &b[..10];
    if !digits(nip) || nip[0] == b'0' || (nip[1] == b'0' && nip[2] == b'0') || b[10] != b'-' {
        return false;
    }
    // Date YYYYMMDD with year >= 2020.
    let date = &b[11..19];
    if !digits(date) || b[19] != b'-' {
        return false;
    }
    let (year, month, day) = (num(&date[..4]), num(&date[4..6]), num(&date[6..]));
    if year < 2020 || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return false;
    }
    // 6 hex, optional dash, 6 hex, dash, 2 hex.
    let rest = &b[20..];
    let (first, rest) = rest.split_at(6);
    let rest = if b.len() == 36 {
        match rest.split_first() {
            Some((b'-', r)) => r,
            _ => return false,
        }
    } else {
        rest
    };
    hex(first) && rest.len() == 9 && hex(&rest[..6]) && rest[6] == b'-' && hex(&rest[7..])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_both_formats_and_rejects_the_rest() {
        assert!(is_valid("5265877635-20250826-0100001AF629-AF"));
        assert!(is_valid("5265877635-20250826-010000-1AF629-AF"));
        for bad in [
            "",
            "0265877635-20250826-0100001AF629-AF", // NIP starts with 0
            "5005877635-20250826-0100001AF629-AF", // NIP digits 2-3 both zero
            "5265877635-20190826-0100001AF629-AF", // year before 2020
            "5265877635-20251326-0100001AF629-AF", // month 13
            "5265877635-20250800-0100001AF629-AF", // day 00
            "5265877635-20250826-0100001af629-AF", // lower-case hex
            "5265877635-20250826-0100001AF629_AF",
            "5265877635-20250826-010000X1AF629-AF", // 36 chars without the dash
            "../../../../etc/passwd-0000000000000",
            "5265877635-20250826-0100001AF629-AF0",
        ] {
            assert!(!is_valid(bad), "{bad:?}");
        }
    }
}
