//! As apps write them.

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};

pub fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn put_b64(out: &mut Vec<u8>, bytes: &[u8]) {
    let at = out.len();
    out.resize(at + bytes.len().div_ceil(3) * 4, 0);
    let n = URL_SAFE_NO_PAD.encode_slice(bytes, &mut out[at..]).expect("room for base64");
    out.truncate(at + n);
}

pub fn unb64(text: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(text.trim_end_matches('=')).ok()
}

/// Other length: refused.
pub fn unb64_exact<const N: usize>(text: &[u8]) -> Option<[u8; N]> {
    let mut b = [0; N];
    (text.len() == (N * 4).div_ceil(3) && URL_SAFE_NO_PAD.decode_slice(text, &mut b).ok()? == N).then_some(b)
}

pub fn b64_standard(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

/// Every number of two digits.
const fn pairs<const N: usize>(base: usize) -> [[u8; 2]; N] {
    let digits = b"0123456789abcdef";
    let mut all = [[0; 2]; N];
    let mut i = 0;
    while i < N {
        all[i] = [digits[i / base], digits[i % base]];
        i += 1;
    }
    all
}

const HEX: [[u8; 2]; 256] = pairs(16);
const DECIMAL: [[u8; 2]; 100] = pairs(10);

/// 8-4-4-4-12
pub fn uuid(id: u128) -> [u8; 36] {
    const AT: [usize; 16] = [0, 2, 4, 6, 9, 11, 14, 16, 19, 21, 24, 26, 28, 30, 32, 34];
    let mut out = [b'-'; 36];
    for (b, at) in id.to_be_bytes().into_iter().zip(AT) {
        out[at..at + 2].copy_from_slice(&HEX[usize::from(b)]);
    }
    out
}

pub fn uuid_text(id: u128) -> String {
    uuid(id).iter().map(|b| char::from(*b)).collect()
}

pub fn parse_uuid(text: &str) -> Option<u128> {
    let b = text.as_bytes();
    if b.len() != 36 {
        return None;
    }
    let mut id = 0u128;
    for (i, c) in b.iter().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            if *c != b'-' {
                return None;
            }
        } else {
            id = id << 4 | u128::from(char::from(*c).to_digit(16)?);
        }
    }
    Some(id)
}

/// `2026-12-21T21:11:00.123Z`
pub fn date(ms: u64) -> [u8; 24] {
    let (days, rest) = (ms / 86_400_000, ms % 86_400_000);
    // civil date from days since 1970, by 400-year eras that start in March
    let z = days + 719_468;
    let (era, doe) = (z / 146_097, z % 146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);

    let mut out = *b"0000-00-00T00:00:00.000Z";
    let mut put = |at: usize, n: u64| out[at..at + 2].copy_from_slice(&DECIMAL[n as usize]);
    put(0, year / 100 % 100);
    put(2, year % 100);
    put(5, month);
    put(8, day);
    put(11, rest / 3_600_000);
    put(14, rest / 60_000 % 60);
    put(17, rest / 1000 % 60);
    put(20, rest % 1000 / 10);
    out[22] = b'0' + (rest % 10) as u8;
    out
}

/// RFC 3339 in UTC, any number of fraction digits, cut to ms.
pub fn parse_date(text: &str) -> Option<u64> {
    let b = text.as_bytes();
    let num = |at: usize, len: usize| -> Option<u64> {
        b.get(at..at + len)?
            .iter()
            .try_fold(0, |n, c| c.is_ascii_digit().then(|| n * 10 + u64::from(c - b'0')))
    };
    let sep = |at: usize, c: &[u8]| b.get(at).is_some_and(|x| c.contains(x));
    if !(sep(4, b"-") && sep(7, b"-") && sep(10, b"Tt ") && sep(13, b":") && sep(16, b":")) {
        return None;
    }
    let (y, m, d) = (num(0, 4)?, num(5, 2)?, num(8, 2)?);
    let (h, min, s) = (num(11, 2)?, num(14, 2)?, num(17, 2)?);
    if y < 1970 || !(1..=12).contains(&m) || !(1..=31).contains(&d) || h > 23 || min > 59 || s > 60 {
        return None;
    }
    let mut at = 19;
    let mut ms = 0;
    if sep(at, b".,") {
        let digits = b[at + 1..].iter().take_while(|c| c.is_ascii_digit()).count();
        for i in 0..3 {
            ms = ms * 10 + if i < digits { u64::from(b[at + 1 + i] - b'0') } else { 0 };
        }
        at += 1 + digits;
    }
    if !matches!(&b[at..], b"Z" | b"z" | b"+00:00" | b"-00:00") {
        return None;
    }
    let y = y - u64::from(m <= 2);
    let (era, yoe) = (y / 400, y % 400);
    let mp = (m + 9) % 12;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + (153 * mp + 2) / 5 + d - 1;
    let days = (era * 146_097 + doe).checked_sub(719_468)?;
    Some((days * 86_400 + h * 3600 + min * 60 + s) * 1000 + ms)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_round_trip() {
        for (ms, text) in [
            (0, "1970-01-01T00:00:00.000Z"),
            (951_782_399_999, "2000-02-28T23:59:59.999Z"),
            (951_782_400_000, "2000-02-29T00:00:00.000Z"),
            (951_868_800_000, "2000-03-01T00:00:00.000Z"),
            (1_798_761_600_001, "2027-01-01T00:00:00.001Z"),
            (4_107_542_400_000, "2100-03-01T00:00:00.000Z"),
        ] {
            assert_eq!(date(ms), text.as_bytes());
            assert_eq!(parse_date(text), Some(ms));
        }
        let mut ms = 7;
        while ms < 5_000_000_000_000 {
            assert_eq!(parse_date(std::str::from_utf8(&date(ms)).unwrap()), Some(ms));
            ms += 86_399_999 * 13 + 1;
        }
    }

    #[test]
    fn dates_as_apps_send_them() {
        assert_eq!(parse_date("2026-12-21T21:11:00.1234567Z"), Some(1_797_887_460_123));
        assert_eq!(parse_date("2026-12-21T21:11:00.1Z"), Some(1_797_887_460_100));
        assert_eq!(parse_date("2026-12-21T21:11:00+00:00"), Some(1_797_887_460_000));
        // leap second
        assert_eq!(parse_date("2026-12-31T23:59:60Z"), Some(1_798_761_600_000));
        for bad in ["", "2026-12-21", "2026-12-21T21:11:00", "2026-12-21T21:11:00-05:00"] {
            assert_eq!(parse_date(bad), None, "{bad}");
        }
        for (at, wrong) in [
            (0, "1969"),
            (4, "/"),
            (5, "00"),
            (5, "13"),
            (7, "/"),
            (8, "00"),
            (8, "32"),
            (10, "_"),
            (11, "24"),
            (13, "."),
            (14, "60"),
            (16, "."),
            (17, "61"),
        ] {
            let mut bad = "2026-12-21T21:11:00Z".to_owned();
            bad.replace_range(at..at + wrong.len(), wrong);
            assert_eq!(parse_date(&bad), None, "{bad}");
        }
    }

    #[test]
    fn uuids_round_trip() {
        let id = 0x0123_4567_89ab_cdef_0011_2233_4455_6677;
        assert_eq!(uuid_text(id), "01234567-89ab-cdef-0011-223344556677");
        assert_eq!(parse_uuid("01234567-89AB-cdef-0011-223344556677"), Some(id));
        assert_eq!(parse_uuid("0123456789abcdef0011223344556677"), None);
    }

    #[test]
    fn base64_exact_refuses_other_lengths() {
        assert_eq!(unb64_exact::<3>(b"AQID"), Some([1, 2, 3]));
        assert_eq!(unb64_exact::<3>(b"AQIDBA"), None);
        assert_eq!(unb64_exact::<4>(b"AQIDBA"), Some([1, 2, 3, 4]));
    }
}
