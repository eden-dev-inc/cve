/// Interpret one ASCII hex digit for the percent decoder.
fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

/// Yield one decoded byte and the rest of the original view.
fn decoded_byte(bytes: &[u8]) -> Option<(u8, &[u8])> {
    if let [b'%', high, low, rest @ ..] = bytes {
        if let (Some(high), Some(low)) = (hex_digit(*high), hex_digit(*low)) {
            return Some(((high << 4) | low, rest));
        }
    }
    bytes.split_first().map(|(byte, rest)| (*byte, rest))
}

/// Compare an entire nonempty signature against successive decoded windows.
fn contains_ci_decoded(mut region: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return false;
    }
    while let Some((_, tail)) = decoded_byte(region) {
        let mut candidate = region;
        let mut matched = true;
        for &expected in needle {
            let Some((byte, rest)) = decoded_byte(candidate) else {
                matched = false;
                break;
            };
            if !byte.eq_ignore_ascii_case(&expected) {
                matched = false;
                break;
            }
            candidate = rest;
        }
        if matched {
            return true;
        }
        region = tail;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::contains_ci_decoded;

    #[test]
    fn only_complete_original_windows_match() {
        assert!(!contains_ci_decoded(b"", b"abc"));
        assert!(!contains_ci_decoded(b"AB", b"abc"));
        assert!(!contains_ci_decoded(b"Z%41b", b"abc"));
        assert!(contains_ci_decoded(b"Z%41bc", b"ABC"));
        assert!(contains_ci_decoded(b"!", b"!"));
        assert!(!contains_ci_decoded(b"x", b""));
    }

    #[test]
    fn advances_over_decoded_symbols_and_preserves_malformed_escapes() {
        assert!(contains_ci_decoded(b"%41-b", b"a-B"));
        assert!(!contains_ci_decoded(b"%41-b", b"41"));
        assert!(contains_ci_decoded(b"%xz", b"%XZ"));
        assert!(contains_ci_decoded(b"x%", b"x%"));
    }
}
