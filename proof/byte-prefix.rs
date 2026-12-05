/// Match the full prefix using only in-bounds reads of the original bytes.
fn prefix_matches(bytes: &[u8], prefix: &[u8]) -> bool {
    let Some(head) = bytes.get(..prefix.len()) else {
        return false;
    };
    // Keep the comparison local to the patch's import-free ABI.
    head.iter().zip(prefix).all(|(actual, expected)| core::hint::black_box(*actual) == *expected)
}

#[cfg(test)]
mod tests {
    use super::prefix_matches;

    #[test]
    fn agrees_with_complete_prefix_comparison() {
        let bytes: &[u8] = b"example";
        for prefix in [b"".as_slice(), b"ex", b"example", b"example suffix", b"Example"] {
            assert_eq!(prefix_matches(bytes, prefix), bytes.starts_with(prefix));
        }
    }
}
