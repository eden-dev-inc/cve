/// Match a complete, nonempty signature under ASCII case folding.
/// An empty body or a signature longer than the body has no matching window.
fn contains_signature(body: &[u8], signature: &[u8]) -> bool {
    !signature.is_empty() && body.windows(signature.len()).any(|window| window.eq_ignore_ascii_case(signature))
}

#[cfg(test)]
mod tests {
    use super::contains_signature;

    #[test]
    fn requires_a_complete_nonempty_window() {
        assert!(!contains_signature(b"", b"sample"));
        assert!(!contains_signature(b"sample", b""));
        assert!(!contains_signature(b"samp", b"sample"));
        assert!(contains_signature(b"Example SAMPLE", b"sample"));
    }
}
