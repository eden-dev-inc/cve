/// Resolve the first matching field against the original view that supplied its range.
fn preferred_field<'a>(
    primary: &'a [u8],
    fallback: &'a [u8],
    locate: impl Fn(&[u8]) -> Option<(usize, usize)>,
) -> Option<&'a [u8]> {
    let (view, (start, end)) = match locate(primary) {
        Some(range) => (primary, range),
        None => (fallback, locate(fallback)?),
    };
    view.get(start..end)
}

#[cfg(test)]
mod tests {
    use super::preferred_field;

    #[test]
    fn each_selected_range_stays_with_its_view() {
        let frame = b"prefix: neutral";
        let body = b"body";
        let locate = |view: &[u8]| view.starts_with(b"prefix: ").then_some((8, 15));
        assert_eq!(preferred_field(body, frame, locate), Some(&b"neutral"[..]));
        assert_eq!(preferred_field(b"prefix: sample!", frame, locate), Some(&b"sample!"[..]));
        assert_eq!(preferred_field(body, b"other", locate), None);
    }

    #[test]
    fn invalid_locations_do_not_produce_a_slice() {
        assert_eq!(preferred_field(b"left", b"right", |_| Some((2, 1))), None);
        assert_eq!(preferred_field(b"left", b"right", |_| Some((1, 9))), None);
    }
}
