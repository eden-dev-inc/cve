/// Walk an SDK-qualified original head and submit matching complete field lines in order.
/// The caller supplies the field name without its colon and borrows exactly the head bytes.
/// A failed submission or inconsistent head stops the walk.
fn delete_matching_headers<E>(
    head: &[u8],
    field: &[u8],
    invalid: E,
    mut submit: impl FnMut(usize, usize) -> Result<(), E>,
) -> Result<bool, E> {
    if field.is_empty() || !head.ends_with(b"\r\n\r\n") {
        return Err(invalid);
    }
    let Some(request_end) = head.windows(2).position(|pair| pair == b"\r\n") else {
        return Err(invalid);
    };
    let mut start = request_end + 2;
    let mut edited = false;
    loop {
        let Some(line_length) = head[start..].windows(2).position(|pair| pair == b"\r\n") else {
            return Err(invalid);
        };
        let line_end = start + line_length;
        let end = line_end + 2;
        if line_length == 0 {
            return if end == head.len() { Ok(edited) } else { Err(invalid) };
        }
        let line = &head[start..line_end];
        let Some(colon) = line.iter().position(|byte| *byte == b':') else {
            return Err(invalid);
        };
        if line[..colon].eq_ignore_ascii_case(field) {
            submit(start, end)?;
            edited = true;
        }
        start = end;
    }
}

#[cfg(test)]
mod tests {
    use super::delete_matching_headers;

    #[test]
    fn submits_only_complete_matching_lines() {
        let head = b"GET /health HTTP/1.1\r\nX-Probe: one\r\nOther: X-Probe\r\nX-Probe-More: two\r\nx-probe: three\r\n\r\n";
        let mut spans = Vec::new();
        let result = delete_matching_headers(head, b"X-Probe", (), |start, end| {
            spans.push((start, end));
            Ok(())
        });
        assert_eq!(result, Ok(true));
        assert_eq!(spans.len(), 2);
        assert_eq!(&head[spans[0].0..spans[0].1], b"X-Probe: one\r\n");
        assert_eq!(&head[spans[1].0..spans[1].1], b"x-probe: three\r\n");
        let retained = [&head[..spans[0].0], &head[spans[0].1..spans[1].0], &head[spans[1].1..]].concat();
        assert_eq!(retained, b"GET /health HTTP/1.1\r\nOther: X-Probe\r\nX-Probe-More: two\r\n\r\n");
    }

    #[test]
    fn stops_after_a_rejected_submission() {
        let head = b"GET /health HTTP/1.1\r\nX-Probe: one\r\nX-Probe: two\r\n\r\n";
        let mut calls = 0;
        let result = delete_matching_headers(head, b"X-Probe", "invalid", |_, _| {
            calls += 1;
            Err("rejected")
        });
        assert_eq!(result, Err("rejected"));
        assert_eq!(calls, 1);
    }
}
