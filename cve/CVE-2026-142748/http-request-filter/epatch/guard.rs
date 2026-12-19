//! Refuse NemesIIS compiler-directive breakout shapes on the original frame.
//!
//! The installation selects the protected origin. This callback reads the
//! original HTTP/1.1 request line and contributes only a forwarding
//! decision. It refuses request lines that carry the published
//! exploitation shape for CVE-2026-142748: a quotation mark (ASCII,
//! typographic, full-width or percent-encoded), a comma, digits and a
//! closing bracket, immediately followed by a line break or Unicode line
//! separator, in that order. Ordinary request lines continue unchanged.
//! Literal fullwidth comma, decimal digits and right parenthesis share
//! the ASCII decision classes. No request bytes are rewritten.
//! The module owns no storage, allocator, background work or persistent
//! state, and submits no edits.

use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE};
use eden_gateway_remediation::native_http_v3::Request;

/// No state persists between invocations.
pub const STATE_BYTES: u32 = 0;
/// The callback can continue, refuse, or await more original input.
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
/// The callback uses only the standard message and header-readiness views.
pub const REQUIRED_INPUTS: u64 = 0;

/// Return the first delimiter position in the half-open byte range, or its end.
fn delimiter_offset(bytes: &[u8], start: usize, end: usize, delimiter: u8) -> usize {
    let mut offset = start;
    while offset < end && bytes[offset] != delimiter {
        offset += 1;
    }
    offset
}

/// Return the end of the first line after dropping an immediately preceding CR.
fn line_end(head: &[u8]) -> usize {
    let end = delimiter_offset(head, 0, head.len(), b'\n');
    if end > 0 && head[end - 1] == b'\r' { end - 1 } else { end }
}

/// Check a three-byte UTF-8 sequence at the offset.
fn utf8_at(head: &[u8], offset: usize, end: usize, b0: u8, b1: u8, b2: u8) -> bool {
    offset + 3 <= end && head[offset] == b0 && head[offset + 1] == b1 && head[offset + 2] == b2
}

/// Check one case-insensitive hexadecimal digit.
fn hex_digit(actual: u8, expected: u8) -> bool {
    let digit = actual >= b'0' && actual <= b'9' || actual >= b'a' && actual <= b'f' || actual >= b'A' && actual <= b'F';
    digit && (actual | 0x20) == (expected | 0x20)
}

/// Check a two-digit percent-encoded byte, for example `%0A` or `%22`.
fn pct_byte(head: &[u8], offset: usize, end: usize, high: u8, low: u8) -> bool {
    offset + 3 <= end && head[offset] == b'%' && hex_digit(head[offset + 1], high) && hex_digit(head[offset + 2], low)
}

/// Check a four-digit percent-encoded code unit, for example `%u2028`.
fn pct_unit(head: &[u8], offset: usize, end: usize, h0: u8, h1: u8, h2: u8, h3: u8) -> bool {
    offset + 6 <= end
        && head[offset] == b'%'
        && (head[offset + 1] == b'u' || head[offset + 1] == b'U')
        && hex_digit(head[offset + 2], h0)
        && hex_digit(head[offset + 3], h1)
        && hex_digit(head[offset + 4], h2)
        && hex_digit(head[offset + 5], h3)
}

/// Return the end of the first quote, or the line boundary if none is present.
fn quote_marker_end(head: &[u8], end: usize) -> usize {
    let mut offset = 0;
    while offset < end {
        let byte = head[offset];
        if byte == b'"' || byte == b'\'' {
            return offset + 1;
        }
        if byte == 0xE2 {
            if utf8_at(head, offset, end, 0xE2, 0x80, 0x9C)
                || utf8_at(head, offset, end, 0xE2, 0x80, 0x9D)
                || utf8_at(head, offset, end, 0xE2, 0x80, 0x98)
                || utf8_at(head, offset, end, 0xE2, 0x80, 0x99)
            {
                return offset + 3;
            }
        }
        if byte == 0xEF {
            if utf8_at(head, offset, end, 0xEF, 0xBC, 0x82) || utf8_at(head, offset, end, 0xEF, 0xBC, 0x87) {
                return offset + 3;
            }
        }
        if byte == b'%' {
            if pct_byte(head, offset, end, b'2', b'2') || pct_byte(head, offset, end, b'2', b'7') {
                return offset + 3;
            }
            if pct_unit(head, offset, end, b'0', b'0', b'2', b'2')
                || pct_unit(head, offset, end, b'2', b'0', b'1', b'C')
                || pct_unit(head, offset, end, b'2', b'0', b'1', b'D')
                || pct_unit(head, offset, end, b'2', b'0', b'1', b'8')
                || pct_unit(head, offset, end, b'2', b'0', b'1', b'9')
                || pct_unit(head, offset, end, b'F', b'F', b'0', b'2')
                || pct_unit(head, offset, end, b'F', b'F', b'0', b'7')
            {
                return offset + 6;
            }
        }
        offset += 1;
    }
    end
}

/// Return true when a line break or line separator starts at `offset`,
/// counting raw, UTF-8 and percent-encoded forms.
fn separator_at(head: &[u8], offset: usize) -> bool {
    let end = head.len();
    if offset >= end {
        return false;
    }
    let byte = head[offset];
    if byte == b'\n' || byte == b'\r' {
        return true;
    }
    if byte == 0xE2 {
        return utf8_at(head, offset, end, 0xE2, 0x80, 0xA8) || utf8_at(head, offset, end, 0xE2, 0x80, 0xA9);
    }
    if byte == b'%' {
        if pct_byte(head, offset, end, b'0', b'A') || pct_byte(head, offset, end, b'0', b'D') {
            return true;
        }
        return pct_unit(head, offset, end, b'2', b'0', b'2', b'8') || pct_unit(head, offset, end, b'2', b'0', b'2', b'9');
    }
    false
}

/// The decision uses only these classes after the first quote.
enum Token {
    Comma,
    Digit,
    Close,
    Other,
}

/// Match a fullwidth UTF-8 token only within the request line. A partial
/// scalar is never promoted to punctuation. This does not normalize the URL.
fn fullwidth(tail: u8) -> Token {
    match tail {
        0x8C => Token::Comma,
        0x90..=0x99 => Token::Digit,
        0x89 => Token::Close,
        _ => Token::Other,
    }
}

/// Return one class and the offset immediately after it. Consume a valid
/// escape as a unit so its spelling never supplies an unrelated decimal.
fn next_token(head: &[u8], offset: usize, end: usize) -> (Token, usize) {
    let byte = head[offset];
    if end - offset >= 3 {
        let a = head[offset + 1];
        let b = head[offset + 2];
        if byte == 0xEF && a == 0xBC {
            return (fullwidth(b), offset + 3);
        }
        if byte == b'%' {
            if a == b'2' && hex_digit(b, b'C') {
                return (Token::Comma, offset + 3);
            }
            if a == b'3' && b.is_ascii_digit() {
                return (Token::Digit, offset + 3);
            }
            if (a == b'2' && b == b'9') || (a == b'5' && hex_digit(b, b'D')) {
                return (Token::Close, offset + 3);
            }
            if a.is_ascii_hexdigit() && b.is_ascii_hexdigit() {
                return (Token::Other, offset + 3);
            }
            if (a == b'u' || a == b'U')
                && end - offset >= 6
                && b.is_ascii_hexdigit()
                && head[offset + 3].is_ascii_hexdigit()
                && head[offset + 4].is_ascii_hexdigit()
                && head[offset + 5].is_ascii_hexdigit()
            {
                return (Token::Other, offset + 6);
            }
        }
    }
    let token = match byte {
        b',' => Token::Comma,
        b'0'..=b'9' => Token::Digit,
        b')' | b']' => Token::Close,
        _ => Token::Other,
    };
    (token, offset + 1)
}

/// Recognize the ordered suffix in one forward pass. An unrelated closing
/// token does not hide a later closing token next to a separator.
fn breakout_after_quote(head: &[u8], start: usize, end: usize) -> bool {
    enum Need {
        Comma,
        Digit,
        Close,
    }
    let mut need = Need::Comma;
    let mut offset = start;
    while offset < end {
        let (token, after) = next_token(head, offset, end);
        match (&need, token) {
            (Need::Comma, Token::Comma) => need = Need::Digit,
            (Need::Digit, Token::Digit) => need = Need::Close,
            (Need::Close, Token::Close) if separator_at(head, after) => return true,
            _ => {}
        }
        offset = after;
    }
    false
}

/// Later quotes cannot start an ordered match that the first quote misses.
fn breakout_shape(head: &[u8], end: usize) -> bool {
    let start = quote_marker_end(head, end);
    breakout_after_quote(head, start, end)
}

/// Apply the reviewed breakout test after the original message completes.
///
/// Unavailable parser information returns an SDK failure. The edit collector
/// remains unchanged for every forwarding decision.
pub fn evaluate(request: &Request<'_>, edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let _ = edits;
    let _ = match request.header_count() {
        Availability::Ready(count) => count,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Err(Failure),
    };
    let message = request.message();
    if !message.is_complete() {
        return Ok(Decision::NeedMore);
    }
    let head = message.prefix();
    let end = line_end(head);
    if breakout_shape(head, end) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}
