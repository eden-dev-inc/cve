//! Check integer basket counts alongside decimal and exponent quantities in JSON on the add-to-cart route.
//!
//! Use only for JSON carts requiring integer counts. Check your add-on, route and accepted number formats.

use eden_gateway_remediation::http1::Request;
use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE};

pub const STATE_BYTES: u32 = 0;
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
pub const REQUIRED_INPUTS: u64 = 0;

const ROUTE: &[u8] = b"/wc-ajax/add_to_cart";

const FIELD: &[u8] = b"quantity";

fn skip_space(mut input: &[u8]) -> &[u8] {
    while let [b' ' | b'\n' | b'\r' | b'\t', rest @ ..] = input {
        input = rest;
    }
    input
}

/// Decode one escaped ASCII key character. Other code points cannot match this field.
fn ascii_escape(digits: &[u8]) -> Option<u8> {
    let mut n = 0u16;
    for &c in digits {
        n = (n << 4) | (c as char).to_digit(16)? as u16;
    }
    u8::try_from(n).ok().filter(u8::is_ascii)
}

/// Consume a complete quoted token once, keeping escaped delimiters inside the string.
/// The application still owns full JSON validation.
fn field_token(mut input: &[u8]) -> Option<(bool, &[u8])> {
    let mut expected = FIELD.iter();
    let mut matches = true;
    loop {
        let (&byte, rest) = input.split_first()?;
        input = rest;
        let decoded = match byte {
            b'"' => return Some((matches && expected.next().is_none(), input)),
            b'\\' => {
                let (&escape, rest) = input.split_first()?;
                input = rest;
                if escape == b'u' {
                    let (digits, tail) = input.split_at_checked(4)?;
                    input = tail;
                    ascii_escape(digits)
                } else {
                    // None of the single-character JSON escapes occur in FIELD.
                    None
                }
            }
            other => Some(other),
        };
        matches &= matches!((expected.next(), decoded), (Some(a), Some(b)) if a.eq_ignore_ascii_case(&b));
    }
}

/// An integer-only checkout rejects decimal and exponent notation even for whole amounts.
/// Compare the number spelling without allocating or converting to floating point.
fn non_integer(input: &[u8]) -> bool {
    let [b':', value @ ..] = skip_space(input) else {
        return false;
    };
    let mut value = skip_space(value);
    if let [b'"', rest @ ..] = value {
        value = skip_space(rest);
    }
    if let [b'+' | b'-', rest @ ..] = value {
        value = rest;
    }
    let digits = value.len();
    while let [b'0'..=b'9', rest @ ..] = value {
        value = rest;
    }
    match value {
        [b'.', b'0'..=b'9', ..] => true,
        [b'e' | b'E', exponent @ ..] if value.len() < digits => {
            matches!(exponent, [b'0'..=b'9', ..] | [b'+' | b'-', b'0'..=b'9', ..])
        }
        _ => false,
    }
}

fn restricted_member(mut input: &[u8]) -> bool {
    while let Some((&byte, rest)) = input.split_first() {
        input = rest;
        if byte != b'"' {
            continue;
        }
        let Some((is_field, tail)) = field_token(input) else {
            return false;
        };
        input = tail;
        if is_field && non_integer(input) {
            return true;
        }
    }
    false
}

/// Inspect only complete requests on the configured HTTP/1 route.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(target) => target,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Err(Failure),
    };
    // The isolated ABI has no libc comparison routine.
    if target.len() < ROUTE.len() || !target.iter().zip(ROUTE).all(|(&a, &b)| core::hint::black_box(a) == b) {
        return Ok(Decision::Continue);
    }
    let message = request.message();
    if !message.is_complete() {
        return Ok(Decision::NeedMore);
    }
    let range = match request.body_range() {
        Availability::Ready(range) => range,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Err(Failure),
    };
    let body = match message.bytes(range)? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Err(Failure),
    };
    if restricted_member(body) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}
