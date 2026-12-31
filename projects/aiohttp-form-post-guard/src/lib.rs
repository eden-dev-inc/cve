//! Bound ordinary URL-encoded form fields on HTTP/1 routes that expect plain forms.

use eden_gateway_remediation::http1::Request;
use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE};

pub const STATE_BYTES: u32 = 0;
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
pub const REQUIRED_INPUTS: u64 = 0;

const FORM: &[u8] = b"application/x-www-form-urlencoded";
/// Match the default aiohttp form budget. Empty segments also consume a slot.
const MAX_FIELDS: usize = 1_000;

/// Apply the configured request policy only to a complete HTTP/1 message.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    if !request.message().is_complete() {
        return Ok(Decision::NeedMore);
    }
    let count = match request.header_count() {
        Availability::Ready(count) => count,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Err(Failure),
    };
    let mut form = false;
    let mut encoded = false;
    for index in 0..count {
        let (name, value) = match request.header(index)? {
            Availability::Ready(Some(field)) => field,
            Availability::NeedMore => return Ok(Decision::NeedMore),
            Availability::Ready(None) | Availability::Unavailable => return Err(Failure),
        };
        if name.eq_ignore_ascii_case(b"content-type") {
            let media = value.split(|byte| *byte == b';').next().ok_or(Failure)?;
            form |= media.trim_ascii().eq_ignore_ascii_case(FORM);
        }
        if name.eq_ignore_ascii_case(b"content-encoding") {
            encoded |= value
                .split(|byte| *byte == b',')
                .any(|item| !item.trim_ascii().eq_ignore_ascii_case(b"identity"));
        }
    }
    if !form {
        return Ok(Decision::Continue);
    }
    // The body range is the message as observed, without content decoding.
    if encoded {
        return Ok(Decision::Refuse);
    }
    let range = match request.body_range() {
        Availability::Ready(range) => range,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Err(Failure),
    };
    let message = request.message();
    let body = match message.bytes(range)? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Err(Failure),
    };
    // Delimit before decoding. An encoded ampersand belongs to its field.
    let mut remaining = MAX_FIELDS;
    for byte in body {
        if *byte == b'&' {
            remaining -= 1;
            if remaining == 0 {
                return Ok(Decision::Refuse);
            }
        }
    }
    Ok(Decision::Continue)
}
