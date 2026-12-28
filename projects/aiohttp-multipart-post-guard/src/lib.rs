//! Limit the complete HTTP/1 multipart form body, including part headers and boundaries.

use eden_gateway_remediation::http1::Request;
use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE};

pub const STATE_BYTES: u32 = 0;
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
pub const REQUIRED_INPUTS: u64 = 0;

/// This listener accepts small multipart forms only.
const MAX_FORM_BYTES: usize = 4096;

/// Apply the limit to a declared media type. A parameter can name an
/// unrelated format and must not select this policy by itself.
fn multipart(value: &[u8]) -> bool {
    let media = value.split(|byte| *byte == b';').next().unwrap_or_default();
    media.trim_ascii().eq_ignore_ascii_case(b"multipart/form-data")
}

/// Use the original field list and body range supplied by the HTTP/1 host.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let message = request.message();
    if !message.is_complete() {
        return Ok(Decision::NeedMore);
    }
    let count = match request.header_count() {
        Availability::Ready(count) => count,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Err(Failure),
    };
    for index in 0..count {
        let (name, value) = match request.header(index)? {
            Availability::Ready(Some(field)) => field,
            Availability::NeedMore => return Ok(Decision::NeedMore),
            Availability::Ready(None) | Availability::Unavailable => return Err(Failure),
        };
        if !name.eq_ignore_ascii_case(b"content-type") || !multipart(value) {
            continue;
        }
        let range = match request.body_range() {
            Availability::Ready(range) => range,
            Availability::NeedMore => return Ok(Decision::NeedMore),
            Availability::Unavailable => return Err(Failure),
        };
        return match message.bytes(range)? {
            Availability::Ready(body) if body.len() > MAX_FORM_BYTES => Ok(Decision::Refuse),
            Availability::Ready(_) => Ok(Decision::Continue),
            Availability::NeedMore => Ok(Decision::NeedMore),
            Availability::Unavailable => Err(Failure),
        };
    }
    Ok(Decision::Continue)
}
