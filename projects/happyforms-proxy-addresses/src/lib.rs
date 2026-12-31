// SPDX-License-Identifier: MIT
use eden_gateway_remediation::http1::Request;
use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE};

/// Each decision depends only on this request.
pub const STATE_BYTES: u32 = 0;
/// Wait for the head, then decide without rewriting the request.
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
/// No body decoder is needed.
pub const REQUIRED_INPUTS: u64 = 0;

/// Match only the complete field name, ignoring ASCII case.
fn reserved(name: &[u8], field: &[u8]) -> bool {
    if name.len() != field.len() {
        return false;
    }
    let mut index = 0;
    while index < field.len() {
        if name[index].to_ascii_lowercase() != field[index] {
            return false;
        }
        index += 1;
    }
    true
}

/// Reserve forwarding metadata before Happyforms processing.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let count = match request.header_count() {
        Availability::Ready(count) => count,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    let mut index = 0;
    while index < count {
        match request.header(index)? {
            Availability::Ready(Some((name, _))) => {
                if reserved(name, b"client-ip")
                    || reserved(name, b"x-forwarded-for")
                {
                    return Ok(Decision::Refuse);
                }
            }
            Availability::NeedMore => return Ok(Decision::NeedMore),
            _ => return Ok(Decision::Refuse),
        }
        index += 1;
    }
    Ok(Decision::Continue)
}
