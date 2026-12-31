//! The bundled decoder guard rejects declared Brotli on HTTP/1 request paths that do not accept it.

use eden_gateway_remediation::http1::Request;
use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE};

pub const STATE_BYTES: u32 = 0;
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
pub const REQUIRED_INPUTS: u64 = 0;

/// Compare tokens across all parsed coding lists, independently of body length.
fn restricted(value: &[u8]) -> bool {
    value.split(|byte| *byte == b',').any(|item| {
        let coding = item.trim_ascii();
        coding.eq_ignore_ascii_case(b"br")
    })
}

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
    for index in 0..count {
        let (name, value) = match request.header(index)? {
            Availability::Ready(Some(field)) => field,
            Availability::NeedMore => return Ok(Decision::NeedMore),
            Availability::Ready(None) | Availability::Unavailable => return Err(Failure),
        };
        if name.eq_ignore_ascii_case(b"content-encoding") && restricted(value) {
            return Ok(Decision::Refuse);
        }
    }
    Ok(Decision::Continue)
}
