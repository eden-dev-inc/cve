//! Check raw tag openings on the PostX route alongside plain text, comparisons and out-of-scope paths.
//!
//! This route checks raw tag openings in the body. Encoded content and file rendering need application checks.

use eden_gateway_remediation::http1::Request;
use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE};

pub const STATE_BYTES: u32 = 0;
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
pub const REQUIRED_INPUTS: u64 = 0;

const ROUTE: &[u8] = b"/api/cms/postx";

/// Recognize literal tag openings while leaving ordinary comparisons such as "x < 5" alone.
fn has_markup(body: &[u8]) -> bool {
    body.windows(2).any(|pair| pair[0] == b'<' && (pair[1].is_ascii_alphabetic() || matches!(pair[1], b'/' | b'!' | b'?')))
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
    if has_markup(body) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}
