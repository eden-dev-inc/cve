//! Compare relative references with explicit URL schemes in API request targets and bodies.
//!
//! This API route checks literal URL schemes. Verify the actual upgrade path and proxy behavior independently.

use eden_gateway_remediation::http1::Request;
use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE};

pub const STATE_BYTES: u32 = 0;
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
pub const REQUIRED_INPUTS: u64 = 0;

const ROUTE: &[u8] = b"/api/";

/// Look for a literal scheme followed by an authority delimiter in the target or body.
/// This policy only fits API routes that expect relative references.
fn has_absolute_url(input: &[u8]) -> bool {
    let mut scheme = false;
    for (i, &byte) in input.iter().enumerate() {
        if scheme && byte == b':' && matches!(input.get(i + 1..), Some([b'/', b'/', ..])) {
            return true;
        }
        scheme = byte.is_ascii_alphabetic() || (scheme && (byte.is_ascii_digit() || matches!(byte, b'+' | b'-' | b'.')));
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
    if has_absolute_url(target) || has_absolute_url(body) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}
