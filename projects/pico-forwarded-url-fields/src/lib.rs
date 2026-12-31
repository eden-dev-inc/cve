// SPDX-License-Identifier: MIT

use eden_gateway_remediation::http1::Request;
use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE};

/// Evaluate each request independently.
pub const STATE_BYTES: u32 = 0;
/// Wait for complete fields before accepting any request.
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
/// Inspect only the standard HTTP/1 request head.
pub const REQUIRED_INPUTS: u64 = 0;

/// Reserve trusted fields at the external Pico listener.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let count = match request.header_count() {
        Availability::Ready(count) => count,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    for index in 0..count {
        let (key, _) = match request.header(index)? {
            Availability::Ready(Some(field)) => field,
            Availability::NeedMore => return Ok(Decision::NeedMore),
            Availability::Ready(None) | Availability::Unavailable => return Ok(Decision::Refuse),
        };
        if key.eq_ignore_ascii_case(b"X-Forwarded-Host")
            || key.eq_ignore_ascii_case(b"X-Forwarded-Proto")
            || key.eq_ignore_ascii_case(b"X-Forwarded-Port")
        {
            return Ok(Decision::Refuse);
        }
    }
    Ok(Decision::Continue)
}
