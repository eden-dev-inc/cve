// SPDX-License-Identifier: MIT

use eden_gateway_remediation::http1::Request;
use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE};

/// Each request is independent.
pub const STATE_BYTES: u32 = 0;
/// Wait for the request head, then forward or refuse without edits.
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
/// Only the HTTP/1 request head is needed.
pub const REQUIRED_INPUTS: u64 = 0;

/// Reserve the configured request fields for a trusted intermediary.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let count = match request.header_count() {
        Availability::Ready(count) => count,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    for index in 0..count {
        let name = match request.header(index)? {
            Availability::Ready(Some((name, _))) => name,
            Availability::NeedMore => return Ok(Decision::NeedMore),
            _ => return Ok(Decision::Refuse),
        };
        if name.eq_ignore_ascii_case(b"condition")
            || name.eq_ignore_ascii_case(b"live-channel-condition")
        {
            return Ok(Decision::Refuse);
        }
    }
    Ok(Decision::Continue)
}
