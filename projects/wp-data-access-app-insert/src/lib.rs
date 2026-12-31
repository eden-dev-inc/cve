// SPDX-License-Identifier: MIT

use eden_gateway_remediation::http1::Request;
use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE};

/// Each request is independent.
pub const STATE_BYTES: u32 = 0;
/// Wait for the request head, then forward or refuse without edits.
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
/// Only the HTTP/1 target is needed.
pub const REQUIRED_INPUTS: u64 = 0;

/// Pause the WP Data Access REST insert action.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    // Compare /wpda/app/insert once, up to its path boundary.
    if target.len() < 16
        || target[0] != b'/'
        || target[1] != b'w'
        || target[2] != b'p'
        || target[3] != b'd'
        || target[4] != b'a'
        || target[5] != b'/'
        || target[6] != b'a'
        || target[7] != b'p'
        || target[8] != b'p'
        || target[9] != b'/'
        || target[10] != b'i'
        || target[11] != b'n'
        || target[12] != b's'
        || target[13] != b'e'
        || target[14] != b'r'
        || target[15] != b't'
    {
        return Ok(Decision::Continue);
    }
    if target.len() == 16 || target[16] == b'?' {
        return Ok(Decision::Refuse);
    }
    if target[16] == b'/' && (target.len() == 17 || target[17] == b'?') {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}
