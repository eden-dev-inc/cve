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

/// Pause SoftwareZon myShop footer management.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    // Compare /admin/manage-footer once, up to its path boundary.
    if target.len() < 20
        || target[0] != b'/'
        || target[1] != b'a'
        || target[2] != b'd'
        || target[3] != b'm'
        || target[4] != b'i'
        || target[5] != b'n'
        || target[6] != b'/'
        || target[7] != b'm'
        || target[8] != b'a'
        || target[9] != b'n'
        || target[10] != b'a'
        || target[11] != b'g'
        || target[12] != b'e'
        || target[13] != b'-'
        || target[14] != b'f'
        || target[15] != b'o'
        || target[16] != b'o'
        || target[17] != b't'
        || target[18] != b'e'
        || target[19] != b'r'
    {
        return Ok(Decision::Continue);
    }
    if target.len() == 20 || target[20] == b'?' {
        return Ok(Decision::Refuse);
    }
    if target[20] == b'/' && (target.len() == 21 || target[21] == b'?') {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}
