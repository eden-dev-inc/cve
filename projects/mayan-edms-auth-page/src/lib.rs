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

/// Pause Mayan EDMS authentication page access.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_mayan_edms_auth_page(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_mayan_edms_auth_page(target: &[u8]) -> bool {
    // Match /authentication.
    let mut index = 0;
    if target.len() - index < 15
        || target[index] != b'/'
        || target[index + 1] != b'a'
        || target[index + 2] != b'u'
        || target[index + 3] != b't'
        || target[index + 4] != b'h'
        || target[index + 5] != b'e'
        || target[index + 6] != b'n'
        || target[index + 7] != b't'
        || target[index + 8] != b'i'
        || target[index + 9] != b'c'
        || target[index + 10] != b'a'
        || target[index + 11] != b't'
        || target[index + 12] != b'i'
        || target[index + 13] != b'o'
        || target[index + 14] != b'n'
    {
        return false;
    }
    index += 15;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
