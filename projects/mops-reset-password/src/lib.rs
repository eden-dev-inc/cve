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

/// Pause MOPS moPS password resets.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_mops_reset_password(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_mops_reset_password(target: &[u8]) -> bool {
    // Match /api/v1/users/resetpassword.
    let mut index = 0;
    if target.len() - index < 27
        || target[index] != b'/'
        || target[index + 1] != b'a'
        || target[index + 2] != b'p'
        || target[index + 3] != b'i'
        || target[index + 4] != b'/'
        || target[index + 5] != b'v'
        || target[index + 6] != b'1'
        || target[index + 7] != b'/'
        || target[index + 8] != b'u'
        || target[index + 9] != b's'
        || target[index + 10] != b'e'
        || target[index + 11] != b'r'
        || target[index + 12] != b's'
        || target[index + 13] != b'/'
        || target[index + 14] != b'r'
        || target[index + 15] != b'e'
        || target[index + 16] != b's'
        || target[index + 17] != b'e'
        || target[index + 18] != b't'
        || target[index + 19] != b'p'
        || target[index + 20] != b'a'
        || target[index + 21] != b's'
        || target[index + 22] != b's'
        || target[index + 23] != b'w'
        || target[index + 24] != b'o'
        || target[index + 25] != b'r'
        || target[index + 26] != b'd'
    {
        return false;
    }
    index += 27;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
