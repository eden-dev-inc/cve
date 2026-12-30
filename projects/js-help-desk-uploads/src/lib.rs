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

/// Pause JS Help Desk for WordPress direct ticket attachment access.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_js_help_desk_uploads(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_js_help_desk_uploads(target: &[u8]) -> bool {
    // Match /wp-content/uploads/jssupportticketdata.
    let mut index = 0;
    if target.len() - index < 39
        || target[index] != b'/'
        || target[index + 1] != b'w'
        || target[index + 2] != b'p'
        || target[index + 3] != b'-'
        || target[index + 4] != b'c'
        || target[index + 5] != b'o'
        || target[index + 6] != b'n'
        || target[index + 7] != b't'
        || target[index + 8] != b'e'
        || target[index + 9] != b'n'
        || target[index + 10] != b't'
        || target[index + 11] != b'/'
        || target[index + 12] != b'u'
        || target[index + 13] != b'p'
        || target[index + 14] != b'l'
        || target[index + 15] != b'o'
        || target[index + 16] != b'a'
        || target[index + 17] != b'd'
        || target[index + 18] != b's'
        || target[index + 19] != b'/'
        || target[index + 20] != b'j'
        || target[index + 21] != b's'
        || target[index + 22] != b's'
        || target[index + 23] != b'u'
        || target[index + 24] != b'p'
        || target[index + 25] != b'p'
        || target[index + 26] != b'o'
        || target[index + 27] != b'r'
        || target[index + 28] != b't'
        || target[index + 29] != b't'
        || target[index + 30] != b'i'
        || target[index + 31] != b'c'
        || target[index + 32] != b'k'
        || target[index + 33] != b'e'
        || target[index + 34] != b't'
        || target[index + 35] != b'd'
        || target[index + 36] != b'a'
        || target[index + 37] != b't'
        || target[index + 38] != b'a'
    {
        return false;
    }
    index += 39;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/'
}
