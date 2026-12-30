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

/// Pause OpenEMR list maintenance.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_lists_touch_php_0(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_lists_touch_php_0(target: &[u8]) -> bool {
    // Match /library/ajax/lists_touch.php.
    let mut index = 0;
    if target.len() - index < 29
        || target[index] != b'/'
        || target[index + 1] != b'l'
        || target[index + 2] != b'i'
        || target[index + 3] != b'b'
        || target[index + 4] != b'r'
        || target[index + 5] != b'a'
        || target[index + 6] != b'r'
        || target[index + 7] != b'y'
        || target[index + 8] != b'/'
        || target[index + 9] != b'a'
        || target[index + 10] != b'j'
        || target[index + 11] != b'a'
        || target[index + 12] != b'x'
        || target[index + 13] != b'/'
        || target[index + 14] != b'l'
        || target[index + 15] != b'i'
        || target[index + 16] != b's'
        || target[index + 17] != b't'
        || target[index + 18] != b's'
        || target[index + 19] != b'_'
        || target[index + 20] != b't'
        || target[index + 21] != b'o'
        || target[index + 22] != b'u'
        || target[index + 23] != b'c'
        || target[index + 24] != b'h'
        || target[index + 25] != b'.'
        || target[index + 26] != b'p'
        || target[index + 27] != b'h'
        || target[index + 28] != b'p'
    {
        return false;
    }
    index += 29;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
