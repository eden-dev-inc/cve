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

/// Pause Dolibarr public recruitment view.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_view_php_0(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_view_php_0(target: &[u8]) -> bool {
    // Match /public/recruitment/view.php.
    let mut index = 0;
    if target.len() - index < 28
        || target[index] != b'/'
        || target[index + 1] != b'p'
        || target[index + 2] != b'u'
        || target[index + 3] != b'b'
        || target[index + 4] != b'l'
        || target[index + 5] != b'i'
        || target[index + 6] != b'c'
        || target[index + 7] != b'/'
        || target[index + 8] != b'r'
        || target[index + 9] != b'e'
        || target[index + 10] != b'c'
        || target[index + 11] != b'r'
        || target[index + 12] != b'u'
        || target[index + 13] != b'i'
        || target[index + 14] != b't'
        || target[index + 15] != b'm'
        || target[index + 16] != b'e'
        || target[index + 17] != b'n'
        || target[index + 18] != b't'
        || target[index + 19] != b'/'
        || target[index + 20] != b'v'
        || target[index + 21] != b'i'
        || target[index + 22] != b'e'
        || target[index + 23] != b'w'
        || target[index + 24] != b'.'
        || target[index + 25] != b'p'
        || target[index + 26] != b'h'
        || target[index + 27] != b'p'
    {
        return false;
    }
    index += 28;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
