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

/// Pause Admidio group and role list output.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_lists_show_php_0(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_lists_show_php_0(target: &[u8]) -> bool {
    // Match /modules/groups-roles/lists_show.php.
    let mut index = 0;
    if target.len() - index < 36
        || target[index] != b'/'
        || target[index + 1] != b'm'
        || target[index + 2] != b'o'
        || target[index + 3] != b'd'
        || target[index + 4] != b'u'
        || target[index + 5] != b'l'
        || target[index + 6] != b'e'
        || target[index + 7] != b's'
        || target[index + 8] != b'/'
        || target[index + 9] != b'g'
        || target[index + 10] != b'r'
        || target[index + 11] != b'o'
        || target[index + 12] != b'u'
        || target[index + 13] != b'p'
        || target[index + 14] != b's'
        || target[index + 15] != b'-'
        || target[index + 16] != b'r'
        || target[index + 17] != b'o'
        || target[index + 18] != b'l'
        || target[index + 19] != b'e'
        || target[index + 20] != b's'
        || target[index + 21] != b'/'
        || target[index + 22] != b'l'
        || target[index + 23] != b'i'
        || target[index + 24] != b's'
        || target[index + 25] != b't'
        || target[index + 26] != b's'
        || target[index + 27] != b'_'
        || target[index + 28] != b's'
        || target[index + 29] != b'h'
        || target[index + 30] != b'o'
        || target[index + 31] != b'w'
        || target[index + 32] != b'.'
        || target[index + 33] != b'p'
        || target[index + 34] != b'h'
        || target[index + 35] != b'p'
    {
        return false;
    }
    index += 36;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
