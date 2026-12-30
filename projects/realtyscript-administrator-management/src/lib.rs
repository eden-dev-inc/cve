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

/// Pause Next Click Ventures RealtyScript user additions and administrator edits.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_realtyscript_administrator_management(target) {
        return Ok(Decision::Refuse);
    }
    if matches_realtyscript_administrator_management_2(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_realtyscript_administrator_management(target: &[u8]) -> bool {
    // Match /admin/addusers.php.
    let mut index = 0;
    if target.len() - index < 19
        || target[index] != b'/'
        || target[index + 1] != b'a'
        || target[index + 2] != b'd'
        || target[index + 3] != b'm'
        || target[index + 4] != b'i'
        || target[index + 5] != b'n'
        || target[index + 6] != b'/'
        || target[index + 7] != b'a'
        || target[index + 8] != b'd'
        || target[index + 9] != b'd'
        || target[index + 10] != b'u'
        || target[index + 11] != b's'
        || target[index + 12] != b'e'
        || target[index + 13] != b'r'
        || target[index + 14] != b's'
        || target[index + 15] != b'.'
        || target[index + 16] != b'p'
        || target[index + 17] != b'h'
        || target[index + 18] != b'p'
    {
        return false;
    }
    index += 19;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}

fn matches_realtyscript_administrator_management_2(target: &[u8]) -> bool {
    // Match /admin/editadmins.php.
    let mut index = 0;
    if target.len() - index < 21
        || target[index] != b'/'
        || target[index + 1] != b'a'
        || target[index + 2] != b'd'
        || target[index + 3] != b'm'
        || target[index + 4] != b'i'
        || target[index + 5] != b'n'
        || target[index + 6] != b'/'
        || target[index + 7] != b'e'
        || target[index + 8] != b'd'
        || target[index + 9] != b'i'
        || target[index + 10] != b't'
        || target[index + 11] != b'a'
        || target[index + 12] != b'd'
        || target[index + 13] != b'm'
        || target[index + 14] != b'i'
        || target[index + 15] != b'n'
        || target[index + 16] != b's'
        || target[index + 17] != b'.'
        || target[index + 18] != b'p'
        || target[index + 19] != b'h'
        || target[index + 20] != b'p'
    {
        return false;
    }
    index += 21;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
