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

/// Pause yangzongzhuan RuoYi role user selection.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_ruoyi_role_select_all(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_ruoyi_role_select_all(target: &[u8]) -> bool {
    // Match /system/role/authUser/selectAll.
    let mut index = 0;
    if target.len() - index < 31
        || target[index] != b'/'
        || target[index + 1] != b's'
        || target[index + 2] != b'y'
        || target[index + 3] != b's'
        || target[index + 4] != b't'
        || target[index + 5] != b'e'
        || target[index + 6] != b'm'
        || target[index + 7] != b'/'
        || target[index + 8] != b'r'
        || target[index + 9] != b'o'
        || target[index + 10] != b'l'
        || target[index + 11] != b'e'
        || target[index + 12] != b'/'
        || target[index + 13] != b'a'
        || target[index + 14] != b'u'
        || target[index + 15] != b't'
        || target[index + 16] != b'h'
        || target[index + 17] != b'U'
        || target[index + 18] != b's'
        || target[index + 19] != b'e'
        || target[index + 20] != b'r'
        || target[index + 21] != b'/'
        || target[index + 22] != b's'
        || target[index + 23] != b'e'
        || target[index + 24] != b'l'
        || target[index + 25] != b'e'
        || target[index + 26] != b'c'
        || target[index + 27] != b't'
        || target[index + 28] != b'A'
        || target[index + 29] != b'l'
        || target[index + 30] != b'l'
    {
        return false;
    }
    index += 31;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
