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

/// Pause Tongda OA 2017 duty record deletion.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_tongda_oa_duty_deletion(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_tongda_oa_duty_deletion(target: &[u8]) -> bool {
    // Match /general/attendance/manage/ask_duty/delete.php.
    let mut index = 0;
    if target.len() - index < 46
        || target[index] != b'/'
        || target[index + 1] != b'g'
        || target[index + 2] != b'e'
        || target[index + 3] != b'n'
        || target[index + 4] != b'e'
        || target[index + 5] != b'r'
        || target[index + 6] != b'a'
        || target[index + 7] != b'l'
        || target[index + 8] != b'/'
        || target[index + 9] != b'a'
        || target[index + 10] != b't'
        || target[index + 11] != b't'
        || target[index + 12] != b'e'
        || target[index + 13] != b'n'
        || target[index + 14] != b'd'
        || target[index + 15] != b'a'
        || target[index + 16] != b'n'
        || target[index + 17] != b'c'
        || target[index + 18] != b'e'
        || target[index + 19] != b'/'
        || target[index + 20] != b'm'
        || target[index + 21] != b'a'
        || target[index + 22] != b'n'
        || target[index + 23] != b'a'
        || target[index + 24] != b'g'
        || target[index + 25] != b'e'
        || target[index + 26] != b'/'
        || target[index + 27] != b'a'
        || target[index + 28] != b's'
        || target[index + 29] != b'k'
        || target[index + 30] != b'_'
        || target[index + 31] != b'd'
        || target[index + 32] != b'u'
        || target[index + 33] != b't'
        || target[index + 34] != b'y'
        || target[index + 35] != b'/'
        || target[index + 36] != b'd'
        || target[index + 37] != b'e'
        || target[index + 38] != b'l'
        || target[index + 39] != b'e'
        || target[index + 40] != b't'
        || target[index + 41] != b'e'
        || target[index + 42] != b'.'
        || target[index + 43] != b'p'
        || target[index + 44] != b'h'
        || target[index + 45] != b'p'
    {
        return false;
    }
    index += 46;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
