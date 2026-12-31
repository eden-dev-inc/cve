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

/// Pause Campcodes Beauty Salon Management System feedback deletion.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_campcodes_salon_feedback_deletion(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_campcodes_salon_feedback_deletion(target: &[u8]) -> bool {
    // Match /admin/del_feedback.php.
    let mut index = 0;
    if target.len() - index < 23
        || target[index] != b'/'
        || target[index + 1] != b'a'
        || target[index + 2] != b'd'
        || target[index + 3] != b'm'
        || target[index + 4] != b'i'
        || target[index + 5] != b'n'
        || target[index + 6] != b'/'
        || target[index + 7] != b'd'
        || target[index + 8] != b'e'
        || target[index + 9] != b'l'
        || target[index + 10] != b'_'
        || target[index + 11] != b'f'
        || target[index + 12] != b'e'
        || target[index + 13] != b'e'
        || target[index + 14] != b'd'
        || target[index + 15] != b'b'
        || target[index + 16] != b'a'
        || target[index + 17] != b'c'
        || target[index + 18] != b'k'
        || target[index + 19] != b'.'
        || target[index + 20] != b'p'
        || target[index + 21] != b'h'
        || target[index + 22] != b'p'
    {
        return false;
    }
    index += 23;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
