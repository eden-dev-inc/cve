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

/// Pause Full Compass Systems WIC1200 infrared learning setup.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_full_compass_wic1200_ir_learning(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_full_compass_wic1200_ir_learning(target: &[u8]) -> bool {
    // Match /setup/diags_ir_learn.asp.
    let mut index = 0;
    if target.len() - index < 25
        || target[index] != b'/'
        || target[index + 1] != b's'
        || target[index + 2] != b'e'
        || target[index + 3] != b't'
        || target[index + 4] != b'u'
        || target[index + 5] != b'p'
        || target[index + 6] != b'/'
        || target[index + 7] != b'd'
        || target[index + 8] != b'i'
        || target[index + 9] != b'a'
        || target[index + 10] != b'g'
        || target[index + 11] != b's'
        || target[index + 12] != b'_'
        || target[index + 13] != b'i'
        || target[index + 14] != b'r'
        || target[index + 15] != b'_'
        || target[index + 16] != b'l'
        || target[index + 17] != b'e'
        || target[index + 18] != b'a'
        || target[index + 19] != b'r'
        || target[index + 20] != b'n'
        || target[index + 21] != b'.'
        || target[index + 22] != b'a'
        || target[index + 23] != b's'
        || target[index + 24] != b'p'
    {
        return false;
    }
    index += 25;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
