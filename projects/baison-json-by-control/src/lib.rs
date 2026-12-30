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

/// Pause Baison Channel Middleware Product control-based JSON retrieval.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_baison_json_by_control(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_baison_json_by_control(target: &[u8]) -> bool {
    // Match /e3api/api/main/ToJsonByControlName.
    let mut index = 0;
    if target.len() - index < 35
        || target[index] != b'/'
        || target[index + 1] != b'e'
        || target[index + 2] != b'3'
        || target[index + 3] != b'a'
        || target[index + 4] != b'p'
        || target[index + 5] != b'i'
        || target[index + 6] != b'/'
        || target[index + 7] != b'a'
        || target[index + 8] != b'p'
        || target[index + 9] != b'i'
        || target[index + 10] != b'/'
        || target[index + 11] != b'm'
        || target[index + 12] != b'a'
        || target[index + 13] != b'i'
        || target[index + 14] != b'n'
        || target[index + 15] != b'/'
        || target[index + 16] != b'T'
        || target[index + 17] != b'o'
        || target[index + 18] != b'J'
        || target[index + 19] != b's'
        || target[index + 20] != b'o'
        || target[index + 21] != b'n'
        || target[index + 22] != b'B'
        || target[index + 23] != b'y'
        || target[index + 24] != b'C'
        || target[index + 25] != b'o'
        || target[index + 26] != b'n'
        || target[index + 27] != b't'
        || target[index + 28] != b'r'
        || target[index + 29] != b'o'
        || target[index + 30] != b'l'
        || target[index + 31] != b'N'
        || target[index + 32] != b'a'
        || target[index + 33] != b'm'
        || target[index + 34] != b'e'
    {
        return false;
    }
    index += 35;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
