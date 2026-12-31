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

/// Pause Capgo password compliance checks.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_capgo_password_compliance(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_capgo_password_compliance(target: &[u8]) -> bool {
    // Match /private/validate_password_compliance.
    let mut index = 0;
    if target.len() - index < 37
        || target[index] != b'/'
        || target[index + 1] != b'p'
        || target[index + 2] != b'r'
        || target[index + 3] != b'i'
        || target[index + 4] != b'v'
        || target[index + 5] != b'a'
        || target[index + 6] != b't'
        || target[index + 7] != b'e'
        || target[index + 8] != b'/'
        || target[index + 9] != b'v'
        || target[index + 10] != b'a'
        || target[index + 11] != b'l'
        || target[index + 12] != b'i'
        || target[index + 13] != b'd'
        || target[index + 14] != b'a'
        || target[index + 15] != b't'
        || target[index + 16] != b'e'
        || target[index + 17] != b'_'
        || target[index + 18] != b'p'
        || target[index + 19] != b'a'
        || target[index + 20] != b's'
        || target[index + 21] != b's'
        || target[index + 22] != b'w'
        || target[index + 23] != b'o'
        || target[index + 24] != b'r'
        || target[index + 25] != b'd'
        || target[index + 26] != b'_'
        || target[index + 27] != b'c'
        || target[index + 28] != b'o'
        || target[index + 29] != b'm'
        || target[index + 30] != b'p'
        || target[index + 31] != b'l'
        || target[index + 32] != b'i'
        || target[index + 33] != b'a'
        || target[index + 34] != b'n'
        || target[index + 35] != b'c'
        || target[index + 36] != b'e'
    {
        return false;
    }
    index += 37;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
