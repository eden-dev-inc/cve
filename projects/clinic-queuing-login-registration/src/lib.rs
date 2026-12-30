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

/// Pause SourceCodester Clinic Queuing System sign-in and registration.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_clinic_queuing_login_registration(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_clinic_queuing_login_registration(target: &[u8]) -> bool {
    // Match /LoginRegistration.php.
    let mut index = 0;
    if target.len() - index < 22
        || target[index] != b'/'
        || target[index + 1] != b'L'
        || target[index + 2] != b'o'
        || target[index + 3] != b'g'
        || target[index + 4] != b'i'
        || target[index + 5] != b'n'
        || target[index + 6] != b'R'
        || target[index + 7] != b'e'
        || target[index + 8] != b'g'
        || target[index + 9] != b'i'
        || target[index + 10] != b's'
        || target[index + 11] != b't'
        || target[index + 12] != b'r'
        || target[index + 13] != b'a'
        || target[index + 14] != b't'
        || target[index + 15] != b'i'
        || target[index + 16] != b'o'
        || target[index + 17] != b'n'
        || target[index + 18] != b'.'
        || target[index + 19] != b'p'
        || target[index + 20] != b'h'
        || target[index + 21] != b'p'
    {
        return false;
    }
    index += 22;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
