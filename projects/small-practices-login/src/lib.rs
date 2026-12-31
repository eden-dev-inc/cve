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

/// Pause SourceCodester Free Hospital Management System for Small Practices sign-in.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_small_practices_login(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_small_practices_login(target: &[u8]) -> bool {
    // Match /vm/login.php.
    let mut index = 0;
    if target.len() - index < 13
        || target[index] != b'/'
        || target[index + 1] != b'v'
        || target[index + 2] != b'm'
        || target[index + 3] != b'/'
        || target[index + 4] != b'l'
        || target[index + 5] != b'o'
        || target[index + 6] != b'g'
        || target[index + 7] != b'i'
        || target[index + 8] != b'n'
        || target[index + 9] != b'.'
        || target[index + 10] != b'p'
        || target[index + 11] != b'h'
        || target[index + 12] != b'p'
    {
        return false;
    }
    index += 13;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
