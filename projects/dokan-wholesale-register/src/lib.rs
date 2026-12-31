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

/// Pause Dokan Pro for WordPress wholesale registration.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_dokan_wholesale_register(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_dokan_wholesale_register(target: &[u8]) -> bool {
    // Match /dokan/v1/wholesale/register.
    let mut index = 0;
    if target.len() - index < 28
        || target[index] != b'/'
        || target[index + 1] != b'd'
        || target[index + 2] != b'o'
        || target[index + 3] != b'k'
        || target[index + 4] != b'a'
        || target[index + 5] != b'n'
        || target[index + 6] != b'/'
        || target[index + 7] != b'v'
        || target[index + 8] != b'1'
        || target[index + 9] != b'/'
        || target[index + 10] != b'w'
        || target[index + 11] != b'h'
        || target[index + 12] != b'o'
        || target[index + 13] != b'l'
        || target[index + 14] != b'e'
        || target[index + 15] != b's'
        || target[index + 16] != b'a'
        || target[index + 17] != b'l'
        || target[index + 18] != b'e'
        || target[index + 19] != b'/'
        || target[index + 20] != b'r'
        || target[index + 21] != b'e'
        || target[index + 22] != b'g'
        || target[index + 23] != b'i'
        || target[index + 24] != b's'
        || target[index + 25] != b't'
        || target[index + 26] != b'e'
        || target[index + 27] != b'r'
    {
        return false;
    }
    index += 28;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
