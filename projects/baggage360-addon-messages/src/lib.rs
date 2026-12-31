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

/// Pause Vanderlande Baggage 360 add-on message requests.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_baggage360_addon_messages(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_baggage360_addon_messages(target: &[u8]) -> bool {
    // Match /api-addons/v1/messages.
    let mut index = 0;
    if target.len() - index < 23
        || target[index] != b'/'
        || target[index + 1] != b'a'
        || target[index + 2] != b'p'
        || target[index + 3] != b'i'
        || target[index + 4] != b'-'
        || target[index + 5] != b'a'
        || target[index + 6] != b'd'
        || target[index + 7] != b'd'
        || target[index + 8] != b'o'
        || target[index + 9] != b'n'
        || target[index + 10] != b's'
        || target[index + 11] != b'/'
        || target[index + 12] != b'v'
        || target[index + 13] != b'1'
        || target[index + 14] != b'/'
        || target[index + 15] != b'm'
        || target[index + 16] != b'e'
        || target[index + 17] != b's'
        || target[index + 18] != b's'
        || target[index + 19] != b'a'
        || target[index + 20] != b'g'
        || target[index + 21] != b'e'
        || target[index + 22] != b's'
    {
        return false;
    }
    index += 23;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
