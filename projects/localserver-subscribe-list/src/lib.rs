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

/// Pause LocalServer list enrollment.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_localserver_subscribe_list(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_localserver_subscribe_list(target: &[u8]) -> bool {
    // Match /mlss/SubscribeToList.
    let mut index = 0;
    if target.len() - index < 21
        || target[index] != b'/'
        || target[index + 1] != b'm'
        || target[index + 2] != b'l'
        || target[index + 3] != b's'
        || target[index + 4] != b's'
        || target[index + 5] != b'/'
        || target[index + 6] != b'S'
        || target[index + 7] != b'u'
        || target[index + 8] != b'b'
        || target[index + 9] != b's'
        || target[index + 10] != b'c'
        || target[index + 11] != b'r'
        || target[index + 12] != b'i'
        || target[index + 13] != b'b'
        || target[index + 14] != b'e'
        || target[index + 15] != b'T'
        || target[index + 16] != b'o'
        || target[index + 17] != b'L'
        || target[index + 18] != b'i'
        || target[index + 19] != b's'
        || target[index + 20] != b't'
    {
        return false;
    }
    index += 21;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
