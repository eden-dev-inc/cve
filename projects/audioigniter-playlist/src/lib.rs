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

/// Pause AudioIgniter playlist delivery.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_audioigniter_playlist(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_audioigniter_playlist(target: &[u8]) -> bool {
    // Match /audioigniter/playlist/{playlist}.
    let mut index = 0;
    if target.len() - index < 23
        || target[index] != b'/'
        || target[index + 1] != b'a'
        || target[index + 2] != b'u'
        || target[index + 3] != b'd'
        || target[index + 4] != b'i'
        || target[index + 5] != b'o'
        || target[index + 6] != b'i'
        || target[index + 7] != b'g'
        || target[index + 8] != b'n'
        || target[index + 9] != b'i'
        || target[index + 10] != b't'
        || target[index + 11] != b'e'
        || target[index + 12] != b'r'
        || target[index + 13] != b'/'
        || target[index + 14] != b'p'
        || target[index + 15] != b'l'
        || target[index + 16] != b'a'
        || target[index + 17] != b'y'
        || target[index + 18] != b'l'
        || target[index + 19] != b'i'
        || target[index + 20] != b's'
        || target[index + 21] != b't'
        || target[index + 22] != b'/'
    {
        return false;
    }
    index += 23;
    if index == target.len() || target[index] == b'/' || target[index] == b'?' {
        return false;
    }
    while index < target.len() && target[index] != b'/' && target[index] != b'?' {
        index += 1;
    }
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
