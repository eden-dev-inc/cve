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

/// Pause fastschema local account recovery.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_recover_0(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_recover_0(target: &[u8]) -> bool {
    // Match /api/auth/local/recover.
    let mut index = 0;
    if target.len() - index < 23
        || target[index] != b'/'
        || target[index + 1] != b'a'
        || target[index + 2] != b'p'
        || target[index + 3] != b'i'
        || target[index + 4] != b'/'
        || target[index + 5] != b'a'
        || target[index + 6] != b'u'
        || target[index + 7] != b't'
        || target[index + 8] != b'h'
        || target[index + 9] != b'/'
        || target[index + 10] != b'l'
        || target[index + 11] != b'o'
        || target[index + 12] != b'c'
        || target[index + 13] != b'a'
        || target[index + 14] != b'l'
        || target[index + 15] != b'/'
        || target[index + 16] != b'r'
        || target[index + 17] != b'e'
        || target[index + 18] != b'c'
        || target[index + 19] != b'o'
        || target[index + 20] != b'v'
        || target[index + 21] != b'e'
        || target[index + 22] != b'r'
    {
        return false;
    }
    index += 23;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
