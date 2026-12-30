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

/// Pause Capgo invitation acceptance.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_capgo_invitation_acceptance(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_capgo_invitation_acceptance(target: &[u8]) -> bool {
    // Match /private/accept_invitation.
    let mut index = 0;
    if target.len() - index < 26
        || target[index] != b'/'
        || target[index + 1] != b'p'
        || target[index + 2] != b'r'
        || target[index + 3] != b'i'
        || target[index + 4] != b'v'
        || target[index + 5] != b'a'
        || target[index + 6] != b't'
        || target[index + 7] != b'e'
        || target[index + 8] != b'/'
        || target[index + 9] != b'a'
        || target[index + 10] != b'c'
        || target[index + 11] != b'c'
        || target[index + 12] != b'e'
        || target[index + 13] != b'p'
        || target[index + 14] != b't'
        || target[index + 15] != b'_'
        || target[index + 16] != b'i'
        || target[index + 17] != b'n'
        || target[index + 18] != b'v'
        || target[index + 19] != b'i'
        || target[index + 20] != b't'
        || target[index + 21] != b'a'
        || target[index + 22] != b't'
        || target[index + 23] != b'i'
        || target[index + 24] != b'o'
        || target[index + 25] != b'n'
    {
        return false;
    }
    index += 26;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
