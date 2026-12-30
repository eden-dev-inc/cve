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

/// Pause kiCode111 like-girl administrator copy operations.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_like_girl_admin_copy(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_like_girl_admin_copy(target: &[u8]) -> bool {
    // Match /admin/CopyadminPost.php.
    let mut index = 0;
    if target.len() - index < 24
        || target[index] != b'/'
        || target[index + 1] != b'a'
        || target[index + 2] != b'd'
        || target[index + 3] != b'm'
        || target[index + 4] != b'i'
        || target[index + 5] != b'n'
        || target[index + 6] != b'/'
        || target[index + 7] != b'C'
        || target[index + 8] != b'o'
        || target[index + 9] != b'p'
        || target[index + 10] != b'y'
        || target[index + 11] != b'a'
        || target[index + 12] != b'd'
        || target[index + 13] != b'm'
        || target[index + 14] != b'i'
        || target[index + 15] != b'n'
        || target[index + 16] != b'P'
        || target[index + 17] != b'o'
        || target[index + 18] != b's'
        || target[index + 19] != b't'
        || target[index + 20] != b'.'
        || target[index + 21] != b'p'
        || target[index + 22] != b'h'
        || target[index + 23] != b'p'
    {
        return false;
    }
    index += 24;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
