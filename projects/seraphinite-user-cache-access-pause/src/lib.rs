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

/// Pause Seraphinite Accelerator user cache access.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_g_0(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_g_0(target: &[u8]) -> bool {
    // Match /wp-content/cache/seraphinite-accelerator/oc/g/users/g.
    let mut index = 0;
    if target.len() - index < 54
        || target[index] != b'/'
        || target[index + 1] != b'w'
        || target[index + 2] != b'p'
        || target[index + 3] != b'-'
        || target[index + 4] != b'c'
        || target[index + 5] != b'o'
        || target[index + 6] != b'n'
        || target[index + 7] != b't'
        || target[index + 8] != b'e'
        || target[index + 9] != b'n'
        || target[index + 10] != b't'
        || target[index + 11] != b'/'
        || target[index + 12] != b'c'
        || target[index + 13] != b'a'
        || target[index + 14] != b'c'
        || target[index + 15] != b'h'
        || target[index + 16] != b'e'
        || target[index + 17] != b'/'
        || target[index + 18] != b's'
        || target[index + 19] != b'e'
        || target[index + 20] != b'r'
        || target[index + 21] != b'a'
        || target[index + 22] != b'p'
        || target[index + 23] != b'h'
        || target[index + 24] != b'i'
        || target[index + 25] != b'n'
        || target[index + 26] != b'i'
        || target[index + 27] != b't'
        || target[index + 28] != b'e'
        || target[index + 29] != b'-'
        || target[index + 30] != b'a'
        || target[index + 31] != b'c'
        || target[index + 32] != b'c'
        || target[index + 33] != b'e'
        || target[index + 34] != b'l'
        || target[index + 35] != b'e'
        || target[index + 36] != b'r'
        || target[index + 37] != b'a'
        || target[index + 38] != b't'
        || target[index + 39] != b'o'
        || target[index + 40] != b'r'
        || target[index + 41] != b'/'
        || target[index + 42] != b'o'
        || target[index + 43] != b'c'
        || target[index + 44] != b'/'
        || target[index + 45] != b'g'
        || target[index + 46] != b'/'
        || target[index + 47] != b'u'
        || target[index + 48] != b's'
        || target[index + 49] != b'e'
        || target[index + 50] != b'r'
        || target[index + 51] != b's'
        || target[index + 52] != b'/'
        || target[index + 53] != b'g'
    {
        return false;
    }
    index += 54;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/'
}
