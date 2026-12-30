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

/// Pause PostX for WordPress dynamic content requests.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_postx_dynamic_content(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_postx_dynamic_content(target: &[u8]) -> bool {
    // Match /ultp/v2/get_dynamic_content.
    let mut index = 0;
    if target.len() - index < 28
        || target[index] != b'/'
        || target[index + 1] != b'u'
        || target[index + 2] != b'l'
        || target[index + 3] != b't'
        || target[index + 4] != b'p'
        || target[index + 5] != b'/'
        || target[index + 6] != b'v'
        || target[index + 7] != b'2'
        || target[index + 8] != b'/'
        || target[index + 9] != b'g'
        || target[index + 10] != b'e'
        || target[index + 11] != b't'
        || target[index + 12] != b'_'
        || target[index + 13] != b'd'
        || target[index + 14] != b'y'
        || target[index + 15] != b'n'
        || target[index + 16] != b'a'
        || target[index + 17] != b'm'
        || target[index + 18] != b'i'
        || target[index + 19] != b'c'
        || target[index + 20] != b'_'
        || target[index + 21] != b'c'
        || target[index + 22] != b'o'
        || target[index + 23] != b'n'
        || target[index + 24] != b't'
        || target[index + 25] != b'e'
        || target[index + 26] != b'n'
        || target[index + 27] != b't'
    {
        return false;
    }
    index += 28;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
