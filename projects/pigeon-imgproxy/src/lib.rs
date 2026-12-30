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

/// Pause kasuganosoras Pigeon image proxy requests.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_pigeon_imgproxy(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_pigeon_imgproxy(target: &[u8]) -> bool {
    // Match /pigeon/imgproxy/index.php.
    let mut index = 0;
    if target.len() - index < 26
        || target[index] != b'/'
        || target[index + 1] != b'p'
        || target[index + 2] != b'i'
        || target[index + 3] != b'g'
        || target[index + 4] != b'e'
        || target[index + 5] != b'o'
        || target[index + 6] != b'n'
        || target[index + 7] != b'/'
        || target[index + 8] != b'i'
        || target[index + 9] != b'm'
        || target[index + 10] != b'g'
        || target[index + 11] != b'p'
        || target[index + 12] != b'r'
        || target[index + 13] != b'o'
        || target[index + 14] != b'x'
        || target[index + 15] != b'y'
        || target[index + 16] != b'/'
        || target[index + 17] != b'i'
        || target[index + 18] != b'n'
        || target[index + 19] != b'd'
        || target[index + 20] != b'e'
        || target[index + 21] != b'x'
        || target[index + 22] != b'.'
        || target[index + 23] != b'p'
        || target[index + 24] != b'h'
        || target[index + 25] != b'p'
    {
        return false;
    }
    index += 26;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
