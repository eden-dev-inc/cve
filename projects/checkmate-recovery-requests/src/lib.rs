// SPDX-License-Identifier: MIT

use eden_gateway_remediation::http1::Request;
use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE};

/// Each request is independent.
pub const STATE_BYTES: u32 = 0;
/// Wait for the request head, then forward or refuse without edits.
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
/// Only the HTTP/1 method and target are needed.
pub const REQUIRED_INPUTS: u64 = 0;

/// Pause Checkmate password recovery requests.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let method = match request.method()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    let post = method.len() == 4
        && method[0] == b'P'
        && method[1] == b'O'
        && method[2] == b'S'
        && method[3] == b'T';
    if post && matches_request_0(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_request_0(target: &[u8]) -> bool {
    // Match /api/v1/auth/recovery/request.
    let mut index = 0;
    if target.len() - index < 29
        || target[index] != b'/'
        || target[index + 1] != b'a'
        || target[index + 2] != b'p'
        || target[index + 3] != b'i'
        || target[index + 4] != b'/'
        || target[index + 5] != b'v'
        || target[index + 6] != b'1'
        || target[index + 7] != b'/'
        || target[index + 8] != b'a'
        || target[index + 9] != b'u'
        || target[index + 10] != b't'
        || target[index + 11] != b'h'
        || target[index + 12] != b'/'
        || target[index + 13] != b'r'
        || target[index + 14] != b'e'
        || target[index + 15] != b'c'
        || target[index + 16] != b'o'
        || target[index + 17] != b'v'
        || target[index + 18] != b'e'
        || target[index + 19] != b'r'
        || target[index + 20] != b'y'
        || target[index + 21] != b'/'
        || target[index + 22] != b'r'
        || target[index + 23] != b'e'
        || target[index + 24] != b'q'
        || target[index + 25] != b'u'
        || target[index + 26] != b'e'
        || target[index + 27] != b's'
        || target[index + 28] != b't'
    {
        return false;
    }
    index += 29;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
