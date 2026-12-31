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

/// Pause edits and deletion of individual legacy GlitchTip comments.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let method = match request.method()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    let put = method.len() == 3 && method[0] == b'P' && method[1] == b'U' && method[2] == b'T';
    let delete = method.len() == 6
        && method[0] == b'D'
        && method[1] == b'E'
        && method[2] == b'L'
        && method[3] == b'E'
        && method[4] == b'T'
        && method[5] == b'E';
    if !put && !delete {
        return Ok(Decision::Continue);
    }
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    // Compare /api/0/issues/ once, up to its path boundary.
    if target.len() <= 14
        || target[0] != b'/'
        || target[1] != b'a'
        || target[2] != b'p'
        || target[3] != b'i'
        || target[4] != b'/'
        || target[5] != b'0'
        || target[6] != b'/'
        || target[7] != b'i'
        || target[8] != b's'
        || target[9] != b's'
        || target[10] != b'u'
        || target[11] != b'e'
        || target[12] != b's'
        || target[13] != b'/'
        || target[14] == b'?'
        || target[14] == b'/'
    {
        return Ok(Decision::Continue);
    }
    // Restrict only one nonempty path segment before the terminal boundary.
    let mut index = 15;
    while index < target.len() && target[index] != b'?' && target[index] != b'/' {
        index += 1;
    }
    if target.len() - index < 10
        || target[index] != b'/'
        || target[index + 1] != b'c'
        || target[index + 2] != b'o'
        || target[index + 3] != b'm'
        || target[index + 4] != b'm'
        || target[index + 5] != b'e'
        || target[index + 6] != b'n'
        || target[index + 7] != b't'
        || target[index + 8] != b's'
        || target[index + 9] != b'/'
    {
        return Ok(Decision::Continue);
    }
    index += 10;
    // A comment identifier is required as well as an issue identifier.
    if index == target.len() || target[index] == b'?' || target[index] == b'/' {
        return Ok(Decision::Continue);
    }
    while index < target.len() && target[index] != b'?' && target[index] != b'/' {
        index += 1;
    }
    if index == target.len() || target[index] == b'?' {
        return Ok(Decision::Refuse);
    }
    if target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?') {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}
