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

/// Pause hardware check-ins on this Snipe-IT listener.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let method = match request.method()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if method.len() != 4
        || method[0] != b'P'
        || method[1] != b'O'
        || method[2] != b'S'
        || method[3] != b'T'
    {
        return Ok(Decision::Continue);
    }
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    // Compare /api/v1/hardware/ once, up to its path boundary.
    if target.len() <= 17
        || target[0] != b'/'
        || target[1] != b'a'
        || target[2] != b'p'
        || target[3] != b'i'
        || target[4] != b'/'
        || target[5] != b'v'
        || target[6] != b'1'
        || target[7] != b'/'
        || target[8] != b'h'
        || target[9] != b'a'
        || target[10] != b'r'
        || target[11] != b'd'
        || target[12] != b'w'
        || target[13] != b'a'
        || target[14] != b'r'
        || target[15] != b'e'
        || target[16] != b'/'
        || target[17] == b'?'
        || target[17] == b'/'
    {
        return Ok(Decision::Continue);
    }
    // Restrict only one nonempty path segment before the terminal boundary.
    let mut index = 18;
    while index < target.len() && target[index] != b'?' && target[index] != b'/' {
        index += 1;
    }
    if target.len() - index < 8
        || target[index] != b'/'
        || target[index + 1] != b'c'
        || target[index + 2] != b'h'
        || target[index + 3] != b'e'
        || target[index + 4] != b'c'
        || target[index + 5] != b'k'
        || target[index + 6] != b'i'
        || target[index + 7] != b'n'
    {
        return Ok(Decision::Continue);
    }
    index += 8;
    if index == target.len() || target[index] == b'?' {
        return Ok(Decision::Refuse);
    }
    if target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?') {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}
