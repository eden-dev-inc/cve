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

/// Pause Forgejo API release creation.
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
    // Compare /api/v1/repos/ once, up to its path boundary.
    if target.len() <= 14
        || target[0] != b'/'
        || target[1] != b'a'
        || target[2] != b'p'
        || target[3] != b'i'
        || target[4] != b'/'
        || target[5] != b'v'
        || target[6] != b'1'
        || target[7] != b'/'
        || target[8] != b'r'
        || target[9] != b'e'
        || target[10] != b'p'
        || target[11] != b'o'
        || target[12] != b's'
        || target[13] != b'/'
        || target[14] == b'?'
        || target[14] == b'/'
    {
        return Ok(Decision::Continue);
    }
    // Require one owner and one repository before the release collection.
    let mut index = 15;
    while index < target.len() && target[index] != b'?' && target[index] != b'/' {
        index += 1;
    }
    if target.len() - index < 2
        || target[index] != b'/'
        || target[index + 1] == b'?'
        || target[index + 1] == b'/'
    {
        return Ok(Decision::Continue);
    }
    index += 2;
    while index < target.len() && target[index] != b'?' && target[index] != b'/' {
        index += 1;
    }
    if target.len() - index < 9
        || target[index] != b'/'
        || target[index + 1] != b'r'
        || target[index + 2] != b'e'
        || target[index + 3] != b'l'
        || target[index + 4] != b'e'
        || target[index + 5] != b'a'
        || target[index + 6] != b's'
        || target[index + 7] != b'e'
        || target[index + 8] != b's'
    {
        return Ok(Decision::Continue);
    }
    index += 9;
    if index == target.len() || target[index] == b'?' {
        return Ok(Decision::Refuse);
    }
    if target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?') {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}
