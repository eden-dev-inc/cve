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

/// Pause Koito album image updates.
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
    let patch = method.len() == 5
        && method[0] == b'P'
        && method[1] == b'A'
        && method[2] == b'T'
        && method[3] == b'C'
        && method[4] == b'H';
    if patch && matches_image_0(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_image_0(target: &[u8]) -> bool {
    // Match /apis/web/v1/album/{album}/image.
    let mut index = 0;
    if target.len() - index < 19
        || target[index] != b'/'
        || target[index + 1] != b'a'
        || target[index + 2] != b'p'
        || target[index + 3] != b'i'
        || target[index + 4] != b's'
        || target[index + 5] != b'/'
        || target[index + 6] != b'w'
        || target[index + 7] != b'e'
        || target[index + 8] != b'b'
        || target[index + 9] != b'/'
        || target[index + 10] != b'v'
        || target[index + 11] != b'1'
        || target[index + 12] != b'/'
        || target[index + 13] != b'a'
        || target[index + 14] != b'l'
        || target[index + 15] != b'b'
        || target[index + 16] != b'u'
        || target[index + 17] != b'm'
        || target[index + 18] != b'/'
    {
        return false;
    }
    index += 19;
    if index == target.len() || target[index] == b'/' || target[index] == b'?' {
        return false;
    }
    while index < target.len() && target[index] != b'/' && target[index] != b'?' {
        index += 1;
    }
    if target.len() - index < 6
        || target[index] != b'/'
        || target[index + 1] != b'i'
        || target[index + 2] != b'm'
        || target[index + 3] != b'a'
        || target[index + 4] != b'g'
        || target[index + 5] != b'e'
    {
        return false;
    }
    index += 6;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
