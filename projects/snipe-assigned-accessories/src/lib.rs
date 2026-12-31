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

/// Pause location accessory reads on this Snipe-IT listener.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let method = match request.method()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    let get = method.len() == 3 && method[0] == b'G' && method[1] == b'E' && method[2] == b'T';
    let head = method.len() == 4
        && method[0] == b'H'
        && method[1] == b'E'
        && method[2] == b'A'
        && method[3] == b'D';
    if !get && !head {
        return Ok(Decision::Continue);
    }
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    // Compare /api/v1/locations/ once, up to its path boundary.
    if target.len() <= 18
        || target[0] != b'/'
        || target[1] != b'a'
        || target[2] != b'p'
        || target[3] != b'i'
        || target[4] != b'/'
        || target[5] != b'v'
        || target[6] != b'1'
        || target[7] != b'/'
        || target[8] != b'l'
        || target[9] != b'o'
        || target[10] != b'c'
        || target[11] != b'a'
        || target[12] != b't'
        || target[13] != b'i'
        || target[14] != b'o'
        || target[15] != b'n'
        || target[16] != b's'
        || target[17] != b'/'
        || target[18] == b'?'
        || target[18] == b'/'
    {
        return Ok(Decision::Continue);
    }
    // Restrict only one nonempty path segment before the terminal boundary.
    let mut index = 19;
    while index < target.len() && target[index] != b'?' && target[index] != b'/' {
        index += 1;
    }
    if target.len() - index < 21
        || target[index] != b'/'
        || target[index + 1] != b'a'
        || target[index + 2] != b's'
        || target[index + 3] != b's'
        || target[index + 4] != b'i'
        || target[index + 5] != b'g'
        || target[index + 6] != b'n'
        || target[index + 7] != b'e'
        || target[index + 8] != b'd'
        || target[index + 9] != b'/'
        || target[index + 10] != b'a'
        || target[index + 11] != b'c'
        || target[index + 12] != b'c'
        || target[index + 13] != b'e'
        || target[index + 14] != b's'
        || target[index + 15] != b's'
        || target[index + 16] != b'o'
        || target[index + 17] != b'r'
        || target[index + 18] != b'i'
        || target[index + 19] != b'e'
        || target[index + 20] != b's'
    {
        return Ok(Decision::Continue);
    }
    index += 21;
    if index == target.len() || target[index] == b'?' {
        return Ok(Decision::Refuse);
    }
    if target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?') {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}
