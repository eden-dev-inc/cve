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

/// Pause Stoatchat member edits.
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
    if patch && edit_member(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn edit_member(target: &[u8]) -> bool {
    // Match /servers/{server}/members/{member}.
    let mut index = 0;
    if target.len() - index < 9
        || target[index] != b'/'
        || target[index + 1] != b's'
        || target[index + 2] != b'e'
        || target[index + 3] != b'r'
        || target[index + 4] != b'v'
        || target[index + 5] != b'e'
        || target[index + 6] != b'r'
        || target[index + 7] != b's'
        || target[index + 8] != b'/'
    {
        return false;
    }
    index += 9;
    if index == target.len() || target[index] == b'/' || target[index] == b'?' {
        return false;
    }
    while index < target.len() && target[index] != b'/' && target[index] != b'?' {
        index += 1;
    }
    if target.len() - index < 9
        || target[index] != b'/'
        || target[index + 1] != b'm'
        || target[index + 2] != b'e'
        || target[index + 3] != b'm'
        || target[index + 4] != b'b'
        || target[index + 5] != b'e'
        || target[index + 6] != b'r'
        || target[index + 7] != b's'
        || target[index + 8] != b'/'
    {
        return false;
    }
    index += 9;
    if index == target.len() || target[index] == b'/' || target[index] == b'?' {
        return false;
    }
    while index < target.len() && target[index] != b'/' && target[index] != b'?' {
        index += 1;
    }
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
