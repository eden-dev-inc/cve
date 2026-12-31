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

/// Pause Snipe-IT acceptance submissions.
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
    if post && matches_accept_0(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_accept_0(target: &[u8]) -> bool {
    // Match /account/accept/{acceptance}.
    let mut index = 0;
    if target.len() - index < 16
        || target[index] != b'/'
        || target[index + 1] != b'a'
        || target[index + 2] != b'c'
        || target[index + 3] != b'c'
        || target[index + 4] != b'o'
        || target[index + 5] != b'u'
        || target[index + 6] != b'n'
        || target[index + 7] != b't'
        || target[index + 8] != b'/'
        || target[index + 9] != b'a'
        || target[index + 10] != b'c'
        || target[index + 11] != b'c'
        || target[index + 12] != b'e'
        || target[index + 13] != b'p'
        || target[index + 14] != b't'
        || target[index + 15] != b'/'
    {
        return false;
    }
    index += 16;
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
