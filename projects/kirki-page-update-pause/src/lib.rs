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

/// Pause Kirki page changes.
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
    let put = method.len() == 3
        && method[0] == b'P'
        && method[1] == b'U'
        && method[2] == b'T';
    if put && matches_pages_0(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_pages_0(target: &[u8]) -> bool {
    // Match /wp-json/kirki/v1/pages/{page}.
    let mut index = 0;
    if target.len() - index < 24
        || target[index] != b'/'
        || target[index + 1] != b'w'
        || target[index + 2] != b'p'
        || target[index + 3] != b'-'
        || target[index + 4] != b'j'
        || target[index + 5] != b's'
        || target[index + 6] != b'o'
        || target[index + 7] != b'n'
        || target[index + 8] != b'/'
        || target[index + 9] != b'k'
        || target[index + 10] != b'i'
        || target[index + 11] != b'r'
        || target[index + 12] != b'k'
        || target[index + 13] != b'i'
        || target[index + 14] != b'/'
        || target[index + 15] != b'v'
        || target[index + 16] != b'1'
        || target[index + 17] != b'/'
        || target[index + 18] != b'p'
        || target[index + 19] != b'a'
        || target[index + 20] != b'g'
        || target[index + 21] != b'e'
        || target[index + 22] != b's'
        || target[index + 23] != b'/'
    {
        return false;
    }
    index += 24;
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
