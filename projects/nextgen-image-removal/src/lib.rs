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

/// Pause NextGEN Gallery image deletions.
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
    let delete = method.len() == 6
        && method[0] == b'D'
        && method[1] == b'E'
        && method[2] == b'L'
        && method[3] == b'E'
        && method[4] == b'T'
        && method[5] == b'E';
    if delete && matches_nextgen_image_removal(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_nextgen_image_removal(target: &[u8]) -> bool {
    // Match /imagely/v1/images/{image}.
    let mut index = 0;
    if target.len() - index < 19
        || target[index] != b'/'
        || target[index + 1] != b'i'
        || target[index + 2] != b'm'
        || target[index + 3] != b'a'
        || target[index + 4] != b'g'
        || target[index + 5] != b'e'
        || target[index + 6] != b'l'
        || target[index + 7] != b'y'
        || target[index + 8] != b'/'
        || target[index + 9] != b'v'
        || target[index + 10] != b'1'
        || target[index + 11] != b'/'
        || target[index + 12] != b'i'
        || target[index + 13] != b'm'
        || target[index + 14] != b'a'
        || target[index + 15] != b'g'
        || target[index + 16] != b'e'
        || target[index + 17] != b's'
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
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
