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

/// Pause phpMyFAQ tag removals.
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
    if delete && matches_phpmyfaq_tag_removal(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_phpmyfaq_tag_removal(target: &[u8]) -> bool {
    // Match /admin/api/content/tags/{tag}.
    let mut index = 0;
    if target.len() - index < 24
        || target[index] != b'/'
        || target[index + 1] != b'a'
        || target[index + 2] != b'd'
        || target[index + 3] != b'm'
        || target[index + 4] != b'i'
        || target[index + 5] != b'n'
        || target[index + 6] != b'/'
        || target[index + 7] != b'a'
        || target[index + 8] != b'p'
        || target[index + 9] != b'i'
        || target[index + 10] != b'/'
        || target[index + 11] != b'c'
        || target[index + 12] != b'o'
        || target[index + 13] != b'n'
        || target[index + 14] != b't'
        || target[index + 15] != b'e'
        || target[index + 16] != b'n'
        || target[index + 17] != b't'
        || target[index + 18] != b'/'
        || target[index + 19] != b't'
        || target[index + 20] != b'a'
        || target[index + 21] != b'g'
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
