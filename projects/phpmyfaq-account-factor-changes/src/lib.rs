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

/// Pause phpMyFAQ self-service factor changes.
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
    let put = method.len() == 3
        && method[0] == b'P'
        && method[1] == b'U'
        && method[2] == b'T';
    if post && matches_remove_twofactor_0(target) {
        return Ok(Decision::Refuse);
    }
    if put && matches_update_1(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_remove_twofactor_0(target: &[u8]) -> bool {
    // Match /api/user/remove-twofactor.
    let mut index = 0;
    if target.len() - index < 26
        || target[index] != b'/'
        || target[index + 1] != b'a'
        || target[index + 2] != b'p'
        || target[index + 3] != b'i'
        || target[index + 4] != b'/'
        || target[index + 5] != b'u'
        || target[index + 6] != b's'
        || target[index + 7] != b'e'
        || target[index + 8] != b'r'
        || target[index + 9] != b'/'
        || target[index + 10] != b'r'
        || target[index + 11] != b'e'
        || target[index + 12] != b'm'
        || target[index + 13] != b'o'
        || target[index + 14] != b'v'
        || target[index + 15] != b'e'
        || target[index + 16] != b'-'
        || target[index + 17] != b't'
        || target[index + 18] != b'w'
        || target[index + 19] != b'o'
        || target[index + 20] != b'f'
        || target[index + 21] != b'a'
        || target[index + 22] != b'c'
        || target[index + 23] != b't'
        || target[index + 24] != b'o'
        || target[index + 25] != b'r'
    {
        return false;
    }
    index += 26;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}

fn matches_update_1(target: &[u8]) -> bool {
    // Match /api/user/data/update.
    let mut index = 0;
    if target.len() - index < 21
        || target[index] != b'/'
        || target[index + 1] != b'a'
        || target[index + 2] != b'p'
        || target[index + 3] != b'i'
        || target[index + 4] != b'/'
        || target[index + 5] != b'u'
        || target[index + 6] != b's'
        || target[index + 7] != b'e'
        || target[index + 8] != b'r'
        || target[index + 9] != b'/'
        || target[index + 10] != b'd'
        || target[index + 11] != b'a'
        || target[index + 12] != b't'
        || target[index + 13] != b'a'
        || target[index + 14] != b'/'
        || target[index + 15] != b'u'
        || target[index + 16] != b'p'
        || target[index + 17] != b'd'
        || target[index + 18] != b'a'
        || target[index + 19] != b't'
        || target[index + 20] != b'e'
    {
        return false;
    }
    index += 21;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
