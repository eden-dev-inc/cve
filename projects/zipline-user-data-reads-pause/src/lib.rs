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

/// Pause Zipline user and folder listings.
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
    let get = method.len() == 3
        && method[0] == b'G'
        && method[1] == b'E'
        && method[2] == b'T';
    let head = method.len() == 4
        && method[0] == b'H'
        && method[1] == b'E'
        && method[2] == b'A'
        && method[3] == b'D';
    if (get || head) && matches_users_0(target) {
        return Ok(Decision::Refuse);
    }
    if (get || head) && matches_users_1(target) {
        return Ok(Decision::Refuse);
    }
    if (get || head) && matches_folders_2(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_users_0(target: &[u8]) -> bool {
    // Match /api/users.
    let mut index = 0;
    if target.len() - index < 10
        || target[index] != b'/'
        || target[index + 1] != b'a'
        || target[index + 2] != b'p'
        || target[index + 3] != b'i'
        || target[index + 4] != b'/'
        || target[index + 5] != b'u'
        || target[index + 6] != b's'
        || target[index + 7] != b'e'
        || target[index + 8] != b'r'
        || target[index + 9] != b's'
    {
        return false;
    }
    index += 10;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}

fn matches_users_1(target: &[u8]) -> bool {
    // Match /api/users/{id}.
    let mut index = 0;
    if target.len() - index < 11
        || target[index] != b'/'
        || target[index + 1] != b'a'
        || target[index + 2] != b'p'
        || target[index + 3] != b'i'
        || target[index + 4] != b'/'
        || target[index + 5] != b'u'
        || target[index + 6] != b's'
        || target[index + 7] != b'e'
        || target[index + 8] != b'r'
        || target[index + 9] != b's'
        || target[index + 10] != b'/'
    {
        return false;
    }
    index += 11;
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

fn matches_folders_2(target: &[u8]) -> bool {
    // Match /api/user/folders.
    let mut index = 0;
    if target.len() - index < 17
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
        || target[index + 10] != b'f'
        || target[index + 11] != b'o'
        || target[index + 12] != b'l'
        || target[index + 13] != b'd'
        || target[index + 14] != b'e'
        || target[index + 15] != b'r'
        || target[index + 16] != b's'
    {
        return false;
    }
    index += 17;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
