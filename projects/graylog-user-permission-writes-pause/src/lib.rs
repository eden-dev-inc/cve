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

/// Pause Graylog user registration and permission updates.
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
    if post && create_user(target) {
        return Ok(Decision::Refuse);
    }
    if put && update_user(target) {
        return Ok(Decision::Refuse);
    }
    if put && permissions(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn create_user(target: &[u8]) -> bool {
    // Match /users.
    let mut index = 0;
    if target.len() - index < 6
        || target[index] != b'/'
        || target[index + 1] != b'u'
        || target[index + 2] != b's'
        || target[index + 3] != b'e'
        || target[index + 4] != b'r'
        || target[index + 5] != b's'
    {
        return false;
    }
    index += 6;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}

fn update_user(target: &[u8]) -> bool {
    // Match /users/{user}.
    let mut index = 0;
    if target.len() - index < 7
        || target[index] != b'/'
        || target[index + 1] != b'u'
        || target[index + 2] != b's'
        || target[index + 3] != b'e'
        || target[index + 4] != b'r'
        || target[index + 5] != b's'
        || target[index + 6] != b'/'
    {
        return false;
    }
    index += 7;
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

fn permissions(target: &[u8]) -> bool {
    // Match /users/{username}/permissions.
    let mut index = 0;
    if target.len() - index < 7
        || target[index] != b'/'
        || target[index + 1] != b'u'
        || target[index + 2] != b's'
        || target[index + 3] != b'e'
        || target[index + 4] != b'r'
        || target[index + 5] != b's'
        || target[index + 6] != b'/'
    {
        return false;
    }
    index += 7;
    if index == target.len() || target[index] == b'/' || target[index] == b'?' {
        return false;
    }
    while index < target.len() && target[index] != b'/' && target[index] != b'?' {
        index += 1;
    }
    if target.len() - index < 12
        || target[index] != b'/'
        || target[index + 1] != b'p'
        || target[index + 2] != b'e'
        || target[index + 3] != b'r'
        || target[index + 4] != b'm'
        || target[index + 5] != b'i'
        || target[index + 6] != b's'
        || target[index + 7] != b's'
        || target[index + 8] != b'i'
        || target[index + 9] != b'o'
        || target[index + 10] != b'n'
        || target[index + 11] != b's'
    {
        return false;
    }
    index += 12;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
