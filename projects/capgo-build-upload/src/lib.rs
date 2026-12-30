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

/// Pause Capgo build upload operations.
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
    let patch = method.len() == 5
        && method[0] == b'P'
        && method[1] == b'A'
        && method[2] == b'T'
        && method[3] == b'C'
        && method[4] == b'H';
    let head = method.len() == 4
        && method[0] == b'H'
        && method[1] == b'E'
        && method[2] == b'A'
        && method[3] == b'D';
    if post && matches_upload_0(target) {
        return Ok(Decision::Refuse);
    }
    if patch && matches_upload_1(target) {
        return Ok(Decision::Refuse);
    }
    if head && matches_upload_2(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_upload_0(target: &[u8]) -> bool {
    // Match /build/upload/{job}.
    let mut index = 0;
    if target.len() - index < 14
        || target[index] != b'/'
        || target[index + 1] != b'b'
        || target[index + 2] != b'u'
        || target[index + 3] != b'i'
        || target[index + 4] != b'l'
        || target[index + 5] != b'd'
        || target[index + 6] != b'/'
        || target[index + 7] != b'u'
        || target[index + 8] != b'p'
        || target[index + 9] != b'l'
        || target[index + 10] != b'o'
        || target[index + 11] != b'a'
        || target[index + 12] != b'd'
        || target[index + 13] != b'/'
    {
        return false;
    }
    index += 14;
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

fn matches_upload_1(target: &[u8]) -> bool {
    // Match /build/upload/{job}.
    let mut index = 0;
    if target.len() - index < 14
        || target[index] != b'/'
        || target[index + 1] != b'b'
        || target[index + 2] != b'u'
        || target[index + 3] != b'i'
        || target[index + 4] != b'l'
        || target[index + 5] != b'd'
        || target[index + 6] != b'/'
        || target[index + 7] != b'u'
        || target[index + 8] != b'p'
        || target[index + 9] != b'l'
        || target[index + 10] != b'o'
        || target[index + 11] != b'a'
        || target[index + 12] != b'd'
        || target[index + 13] != b'/'
    {
        return false;
    }
    index += 14;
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

fn matches_upload_2(target: &[u8]) -> bool {
    // Match /build/upload/{job}.
    let mut index = 0;
    if target.len() - index < 14
        || target[index] != b'/'
        || target[index + 1] != b'b'
        || target[index + 2] != b'u'
        || target[index + 3] != b'i'
        || target[index + 4] != b'l'
        || target[index + 5] != b'd'
        || target[index + 6] != b'/'
        || target[index + 7] != b'u'
        || target[index + 8] != b'p'
        || target[index + 9] != b'l'
        || target[index + 10] != b'o'
        || target[index + 11] != b'a'
        || target[index + 12] != b'd'
        || target[index + 13] != b'/'
    {
        return false;
    }
    index += 14;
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
