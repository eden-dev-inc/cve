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

/// Pause Snipe-IT backup uploads and restoration.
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
    if post && matches_upload_0(target) {
        return Ok(Decision::Refuse);
    }
    if post && matches_restore_1(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_upload_0(target: &[u8]) -> bool {
    // Match /admin/backups/upload.
    let mut index = 0;
    if target.len() - index < 21
        || target[index] != b'/'
        || target[index + 1] != b'a'
        || target[index + 2] != b'd'
        || target[index + 3] != b'm'
        || target[index + 4] != b'i'
        || target[index + 5] != b'n'
        || target[index + 6] != b'/'
        || target[index + 7] != b'b'
        || target[index + 8] != b'a'
        || target[index + 9] != b'c'
        || target[index + 10] != b'k'
        || target[index + 11] != b'u'
        || target[index + 12] != b'p'
        || target[index + 13] != b's'
        || target[index + 14] != b'/'
        || target[index + 15] != b'u'
        || target[index + 16] != b'p'
        || target[index + 17] != b'l'
        || target[index + 18] != b'o'
        || target[index + 19] != b'a'
        || target[index + 20] != b'd'
    {
        return false;
    }
    index += 21;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}

fn matches_restore_1(target: &[u8]) -> bool {
    // Match /admin/backups/restore/{filename}.
    let mut index = 0;
    if target.len() - index < 23
        || target[index] != b'/'
        || target[index + 1] != b'a'
        || target[index + 2] != b'd'
        || target[index + 3] != b'm'
        || target[index + 4] != b'i'
        || target[index + 5] != b'n'
        || target[index + 6] != b'/'
        || target[index + 7] != b'b'
        || target[index + 8] != b'a'
        || target[index + 9] != b'c'
        || target[index + 10] != b'k'
        || target[index + 11] != b'u'
        || target[index + 12] != b'p'
        || target[index + 13] != b's'
        || target[index + 14] != b'/'
        || target[index + 15] != b'r'
        || target[index + 16] != b'e'
        || target[index + 17] != b's'
        || target[index + 18] != b't'
        || target[index + 19] != b'o'
        || target[index + 20] != b'r'
        || target[index + 21] != b'e'
        || target[index + 22] != b'/'
    {
        return false;
    }
    index += 23;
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
