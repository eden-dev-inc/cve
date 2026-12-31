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

/// Pause W media uploads and deletions.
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
    let delete = method.len() == 6
        && method[0] == b'D'
        && method[1] == b'E'
        && method[2] == b'L'
        && method[3] == b'E'
        && method[4] == b'T'
        && method[5] == b'E';
    if post && matches_upload_0(target) {
        return Ok(Decision::Refuse);
    }
    if delete && matches_media_1(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_upload_0(target: &[u8]) -> bool {
    // Match /api/v0/media/upload.
    let mut index = 0;
    if target.len() - index < 20
        || target[index] != b'/'
        || target[index + 1] != b'a'
        || target[index + 2] != b'p'
        || target[index + 3] != b'i'
        || target[index + 4] != b'/'
        || target[index + 5] != b'v'
        || target[index + 6] != b'0'
        || target[index + 7] != b'/'
        || target[index + 8] != b'm'
        || target[index + 9] != b'e'
        || target[index + 10] != b'd'
        || target[index + 11] != b'i'
        || target[index + 12] != b'a'
        || target[index + 13] != b'/'
        || target[index + 14] != b'u'
        || target[index + 15] != b'p'
        || target[index + 16] != b'l'
        || target[index + 17] != b'o'
        || target[index + 18] != b'a'
        || target[index + 19] != b'd'
    {
        return false;
    }
    index += 20;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/'
}

fn matches_media_1(target: &[u8]) -> bool {
    // Match /api/v0/media.
    let mut index = 0;
    if target.len() - index < 13
        || target[index] != b'/'
        || target[index + 1] != b'a'
        || target[index + 2] != b'p'
        || target[index + 3] != b'i'
        || target[index + 4] != b'/'
        || target[index + 5] != b'v'
        || target[index + 6] != b'0'
        || target[index + 7] != b'/'
        || target[index + 8] != b'm'
        || target[index + 9] != b'e'
        || target[index + 10] != b'd'
        || target[index + 11] != b'i'
        || target[index + 12] != b'a'
    {
        return false;
    }
    index += 13;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/'
}
