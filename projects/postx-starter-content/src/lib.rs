// SPDX-License-Identifier: MIT

use eden_gateway_remediation::http1::Request;
use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE};

/// Each request is independent.
pub const STATE_BYTES: u32 = 0;
/// Wait for the request head, then forward or refuse without edits.
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
/// Only the HTTP/1 target is needed.
pub const REQUIRED_INPUTS: u64 = 0;

/// Pause PostX for WordPress starter content and dummy post requests.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_postx_starter_content(target) {
        return Ok(Decision::Refuse);
    }
    if matches_postx_starter_content_2(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_postx_starter_content(target: &[u8]) -> bool {
    // Match /ultp/v3/starter_dummy_post.
    let mut index = 0;
    if target.len() - index < 27
        || target[index] != b'/'
        || target[index + 1] != b'u'
        || target[index + 2] != b'l'
        || target[index + 3] != b't'
        || target[index + 4] != b'p'
        || target[index + 5] != b'/'
        || target[index + 6] != b'v'
        || target[index + 7] != b'3'
        || target[index + 8] != b'/'
        || target[index + 9] != b's'
        || target[index + 10] != b't'
        || target[index + 11] != b'a'
        || target[index + 12] != b'r'
        || target[index + 13] != b't'
        || target[index + 14] != b'e'
        || target[index + 15] != b'r'
        || target[index + 16] != b'_'
        || target[index + 17] != b'd'
        || target[index + 18] != b'u'
        || target[index + 19] != b'm'
        || target[index + 20] != b'm'
        || target[index + 21] != b'y'
        || target[index + 22] != b'_'
        || target[index + 23] != b'p'
        || target[index + 24] != b'o'
        || target[index + 25] != b's'
        || target[index + 26] != b't'
    {
        return false;
    }
    index += 27;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}

fn matches_postx_starter_content_2(target: &[u8]) -> bool {
    // Match /ultp/v3/starter_import_content.
    let mut index = 0;
    if target.len() - index < 31
        || target[index] != b'/'
        || target[index + 1] != b'u'
        || target[index + 2] != b'l'
        || target[index + 3] != b't'
        || target[index + 4] != b'p'
        || target[index + 5] != b'/'
        || target[index + 6] != b'v'
        || target[index + 7] != b'3'
        || target[index + 8] != b'/'
        || target[index + 9] != b's'
        || target[index + 10] != b't'
        || target[index + 11] != b'a'
        || target[index + 12] != b'r'
        || target[index + 13] != b't'
        || target[index + 14] != b'e'
        || target[index + 15] != b'r'
        || target[index + 16] != b'_'
        || target[index + 17] != b'i'
        || target[index + 18] != b'm'
        || target[index + 19] != b'p'
        || target[index + 20] != b'o'
        || target[index + 21] != b'r'
        || target[index + 22] != b't'
        || target[index + 23] != b'_'
        || target[index + 24] != b'c'
        || target[index + 25] != b'o'
        || target[index + 26] != b'n'
        || target[index + 27] != b't'
        || target[index + 28] != b'e'
        || target[index + 29] != b'n'
        || target[index + 30] != b't'
    {
        return false;
    }
    index += 31;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
