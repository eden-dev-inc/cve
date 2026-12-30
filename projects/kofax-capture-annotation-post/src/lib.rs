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

/// Pause Kofax Capture annotation saves.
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
    if post && matches_kofax_capture_annotation_post(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_kofax_capture_annotation_post(target: &[u8]) -> bool {
    // Match /sofer/DocumentService.asc/SaveAnnotation.
    let mut index = 0;
    if target.len() - index < 41
        || target[index] != b'/'
        || target[index + 1] != b's'
        || target[index + 2] != b'o'
        || target[index + 3] != b'f'
        || target[index + 4] != b'e'
        || target[index + 5] != b'r'
        || target[index + 6] != b'/'
        || target[index + 7] != b'D'
        || target[index + 8] != b'o'
        || target[index + 9] != b'c'
        || target[index + 10] != b'u'
        || target[index + 11] != b'm'
        || target[index + 12] != b'e'
        || target[index + 13] != b'n'
        || target[index + 14] != b't'
        || target[index + 15] != b'S'
        || target[index + 16] != b'e'
        || target[index + 17] != b'r'
        || target[index + 18] != b'v'
        || target[index + 19] != b'i'
        || target[index + 20] != b'c'
        || target[index + 21] != b'e'
        || target[index + 22] != b'.'
        || target[index + 23] != b'a'
        || target[index + 24] != b's'
        || target[index + 25] != b'c'
        || target[index + 26] != b'/'
        || target[index + 27] != b'S'
        || target[index + 28] != b'a'
        || target[index + 29] != b'v'
        || target[index + 30] != b'e'
        || target[index + 31] != b'A'
        || target[index + 32] != b'n'
        || target[index + 33] != b'n'
        || target[index + 34] != b'o'
        || target[index + 35] != b't'
        || target[index + 36] != b'a'
        || target[index + 37] != b't'
        || target[index + 38] != b'i'
        || target[index + 39] != b'o'
        || target[index + 40] != b'n'
    {
        return false;
    }
    index += 41;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
