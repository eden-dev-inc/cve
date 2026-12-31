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

/// Pause Otter Blocks form editor submissions.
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
    if post && matches_editor_0(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_editor_0(target: &[u8]) -> bool {
    // Match /wp-json/otter/v1/form/editor.
    let mut index = 0;
    if target.len() - index < 29
        || target[index] != b'/'
        || target[index + 1] != b'w'
        || target[index + 2] != b'p'
        || target[index + 3] != b'-'
        || target[index + 4] != b'j'
        || target[index + 5] != b's'
        || target[index + 6] != b'o'
        || target[index + 7] != b'n'
        || target[index + 8] != b'/'
        || target[index + 9] != b'o'
        || target[index + 10] != b't'
        || target[index + 11] != b't'
        || target[index + 12] != b'e'
        || target[index + 13] != b'r'
        || target[index + 14] != b'/'
        || target[index + 15] != b'v'
        || target[index + 16] != b'1'
        || target[index + 17] != b'/'
        || target[index + 18] != b'f'
        || target[index + 19] != b'o'
        || target[index + 20] != b'r'
        || target[index + 21] != b'm'
        || target[index + 22] != b'/'
        || target[index + 23] != b'e'
        || target[index + 24] != b'd'
        || target[index + 25] != b'i'
        || target[index + 26] != b't'
        || target[index + 27] != b'o'
        || target[index + 28] != b'r'
    {
        return false;
    }
    index += 29;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
