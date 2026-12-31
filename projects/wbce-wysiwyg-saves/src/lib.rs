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

/// Pause WBCE CMS editor save requests.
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
    if post && matches_wbce_wysiwyg_saves(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_wbce_wysiwyg_saves(target: &[u8]) -> bool {
    // Match /wbce/modules/wysiwyg/save.php.
    let mut index = 0;
    if target.len() - index < 30
        || target[index] != b'/'
        || target[index + 1] != b'w'
        || target[index + 2] != b'b'
        || target[index + 3] != b'c'
        || target[index + 4] != b'e'
        || target[index + 5] != b'/'
        || target[index + 6] != b'm'
        || target[index + 7] != b'o'
        || target[index + 8] != b'd'
        || target[index + 9] != b'u'
        || target[index + 10] != b'l'
        || target[index + 11] != b'e'
        || target[index + 12] != b's'
        || target[index + 13] != b'/'
        || target[index + 14] != b'w'
        || target[index + 15] != b'y'
        || target[index + 16] != b's'
        || target[index + 17] != b'i'
        || target[index + 18] != b'w'
        || target[index + 19] != b'y'
        || target[index + 20] != b'g'
        || target[index + 21] != b'/'
        || target[index + 22] != b's'
        || target[index + 23] != b'a'
        || target[index + 24] != b'v'
        || target[index + 25] != b'e'
        || target[index + 26] != b'.'
        || target[index + 27] != b'p'
        || target[index + 28] != b'h'
        || target[index + 29] != b'p'
    {
        return false;
    }
    index += 30;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
