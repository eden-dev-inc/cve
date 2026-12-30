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

/// Pause weForms for WordPress form entry collection requests.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_weforms_form_entries(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_weforms_form_entries(target: &[u8]) -> bool {
    // Match /wp-json/weforms/v1/forms/{id}/entries.
    let mut index = 0;
    if target.len() - index < 26
        || target[index] != b'/'
        || target[index + 1] != b'w'
        || target[index + 2] != b'p'
        || target[index + 3] != b'-'
        || target[index + 4] != b'j'
        || target[index + 5] != b's'
        || target[index + 6] != b'o'
        || target[index + 7] != b'n'
        || target[index + 8] != b'/'
        || target[index + 9] != b'w'
        || target[index + 10] != b'e'
        || target[index + 11] != b'f'
        || target[index + 12] != b'o'
        || target[index + 13] != b'r'
        || target[index + 14] != b'm'
        || target[index + 15] != b's'
        || target[index + 16] != b'/'
        || target[index + 17] != b'v'
        || target[index + 18] != b'1'
        || target[index + 19] != b'/'
        || target[index + 20] != b'f'
        || target[index + 21] != b'o'
        || target[index + 22] != b'r'
        || target[index + 23] != b'm'
        || target[index + 24] != b's'
        || target[index + 25] != b'/'
    {
        return false;
    }
    index += 26;
    if index == target.len() || target[index] == b'/' || target[index] == b'?' {
        return false;
    }
    while index < target.len() && target[index] != b'/' && target[index] != b'?' {
        index += 1;
    }
    if target.len() - index < 8
        || target[index] != b'/'
        || target[index + 1] != b'e'
        || target[index + 2] != b'n'
        || target[index + 3] != b't'
        || target[index + 4] != b'r'
        || target[index + 5] != b'i'
        || target[index + 6] != b'e'
        || target[index + 7] != b's'
    {
        return false;
    }
    index += 8;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
