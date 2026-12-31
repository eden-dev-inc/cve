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

/// Pause Fluent Forms for WordPress global settings access.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_fluent_forms_global_settings(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_fluent_forms_global_settings(target: &[u8]) -> bool {
    // Match /wp-json/fluentform/v1/global-settings.
    let mut index = 0;
    if target.len() - index < 38
        || target[index] != b'/'
        || target[index + 1] != b'w'
        || target[index + 2] != b'p'
        || target[index + 3] != b'-'
        || target[index + 4] != b'j'
        || target[index + 5] != b's'
        || target[index + 6] != b'o'
        || target[index + 7] != b'n'
        || target[index + 8] != b'/'
        || target[index + 9] != b'f'
        || target[index + 10] != b'l'
        || target[index + 11] != b'u'
        || target[index + 12] != b'e'
        || target[index + 13] != b'n'
        || target[index + 14] != b't'
        || target[index + 15] != b'f'
        || target[index + 16] != b'o'
        || target[index + 17] != b'r'
        || target[index + 18] != b'm'
        || target[index + 19] != b'/'
        || target[index + 20] != b'v'
        || target[index + 21] != b'1'
        || target[index + 22] != b'/'
        || target[index + 23] != b'g'
        || target[index + 24] != b'l'
        || target[index + 25] != b'o'
        || target[index + 26] != b'b'
        || target[index + 27] != b'a'
        || target[index + 28] != b'l'
        || target[index + 29] != b'-'
        || target[index + 30] != b's'
        || target[index + 31] != b'e'
        || target[index + 32] != b't'
        || target[index + 33] != b't'
        || target[index + 34] != b'i'
        || target[index + 35] != b'n'
        || target[index + 36] != b'g'
        || target[index + 37] != b's'
    {
        return false;
    }
    index += 38;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
