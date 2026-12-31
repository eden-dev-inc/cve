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

/// Pause SureForms for WordPress global settings requests.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_sureforms_global_settings(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_sureforms_global_settings(target: &[u8]) -> bool {
    // Match /wp-json/sureforms/v1/srfm-global-settings.
    let mut index = 0;
    if target.len() - index < 42
        || target[index] != b'/'
        || target[index + 1] != b'w'
        || target[index + 2] != b'p'
        || target[index + 3] != b'-'
        || target[index + 4] != b'j'
        || target[index + 5] != b's'
        || target[index + 6] != b'o'
        || target[index + 7] != b'n'
        || target[index + 8] != b'/'
        || target[index + 9] != b's'
        || target[index + 10] != b'u'
        || target[index + 11] != b'r'
        || target[index + 12] != b'e'
        || target[index + 13] != b'f'
        || target[index + 14] != b'o'
        || target[index + 15] != b'r'
        || target[index + 16] != b'm'
        || target[index + 17] != b's'
        || target[index + 18] != b'/'
        || target[index + 19] != b'v'
        || target[index + 20] != b'1'
        || target[index + 21] != b'/'
        || target[index + 22] != b's'
        || target[index + 23] != b'r'
        || target[index + 24] != b'f'
        || target[index + 25] != b'm'
        || target[index + 26] != b'-'
        || target[index + 27] != b'g'
        || target[index + 28] != b'l'
        || target[index + 29] != b'o'
        || target[index + 30] != b'b'
        || target[index + 31] != b'a'
        || target[index + 32] != b'l'
        || target[index + 33] != b'-'
        || target[index + 34] != b's'
        || target[index + 35] != b'e'
        || target[index + 36] != b't'
        || target[index + 37] != b't'
        || target[index + 38] != b'i'
        || target[index + 39] != b'n'
        || target[index + 40] != b'g'
        || target[index + 41] != b's'
    {
        return false;
    }
    index += 42;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
