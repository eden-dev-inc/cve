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

/// Pause IvyForms REST submission.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_submission_0(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_submission_0(target: &[u8]) -> bool {
    // Match /wp-json/ivyforms/v1/form/submission.
    let mut index = 0;
    if target.len() - index < 36
        || target[index] != b'/'
        || target[index + 1] != b'w'
        || target[index + 2] != b'p'
        || target[index + 3] != b'-'
        || target[index + 4] != b'j'
        || target[index + 5] != b's'
        || target[index + 6] != b'o'
        || target[index + 7] != b'n'
        || target[index + 8] != b'/'
        || target[index + 9] != b'i'
        || target[index + 10] != b'v'
        || target[index + 11] != b'y'
        || target[index + 12] != b'f'
        || target[index + 13] != b'o'
        || target[index + 14] != b'r'
        || target[index + 15] != b'm'
        || target[index + 16] != b's'
        || target[index + 17] != b'/'
        || target[index + 18] != b'v'
        || target[index + 19] != b'1'
        || target[index + 20] != b'/'
        || target[index + 21] != b'f'
        || target[index + 22] != b'o'
        || target[index + 23] != b'r'
        || target[index + 24] != b'm'
        || target[index + 25] != b'/'
        || target[index + 26] != b's'
        || target[index + 27] != b'u'
        || target[index + 28] != b'b'
        || target[index + 29] != b'm'
        || target[index + 30] != b'i'
        || target[index + 31] != b's'
        || target[index + 32] != b's'
        || target[index + 33] != b'i'
        || target[index + 34] != b'o'
        || target[index + 35] != b'n'
    {
        return false;
    }
    index += 36;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
