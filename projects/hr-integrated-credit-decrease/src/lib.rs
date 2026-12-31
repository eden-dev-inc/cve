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

/// Pause code-projects Human Resource Integrated System service credit reductions.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_hr_integrated_credit_decrease(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_hr_integrated_credit_decrease(target: &[u8]) -> bool {
    // Match /admin_route/dec_service_credits.php.
    let mut index = 0;
    if target.len() - index < 36
        || target[index] != b'/'
        || target[index + 1] != b'a'
        || target[index + 2] != b'd'
        || target[index + 3] != b'm'
        || target[index + 4] != b'i'
        || target[index + 5] != b'n'
        || target[index + 6] != b'_'
        || target[index + 7] != b'r'
        || target[index + 8] != b'o'
        || target[index + 9] != b'u'
        || target[index + 10] != b't'
        || target[index + 11] != b'e'
        || target[index + 12] != b'/'
        || target[index + 13] != b'd'
        || target[index + 14] != b'e'
        || target[index + 15] != b'c'
        || target[index + 16] != b'_'
        || target[index + 17] != b's'
        || target[index + 18] != b'e'
        || target[index + 19] != b'r'
        || target[index + 20] != b'v'
        || target[index + 21] != b'i'
        || target[index + 22] != b'c'
        || target[index + 23] != b'e'
        || target[index + 24] != b'_'
        || target[index + 25] != b'c'
        || target[index + 26] != b'r'
        || target[index + 27] != b'e'
        || target[index + 28] != b'd'
        || target[index + 29] != b'i'
        || target[index + 30] != b't'
        || target[index + 31] != b's'
        || target[index + 32] != b'.'
        || target[index + 33] != b'p'
        || target[index + 34] != b'h'
        || target[index + 35] != b'p'
    {
        return false;
    }
    index += 36;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
