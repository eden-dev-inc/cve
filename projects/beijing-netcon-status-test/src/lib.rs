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

/// Pause Beijing Netcon NS-ASG administrator status tests.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_beijing_netcon_status_test(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_beijing_netcon_status_test(target: &[u8]) -> bool {
    // Match /admin/test_status.php.
    let mut index = 0;
    if target.len() - index < 22
        || target[index] != b'/'
        || target[index + 1] != b'a'
        || target[index + 2] != b'd'
        || target[index + 3] != b'm'
        || target[index + 4] != b'i'
        || target[index + 5] != b'n'
        || target[index + 6] != b'/'
        || target[index + 7] != b't'
        || target[index + 8] != b'e'
        || target[index + 9] != b's'
        || target[index + 10] != b't'
        || target[index + 11] != b'_'
        || target[index + 12] != b's'
        || target[index + 13] != b't'
        || target[index + 14] != b'a'
        || target[index + 15] != b't'
        || target[index + 16] != b'u'
        || target[index + 17] != b's'
        || target[index + 18] != b'.'
        || target[index + 19] != b'p'
        || target[index + 20] != b'h'
        || target[index + 21] != b'p'
    {
        return false;
    }
    index += 22;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
