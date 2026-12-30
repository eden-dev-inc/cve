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

/// Pause zhilink ADP Application Developer Platform service test requests.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_zhilink_adp_rfa_service_test(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_zhilink_adp_rfa_service_test(target: &[u8]) -> bool {
    // Match /adpweb/a/ica/api/service/rfa/testService.
    let mut index = 0;
    if target.len() - index < 41
        || target[index] != b'/'
        || target[index + 1] != b'a'
        || target[index + 2] != b'd'
        || target[index + 3] != b'p'
        || target[index + 4] != b'w'
        || target[index + 5] != b'e'
        || target[index + 6] != b'b'
        || target[index + 7] != b'/'
        || target[index + 8] != b'a'
        || target[index + 9] != b'/'
        || target[index + 10] != b'i'
        || target[index + 11] != b'c'
        || target[index + 12] != b'a'
        || target[index + 13] != b'/'
        || target[index + 14] != b'a'
        || target[index + 15] != b'p'
        || target[index + 16] != b'i'
        || target[index + 17] != b'/'
        || target[index + 18] != b's'
        || target[index + 19] != b'e'
        || target[index + 20] != b'r'
        || target[index + 21] != b'v'
        || target[index + 22] != b'i'
        || target[index + 23] != b'c'
        || target[index + 24] != b'e'
        || target[index + 25] != b'/'
        || target[index + 26] != b'r'
        || target[index + 27] != b'f'
        || target[index + 28] != b'a'
        || target[index + 29] != b'/'
        || target[index + 30] != b't'
        || target[index + 31] != b'e'
        || target[index + 32] != b's'
        || target[index + 33] != b't'
        || target[index + 34] != b'S'
        || target[index + 35] != b'e'
        || target[index + 36] != b'r'
        || target[index + 37] != b'v'
        || target[index + 38] != b'i'
        || target[index + 39] != b'c'
        || target[index + 40] != b'e'
    {
        return false;
    }
    index += 41;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
