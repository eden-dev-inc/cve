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

/// Pause Performance Monitor for WordPress REST curl data requests.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_performance_monitor_curl_data(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_performance_monitor_curl_data(target: &[u8]) -> bool {
    // Match /wp-json/performance-monitor/v1/curl_data.
    let mut index = 0;
    if target.len() - index < 41
        || target[index] != b'/'
        || target[index + 1] != b'w'
        || target[index + 2] != b'p'
        || target[index + 3] != b'-'
        || target[index + 4] != b'j'
        || target[index + 5] != b's'
        || target[index + 6] != b'o'
        || target[index + 7] != b'n'
        || target[index + 8] != b'/'
        || target[index + 9] != b'p'
        || target[index + 10] != b'e'
        || target[index + 11] != b'r'
        || target[index + 12] != b'f'
        || target[index + 13] != b'o'
        || target[index + 14] != b'r'
        || target[index + 15] != b'm'
        || target[index + 16] != b'a'
        || target[index + 17] != b'n'
        || target[index + 18] != b'c'
        || target[index + 19] != b'e'
        || target[index + 20] != b'-'
        || target[index + 21] != b'm'
        || target[index + 22] != b'o'
        || target[index + 23] != b'n'
        || target[index + 24] != b'i'
        || target[index + 25] != b't'
        || target[index + 26] != b'o'
        || target[index + 27] != b'r'
        || target[index + 28] != b'/'
        || target[index + 29] != b'v'
        || target[index + 30] != b'1'
        || target[index + 31] != b'/'
        || target[index + 32] != b'c'
        || target[index + 33] != b'u'
        || target[index + 34] != b'r'
        || target[index + 35] != b'l'
        || target[index + 36] != b'_'
        || target[index + 37] != b'd'
        || target[index + 38] != b'a'
        || target[index + 39] != b't'
        || target[index + 40] != b'a'
    {
        return false;
    }
    index += 41;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
