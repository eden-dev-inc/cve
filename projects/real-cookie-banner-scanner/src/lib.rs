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

/// Pause Real Cookie Banner for WordPress scanner requests.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_real_cookie_banner_scanner(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_real_cookie_banner_scanner(target: &[u8]) -> bool {
    // Match /scanner/scan-without-login.
    let mut index = 0;
    if target.len() - index < 27
        || target[index] != b'/'
        || target[index + 1] != b's'
        || target[index + 2] != b'c'
        || target[index + 3] != b'a'
        || target[index + 4] != b'n'
        || target[index + 5] != b'n'
        || target[index + 6] != b'e'
        || target[index + 7] != b'r'
        || target[index + 8] != b'/'
        || target[index + 9] != b's'
        || target[index + 10] != b'c'
        || target[index + 11] != b'a'
        || target[index + 12] != b'n'
        || target[index + 13] != b'-'
        || target[index + 14] != b'w'
        || target[index + 15] != b'i'
        || target[index + 16] != b't'
        || target[index + 17] != b'h'
        || target[index + 18] != b'o'
        || target[index + 19] != b'u'
        || target[index + 20] != b't'
        || target[index + 21] != b'-'
        || target[index + 22] != b'l'
        || target[index + 23] != b'o'
        || target[index + 24] != b'g'
        || target[index + 25] != b'i'
        || target[index + 26] != b'n'
    {
        return false;
    }
    index += 27;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
