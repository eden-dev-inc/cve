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

/// Pause Uniform Server Zero PHP information requests.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_uniform_server_zero_phpinfo(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_uniform_server_zero_phpinfo(target: &[u8]) -> bool {
    // Match /us_extra/phpinfo.php.
    let mut index = 0;
    if target.len() - index < 21
        || target[index] != b'/'
        || target[index + 1] != b'u'
        || target[index + 2] != b's'
        || target[index + 3] != b'_'
        || target[index + 4] != b'e'
        || target[index + 5] != b'x'
        || target[index + 6] != b't'
        || target[index + 7] != b'r'
        || target[index + 8] != b'a'
        || target[index + 9] != b'/'
        || target[index + 10] != b'p'
        || target[index + 11] != b'h'
        || target[index + 12] != b'p'
        || target[index + 13] != b'i'
        || target[index + 14] != b'n'
        || target[index + 15] != b'f'
        || target[index + 16] != b'o'
        || target[index + 17] != b'.'
        || target[index + 18] != b'p'
        || target[index + 19] != b'h'
        || target[index + 20] != b'p'
    {
        return false;
    }
    index += 21;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
