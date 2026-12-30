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

/// Pause OpenEMR portal template downloads.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_download_template_php_0(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_download_template_php_0(target: &[u8]) -> bool {
    // Match /portal/lib/download_template.php.
    let mut index = 0;
    if target.len() - index < 33
        || target[index] != b'/'
        || target[index + 1] != b'p'
        || target[index + 2] != b'o'
        || target[index + 3] != b'r'
        || target[index + 4] != b't'
        || target[index + 5] != b'a'
        || target[index + 6] != b'l'
        || target[index + 7] != b'/'
        || target[index + 8] != b'l'
        || target[index + 9] != b'i'
        || target[index + 10] != b'b'
        || target[index + 11] != b'/'
        || target[index + 12] != b'd'
        || target[index + 13] != b'o'
        || target[index + 14] != b'w'
        || target[index + 15] != b'n'
        || target[index + 16] != b'l'
        || target[index + 17] != b'o'
        || target[index + 18] != b'a'
        || target[index + 19] != b'd'
        || target[index + 20] != b'_'
        || target[index + 21] != b't'
        || target[index + 22] != b'e'
        || target[index + 23] != b'm'
        || target[index + 24] != b'p'
        || target[index + 25] != b'l'
        || target[index + 26] != b'a'
        || target[index + 27] != b't'
        || target[index + 28] != b'e'
        || target[index + 29] != b'.'
        || target[index + 30] != b'p'
        || target[index + 31] != b'h'
        || target[index + 32] != b'p'
    {
        return false;
    }
    index += 33;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
