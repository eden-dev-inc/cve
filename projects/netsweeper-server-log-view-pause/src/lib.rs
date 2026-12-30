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

/// Pause Netsweeper server log viewer.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_view_server_log_php_0(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_view_server_log_php_0(target: &[u8]) -> bool {
    // Match /webadmin/reporter/view_server_log.php.
    let mut index = 0;
    if target.len() - index < 38
        || target[index] != b'/'
        || target[index + 1] != b'w'
        || target[index + 2] != b'e'
        || target[index + 3] != b'b'
        || target[index + 4] != b'a'
        || target[index + 5] != b'd'
        || target[index + 6] != b'm'
        || target[index + 7] != b'i'
        || target[index + 8] != b'n'
        || target[index + 9] != b'/'
        || target[index + 10] != b'r'
        || target[index + 11] != b'e'
        || target[index + 12] != b'p'
        || target[index + 13] != b'o'
        || target[index + 14] != b'r'
        || target[index + 15] != b't'
        || target[index + 16] != b'e'
        || target[index + 17] != b'r'
        || target[index + 18] != b'/'
        || target[index + 19] != b'v'
        || target[index + 20] != b'i'
        || target[index + 21] != b'e'
        || target[index + 22] != b'w'
        || target[index + 23] != b'_'
        || target[index + 24] != b's'
        || target[index + 25] != b'e'
        || target[index + 26] != b'r'
        || target[index + 27] != b'v'
        || target[index + 28] != b'e'
        || target[index + 29] != b'r'
        || target[index + 30] != b'_'
        || target[index + 31] != b'l'
        || target[index + 32] != b'o'
        || target[index + 33] != b'g'
        || target[index + 34] != b'.'
        || target[index + 35] != b'p'
        || target[index + 36] != b'h'
        || target[index + 37] != b'p'
    {
        return false;
    }
    index += 38;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
