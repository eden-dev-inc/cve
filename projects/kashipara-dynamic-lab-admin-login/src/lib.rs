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

/// Pause Kashipara Dynamic Lab Management System administrator sign-in.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_kashipara_dynamic_lab_admin_login(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_kashipara_dynamic_lab_admin_login(target: &[u8]) -> bool {
    // Match /admin/admin_login_process.php.
    let mut index = 0;
    if target.len() - index < 30
        || target[index] != b'/'
        || target[index + 1] != b'a'
        || target[index + 2] != b'd'
        || target[index + 3] != b'm'
        || target[index + 4] != b'i'
        || target[index + 5] != b'n'
        || target[index + 6] != b'/'
        || target[index + 7] != b'a'
        || target[index + 8] != b'd'
        || target[index + 9] != b'm'
        || target[index + 10] != b'i'
        || target[index + 11] != b'n'
        || target[index + 12] != b'_'
        || target[index + 13] != b'l'
        || target[index + 14] != b'o'
        || target[index + 15] != b'g'
        || target[index + 16] != b'i'
        || target[index + 17] != b'n'
        || target[index + 18] != b'_'
        || target[index + 19] != b'p'
        || target[index + 20] != b'r'
        || target[index + 21] != b'o'
        || target[index + 22] != b'c'
        || target[index + 23] != b'e'
        || target[index + 24] != b's'
        || target[index + 25] != b's'
        || target[index + 26] != b'.'
        || target[index + 27] != b'p'
        || target[index + 28] != b'h'
        || target[index + 29] != b'p'
    {
        return false;
    }
    index += 30;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
