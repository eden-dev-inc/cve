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

/// Pause Tongda OA 2017 inbox webmail deletion.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_tongda_oa_inbox_webmail_delete(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_tongda_oa_inbox_webmail_delete(target: &[u8]) -> bool {
    // Match /general/email/inbox/delete_webmail.php.
    let mut index = 0;
    if target.len() - index < 39
        || target[index] != b'/'
        || target[index + 1] != b'g'
        || target[index + 2] != b'e'
        || target[index + 3] != b'n'
        || target[index + 4] != b'e'
        || target[index + 5] != b'r'
        || target[index + 6] != b'a'
        || target[index + 7] != b'l'
        || target[index + 8] != b'/'
        || target[index + 9] != b'e'
        || target[index + 10] != b'm'
        || target[index + 11] != b'a'
        || target[index + 12] != b'i'
        || target[index + 13] != b'l'
        || target[index + 14] != b'/'
        || target[index + 15] != b'i'
        || target[index + 16] != b'n'
        || target[index + 17] != b'b'
        || target[index + 18] != b'o'
        || target[index + 19] != b'x'
        || target[index + 20] != b'/'
        || target[index + 21] != b'd'
        || target[index + 22] != b'e'
        || target[index + 23] != b'l'
        || target[index + 24] != b'e'
        || target[index + 25] != b't'
        || target[index + 26] != b'e'
        || target[index + 27] != b'_'
        || target[index + 28] != b'w'
        || target[index + 29] != b'e'
        || target[index + 30] != b'b'
        || target[index + 31] != b'm'
        || target[index + 32] != b'a'
        || target[index + 33] != b'i'
        || target[index + 34] != b'l'
        || target[index + 35] != b'.'
        || target[index + 36] != b'p'
        || target[index + 37] != b'h'
        || target[index + 38] != b'p'
    {
        return false;
    }
    index += 39;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
