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

/// Pause code-projects Fighting Cock Information System chicken edit page access.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_fighting_cock_record_edit_page(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_fighting_cock_record_edit_page(target: &[u8]) -> bool {
    // Match /admin/pages/edit_chicken.php.
    let mut index = 0;
    if target.len() - index < 29
        || target[index] != b'/'
        || target[index + 1] != b'a'
        || target[index + 2] != b'd'
        || target[index + 3] != b'm'
        || target[index + 4] != b'i'
        || target[index + 5] != b'n'
        || target[index + 6] != b'/'
        || target[index + 7] != b'p'
        || target[index + 8] != b'a'
        || target[index + 9] != b'g'
        || target[index + 10] != b'e'
        || target[index + 11] != b's'
        || target[index + 12] != b'/'
        || target[index + 13] != b'e'
        || target[index + 14] != b'd'
        || target[index + 15] != b'i'
        || target[index + 16] != b't'
        || target[index + 17] != b'_'
        || target[index + 18] != b'c'
        || target[index + 19] != b'h'
        || target[index + 20] != b'i'
        || target[index + 21] != b'c'
        || target[index + 22] != b'k'
        || target[index + 23] != b'e'
        || target[index + 24] != b'n'
        || target[index + 25] != b'.'
        || target[index + 26] != b'p'
        || target[index + 27] != b'h'
        || target[index + 28] != b'p'
    {
        return false;
    }
    index += 29;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
