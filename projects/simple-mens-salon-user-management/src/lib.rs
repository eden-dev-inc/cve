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

/// Pause user editing.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    // Compare /admin/? once, up to its path boundary.
    if target.len() < 8
        || target[0] != b'/'
        || target[1] != b'a'
        || target[2] != b'd'
        || target[3] != b'm'
        || target[4] != b'i'
        || target[5] != b'n'
        || target[6] != b'/'
        || target[7] != b'?'
    {
        return Ok(Decision::Continue);
    }
    // Check the named canonical selectors independently.
    let mut cursor = 8;
    let mut seen_0 = false;
    while cursor < target.len() {
        let start = cursor;
        while cursor < target.len() && target[cursor] != b'&' {
            cursor += 1;
        }
        if cursor - start == 21
            && target[start] == b'p'
            && target[start + 1] == b'a'
            && target[start + 2] == b'g'
            && target[start + 3] == b'e'
            && target[start + 4] == b'='
            && target[start + 5] == b'u'
            && target[start + 6] == b's'
            && target[start + 7] == b'e'
            && target[start + 8] == b'r'
            && target[start + 9] == b'/'
            && target[start + 10] == b'm'
            && target[start + 11] == b'a'
            && target[start + 12] == b'n'
            && target[start + 13] == b'a'
            && target[start + 14] == b'g'
            && target[start + 15] == b'e'
            && target[start + 16] == b'_'
            && target[start + 17] == b'u'
            && target[start + 18] == b's'
            && target[start + 19] == b'e'
            && target[start + 20] == b'r'
        {
            seen_0 = true;
        }
        if seen_0 {
            return Ok(Decision::Refuse);
        }
        cursor += 1;
    }
    Ok(Decision::Continue)
}
