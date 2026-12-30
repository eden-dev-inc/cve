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

/// Pause quiz creation.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    // Compare /update.php? once, up to its path boundary.
    if target.len() < 12
        || target[0] != b'/'
        || target[1] != b'u'
        || target[2] != b'p'
        || target[3] != b'd'
        || target[4] != b'a'
        || target[5] != b't'
        || target[6] != b'e'
        || target[7] != b'.'
        || target[8] != b'p'
        || target[9] != b'h'
        || target[10] != b'p'
        || target[11] != b'?'
    {
        return Ok(Decision::Continue);
    }
    // Check the named canonical selectors independently.
    let mut cursor = 12;
    let mut seen_0 = false;
    while cursor < target.len() {
        let start = cursor;
        while cursor < target.len() && target[cursor] != b'&' {
            cursor += 1;
        }
        if cursor - start == 9
            && target[start] == b'q'
            && target[start + 1] == b'='
            && target[start + 2] == b'a'
            && target[start + 3] == b'd'
            && target[start + 4] == b'd'
            && target[start + 5] == b'q'
            && target[start + 6] == b'u'
            && target[start + 7] == b'i'
            && target[start + 8] == b'z'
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
