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

/// Temporarily pause text viewer requests.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    // Compare /index.php? once, up to its path boundary.
    if target.len() < 11
        || target[0] != b'/'
        || target[1] != b'i'
        || target[2] != b'n'
        || target[3] != b'd'
        || target[4] != b'e'
        || target[5] != b'x'
        || target[6] != b'.'
        || target[7] != b'p'
        || target[8] != b'h'
        || target[9] != b'p'
        || target[10] != b'?'
    {
        return Ok(Decision::Continue);
    }
    // Check the named canonical selectors independently.
    let mut cursor = 11;
    let mut seen_0 = false;
    while cursor < target.len() {
        let start = cursor;
        while cursor < target.len() && target[cursor] != b'&' {
            cursor += 1;
        }
        if cursor - start == 14
            && target[start] == b'm'
            && target[start + 1] == b'o'
            && target[start + 2] == b'd'
            && target[start + 3] == b'='
            && target[start + 4] == b't'
            && target[start + 5] == b'e'
            && target[start + 6] == b'x'
            && target[start + 7] == b't'
            && target[start + 8] == b'v'
            && target[start + 9] == b'i'
            && target[start + 10] == b'e'
            && target[start + 11] == b'w'
            && target[start + 12] == b'e'
            && target[start + 13] == b'r'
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
