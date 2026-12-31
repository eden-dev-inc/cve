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

/// Temporarily pause file directory uploads.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    // Compare /FileDir.do? once, up to its path boundary.
    if target.len() < 12
        || target[0] != b'/'
        || target[1] != b'F'
        || target[2] != b'i'
        || target[3] != b'l'
        || target[4] != b'e'
        || target[5] != b'D'
        || target[6] != b'i'
        || target[7] != b'r'
        || target[8] != b'.'
        || target[9] != b'd'
        || target[10] != b'o'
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
        if cursor - start == 13
            && target[start] == b'A'
            && target[start + 1] == b'c'
            && target[start + 2] == b't'
            && target[start + 3] == b'i'
            && target[start + 4] == b'o'
            && target[start + 5] == b'n'
            && target[start + 6] == b'='
            && target[start + 7] == b'U'
            && target[start + 8] == b'p'
            && target[start + 9] == b'l'
            && target[start + 10] == b'o'
            && target[start + 11] == b'a'
            && target[start + 12] == b'd'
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
