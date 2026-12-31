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

/// Temporarily pause most recent repair queries.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    // Compare /RepairRecord.do? once, up to its path boundary.
    if target.len() < 17
        || target[0] != b'/'
        || target[1] != b'R'
        || target[2] != b'e'
        || target[3] != b'p'
        || target[4] != b'a'
        || target[5] != b'i'
        || target[6] != b'r'
        || target[7] != b'R'
        || target[8] != b'e'
        || target[9] != b'c'
        || target[10] != b'o'
        || target[11] != b'r'
        || target[12] != b'd'
        || target[13] != b'.'
        || target[14] != b'd'
        || target[15] != b'o'
        || target[16] != b'?'
    {
        return Ok(Decision::Continue);
    }
    // Check the named canonical selectors independently.
    let mut cursor = 17;
    let mut seen_0 = false;
    while cursor < target.len() {
        let start = cursor;
        while cursor < target.len() && target[cursor] != b'&' {
            cursor += 1;
        }
        if cursor - start == 16
            && target[start] == b'A'
            && target[start + 1] == b'c'
            && target[start + 2] == b't'
            && target[start + 3] == b'i'
            && target[start + 4] == b'o'
            && target[start + 5] == b'n'
            && target[start + 6] == b'='
            && target[start + 7] == b'Q'
            && target[start + 8] == b'u'
            && target[start + 9] == b'e'
            && target[start + 10] == b'r'
            && target[start + 11] == b'y'
            && target[start + 12] == b'L'
            && target[start + 13] == b'a'
            && target[start + 14] == b's'
            && target[start + 15] == b't'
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
