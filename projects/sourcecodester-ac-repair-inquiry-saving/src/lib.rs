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

/// Pause inquiry saving.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    // Compare /classes/Master.php? once, up to its path boundary.
    if target.len() < 20
        || target[0] != b'/'
        || target[1] != b'c'
        || target[2] != b'l'
        || target[3] != b'a'
        || target[4] != b's'
        || target[5] != b's'
        || target[6] != b'e'
        || target[7] != b's'
        || target[8] != b'/'
        || target[9] != b'M'
        || target[10] != b'a'
        || target[11] != b's'
        || target[12] != b't'
        || target[13] != b'e'
        || target[14] != b'r'
        || target[15] != b'.'
        || target[16] != b'p'
        || target[17] != b'h'
        || target[18] != b'p'
        || target[19] != b'?'
    {
        return Ok(Decision::Continue);
    }
    // Check the named canonical selectors independently.
    let mut cursor = 20;
    let mut seen_0 = false;
    while cursor < target.len() {
        let start = cursor;
        while cursor < target.len() && target[cursor] != b'&' {
            cursor += 1;
        }
        if cursor - start == 14
            && target[start] == b'f'
            && target[start + 1] == b'='
            && target[start + 2] == b's'
            && target[start + 3] == b'a'
            && target[start + 4] == b'v'
            && target[start + 5] == b'e'
            && target[start + 6] == b'_'
            && target[start + 7] == b'i'
            && target[start + 8] == b'n'
            && target[start + 9] == b'q'
            && target[start + 10] == b'u'
            && target[start + 11] == b'i'
            && target[start + 12] == b'r'
            && target[start + 13] == b'y'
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
