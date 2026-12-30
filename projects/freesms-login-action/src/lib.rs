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

/// Temporarily pause login requests.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    // Compare /pages/crc_handler.php? once, up to its path boundary.
    if target.len() < 23
        || target[0] != b'/'
        || target[1] != b'p'
        || target[2] != b'a'
        || target[3] != b'g'
        || target[4] != b'e'
        || target[5] != b's'
        || target[6] != b'/'
        || target[7] != b'c'
        || target[8] != b'r'
        || target[9] != b'c'
        || target[10] != b'_'
        || target[11] != b'h'
        || target[12] != b'a'
        || target[13] != b'n'
        || target[14] != b'd'
        || target[15] != b'l'
        || target[16] != b'e'
        || target[17] != b'r'
        || target[18] != b'.'
        || target[19] != b'p'
        || target[20] != b'h'
        || target[21] != b'p'
        || target[22] != b'?'
    {
        return Ok(Decision::Continue);
    }
    // Check the named canonical selectors independently.
    let mut cursor = 23;
    let mut seen_0 = false;
    while cursor < target.len() {
        let start = cursor;
        while cursor < target.len() && target[cursor] != b'&' {
            cursor += 1;
        }
        if cursor - start == 12
            && target[start] == b'm'
            && target[start + 1] == b'e'
            && target[start + 2] == b't'
            && target[start + 3] == b'h'
            && target[start + 4] == b'o'
            && target[start + 5] == b'd'
            && target[start + 6] == b'='
            && target[start + 7] == b'l'
            && target[start + 8] == b'o'
            && target[start + 9] == b'g'
            && target[start + 10] == b'i'
            && target[start + 11] == b'n'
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
