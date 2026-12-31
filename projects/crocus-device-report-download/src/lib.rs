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

/// Temporarily pause device report downloads.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    // Compare /DeviceFileReport.do? once, up to its path boundary.
    if target.len() < 21
        || target[0] != b'/'
        || target[1] != b'D'
        || target[2] != b'e'
        || target[3] != b'v'
        || target[4] != b'i'
        || target[5] != b'c'
        || target[6] != b'e'
        || target[7] != b'F'
        || target[8] != b'i'
        || target[9] != b'l'
        || target[10] != b'e'
        || target[11] != b'R'
        || target[12] != b'e'
        || target[13] != b'p'
        || target[14] != b'o'
        || target[15] != b'r'
        || target[16] != b't'
        || target[17] != b'.'
        || target[18] != b'd'
        || target[19] != b'o'
        || target[20] != b'?'
    {
        return Ok(Decision::Continue);
    }
    // Check the named canonical selectors independently.
    let mut cursor = 21;
    let mut seen_0 = false;
    while cursor < target.len() {
        let start = cursor;
        while cursor < target.len() && target[cursor] != b'&' {
            cursor += 1;
        }
        if cursor - start == 15
            && target[start] == b'A'
            && target[start + 1] == b'c'
            && target[start + 2] == b't'
            && target[start + 3] == b'i'
            && target[start + 4] == b'o'
            && target[start + 5] == b'n'
            && target[start + 6] == b'='
            && target[start + 7] == b'D'
            && target[start + 8] == b'o'
            && target[start + 9] == b'w'
            && target[start + 10] == b'n'
            && target[start + 11] == b'l'
            && target[start + 12] == b'o'
            && target[start + 13] == b'a'
            && target[start + 14] == b'd'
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
