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

/// Pause device point icon additions with a subsystem.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    // Compare /emap/devicePoint_addImgIco? once, up to its path boundary.
    if target.len() < 28
        || target[0] != b'/'
        || target[1] != b'e'
        || target[2] != b'm'
        || target[3] != b'a'
        || target[4] != b'p'
        || target[5] != b'/'
        || target[6] != b'd'
        || target[7] != b'e'
        || target[8] != b'v'
        || target[9] != b'i'
        || target[10] != b'c'
        || target[11] != b'e'
        || target[12] != b'P'
        || target[13] != b'o'
        || target[14] != b'i'
        || target[15] != b'n'
        || target[16] != b't'
        || target[17] != b'_'
        || target[18] != b'a'
        || target[19] != b'd'
        || target[20] != b'd'
        || target[21] != b'I'
        || target[22] != b'm'
        || target[23] != b'g'
        || target[24] != b'I'
        || target[25] != b'c'
        || target[26] != b'o'
        || target[27] != b'?'
    {
        return Ok(Decision::Continue);
    }
    // Check the named canonical selectors independently.
    let mut cursor = 28;
    let mut seen_0 = false;
    while cursor < target.len() {
        let start = cursor;
        while cursor < target.len() && target[cursor] != b'&' {
            cursor += 1;
        }
        if cursor - start == 17
            && target[start] == b'h'
            && target[start + 1] == b'a'
            && target[start + 2] == b's'
            && target[start + 3] == b'S'
            && target[start + 4] == b'u'
            && target[start + 5] == b'b'
            && target[start + 6] == b's'
            && target[start + 7] == b'y'
            && target[start + 8] == b's'
            && target[start + 9] == b't'
            && target[start + 10] == b'e'
            && target[start + 11] == b'm'
            && target[start + 12] == b'='
            && target[start + 13] == b't'
            && target[start + 14] == b'r'
            && target[start + 15] == b'u'
            && target[start + 16] == b'e'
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
