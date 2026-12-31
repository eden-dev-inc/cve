// SPDX-License-Identifier: MIT

use eden_gateway_remediation::http1::Request;
use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE};

/// Each request is independent.
pub const STATE_BYTES: u32 = 0;
/// Wait for the request head, then forward or refuse without edits.
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
/// Only the HTTP/1 method and target are needed.
pub const REQUIRED_INPUTS: u64 = 0;

/// Temporarily pause autotask modifications.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let method = match request.method()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if method.len() != 4
        || method[0] != b'P'
        || method[1] != b'O'
        || method[2] != b'S'
        || method[3] != b'T'
    {
        return Ok(Decision::Continue);
    }
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    // Compare /modules/system/admin.php? once, up to its path boundary.
    if target.len() < 26
        || target[0] != b'/'
        || target[1] != b'm'
        || target[2] != b'o'
        || target[3] != b'd'
        || target[4] != b'u'
        || target[5] != b'l'
        || target[6] != b'e'
        || target[7] != b's'
        || target[8] != b'/'
        || target[9] != b's'
        || target[10] != b'y'
        || target[11] != b's'
        || target[12] != b't'
        || target[13] != b'e'
        || target[14] != b'm'
        || target[15] != b'/'
        || target[16] != b'a'
        || target[17] != b'd'
        || target[18] != b'm'
        || target[19] != b'i'
        || target[20] != b'n'
        || target[21] != b'.'
        || target[22] != b'p'
        || target[23] != b'h'
        || target[24] != b'p'
        || target[25] != b'?'
    {
        return Ok(Decision::Continue);
    }
    // Check the named canonical selectors independently.
    let mut cursor = 26;
    let mut seen_0 = false;
    let mut seen_1 = false;
    while cursor < target.len() {
        let start = cursor;
        while cursor < target.len() && target[cursor] != b'&' {
            cursor += 1;
        }
        if cursor - start == 13
            && target[start] == b'f'
            && target[start + 1] == b'c'
            && target[start + 2] == b't'
            && target[start + 3] == b'='
            && target[start + 4] == b'a'
            && target[start + 5] == b'u'
            && target[start + 6] == b't'
            && target[start + 7] == b'o'
            && target[start + 8] == b't'
            && target[start + 9] == b'a'
            && target[start + 10] == b's'
            && target[start + 11] == b'k'
            && target[start + 12] == b's'
        {
            seen_0 = true;
        }
        if cursor - start == 6
            && target[start] == b'o'
            && target[start + 1] == b'p'
            && target[start + 2] == b'='
            && target[start + 3] == b'm'
            && target[start + 4] == b'o'
            && target[start + 5] == b'd'
        {
            seen_1 = true;
        }
        if seen_0 && seen_1 {
            return Ok(Decision::Refuse);
        }
        cursor += 1;
    }
    Ok(Decision::Continue)
}
