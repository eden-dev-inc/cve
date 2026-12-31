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

/// Pause user configuration saves.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    // Compare /cgi-bin/jumpto.php? once, up to its path boundary.
    if target.len() < 20
        || target[0] != b'/'
        || target[1] != b'c'
        || target[2] != b'g'
        || target[3] != b'i'
        || target[4] != b'-'
        || target[5] != b'b'
        || target[6] != b'i'
        || target[7] != b'n'
        || target[8] != b'/'
        || target[9] != b'j'
        || target[10] != b'u'
        || target[11] != b'm'
        || target[12] != b'p'
        || target[13] != b't'
        || target[14] != b'o'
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
    let mut seen_1 = false;
    let mut seen_2 = false;
    while cursor < target.len() {
        let start = cursor;
        while cursor < target.len() && target[cursor] != b'&' {
            cursor += 1;
        }
        if cursor - start == 10
            && target[start] == b'c'
            && target[start + 1] == b'l'
            && target[start + 2] == b'a'
            && target[start + 3] == b's'
            && target[start + 4] == b's'
            && target[start + 5] == b'='
            && target[start + 6] == b'u'
            && target[start + 7] == b's'
            && target[start + 8] == b'e'
            && target[start + 9] == b'r'
        {
            seen_0 = true;
        }
        if cursor - start == 16
            && target[start] == b'p'
            && target[start + 1] == b'a'
            && target[start + 2] == b'g'
            && target[start + 3] == b'e'
            && target[start + 4] == b'='
            && target[start + 5] == b'c'
            && target[start + 6] == b'o'
            && target[start + 7] == b'n'
            && target[start + 8] == b'f'
            && target[start + 9] == b'i'
            && target[start + 10] == b'g'
            && target[start + 11] == b'_'
            && target[start + 12] == b's'
            && target[start + 13] == b'a'
            && target[start + 14] == b'v'
            && target[start + 15] == b'e'
        {
            seen_1 = true;
        }
        if cursor - start == 7
            && target[start] == b'i'
            && target[start + 1] == b's'
            && target[start + 2] == b'p'
            && target[start + 3] == b'h'
            && target[start + 4] == b'p'
            && target[start + 5] == b'='
            && target[start + 6] == b'1'
        {
            seen_2 = true;
        }
        if seen_0 && seen_1 && seen_2 {
            return Ok(Decision::Refuse);
        }
        cursor += 1;
    }
    Ok(Decision::Continue)
}
