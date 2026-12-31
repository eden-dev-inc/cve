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

/// Pause Ditto pre-authentication query input.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    let mut i = 0;
    while i < target.len() && target[i] != b'?' {
        i += 1;
    }
    if i == target.len() || target[i] != b'?' {
        return Ok(Decision::Continue);
    }
    i += 1;
    while i < target.len() {
        let start = i;
        while i < target.len() && target[i] != b'&' && target[i] != b'=' {
            i += 1;
        }
        if i - start == 25
            && target[start] == b'x'
            && target[start + 1] == b'-'
            && target[start + 2] == b'd'
            && target[start + 3] == b'i'
            && target[start + 4] == b't'
            && target[start + 5] == b't'
            && target[start + 6] == b'o'
            && target[start + 7] == b'-'
            && target[start + 8] == b'p'
            && target[start + 9] == b'r'
            && target[start + 10] == b'e'
            && target[start + 11] == b'-'
            && target[start + 12] == b'a'
            && target[start + 13] == b'u'
            && target[start + 14] == b't'
            && target[start + 15] == b'h'
            && target[start + 16] == b'e'
            && target[start + 17] == b'n'
            && target[start + 18] == b't'
            && target[start + 19] == b'i'
            && target[start + 20] == b'c'
            && target[start + 21] == b'a'
            && target[start + 22] == b't'
            && target[start + 23] == b'e'
            && target[start + 24] == b'd'
        {
            return Ok(Decision::Refuse);
        }
        while i < target.len() && target[i] != b'&' {
            i += 1;
        }
        if i < target.len() {
            i += 1;
        }
    }
    Ok(Decision::Continue)
}
