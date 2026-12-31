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

/// Pause direct session links on the affected view.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    // Compare /System/Session-1 once, up to its path boundary.
    if target.len() < 17
        || target[0] != b'/'
        || target[1] != b'S'
        || target[2] != b'y'
        || target[3] != b's'
        || target[4] != b't'
        || target[5] != b'e'
        || target[6] != b'm'
        || target[7] != b'/'
        || target[8] != b'S'
        || target[9] != b'e'
        || target[10] != b's'
        || target[11] != b's'
        || target[12] != b'i'
        || target[13] != b'o'
        || target[14] != b'n'
        || target[15] != b'-'
        || target[16] != b'1'
    {
        return Ok(Decision::Continue);
    }
    let mut i = 17;
    if i < target.len() && target[i] == b'/' {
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
        if i - start == 4
            && target[start] == b'L'
            && target[start + 1] == b'I'
            && target[start + 2] == b'N'
            && target[start + 3] == b'K'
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
