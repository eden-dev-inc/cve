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

/// Pause the GamiPress REST post collection reads.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let method = match request.method()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    let get = method.len() == 3 && method[0] == b'G' && method[1] == b'E' && method[2] == b'T';
    let head = method.len() == 4
        && method[0] == b'H'
        && method[1] == b'E'
        && method[2] == b'A'
        && method[3] == b'D';
    if !get && !head {
        return Ok(Decision::Continue);
    }
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    // Compare /wp/v2/gamipress-posts once, up to its path boundary.
    if target.len() < 22
        || target[0] != b'/'
        || target[1] != b'w'
        || target[2] != b'p'
        || target[3] != b'/'
        || target[4] != b'v'
        || target[5] != b'2'
        || target[6] != b'/'
        || target[7] != b'g'
        || target[8] != b'a'
        || target[9] != b'm'
        || target[10] != b'i'
        || target[11] != b'p'
        || target[12] != b'r'
        || target[13] != b'e'
        || target[14] != b's'
        || target[15] != b's'
        || target[16] != b'-'
        || target[17] != b'p'
        || target[18] != b'o'
        || target[19] != b's'
        || target[20] != b't'
        || target[21] != b's'
    {
        return Ok(Decision::Continue);
    }
    if target.len() == 22 || target[22] == b'?' {
        return Ok(Decision::Refuse);
    }
    if target[22] == b'/' && (target.len() == 23 || target[23] == b'?') {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}
