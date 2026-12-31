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

/// Pause account requestable item reads on this Snipe-IT listener.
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
    // Compare /api/v1/account/requestable once, up to its path boundary.
    if target.len() < 27
        || target[0] != b'/'
        || target[1] != b'a'
        || target[2] != b'p'
        || target[3] != b'i'
        || target[4] != b'/'
        || target[5] != b'v'
        || target[6] != b'1'
        || target[7] != b'/'
        || target[8] != b'a'
        || target[9] != b'c'
        || target[10] != b'c'
        || target[11] != b'o'
        || target[12] != b'u'
        || target[13] != b'n'
        || target[14] != b't'
        || target[15] != b'/'
        || target[16] != b'r'
        || target[17] != b'e'
        || target[18] != b'q'
        || target[19] != b'u'
        || target[20] != b'e'
        || target[21] != b's'
        || target[22] != b't'
        || target[23] != b'a'
        || target[24] != b'b'
        || target[25] != b'l'
        || target[26] != b'e'
    {
        return Ok(Decision::Continue);
    }
    if target.len() == 27 || target[27] == b'?' {
        return Ok(Decision::Refuse);
    }
    if target[27] == b'/' && (target.len() == 28 || target[28] == b'?') {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}
