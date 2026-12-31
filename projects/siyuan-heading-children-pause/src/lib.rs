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

/// Pause SiYuan heading children rendering.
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
    // Compare /api/block/getHeadingChildrenDOM once, up to its path boundary.
    if target.len() < 32
        || target[0] != b'/'
        || target[1] != b'a'
        || target[2] != b'p'
        || target[3] != b'i'
        || target[4] != b'/'
        || target[5] != b'b'
        || target[6] != b'l'
        || target[7] != b'o'
        || target[8] != b'c'
        || target[9] != b'k'
        || target[10] != b'/'
        || target[11] != b'g'
        || target[12] != b'e'
        || target[13] != b't'
        || target[14] != b'H'
        || target[15] != b'e'
        || target[16] != b'a'
        || target[17] != b'd'
        || target[18] != b'i'
        || target[19] != b'n'
        || target[20] != b'g'
        || target[21] != b'C'
        || target[22] != b'h'
        || target[23] != b'i'
        || target[24] != b'l'
        || target[25] != b'd'
        || target[26] != b'r'
        || target[27] != b'e'
        || target[28] != b'n'
        || target[29] != b'D'
        || target[30] != b'O'
        || target[31] != b'M'
    {
        return Ok(Decision::Continue);
    }
    if target.len() == 32 || target[32] == b'?' {
        return Ok(Decision::Refuse);
    }
    if target[32] == b'/' && (target.len() == 33 || target[33] == b'?') {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}
