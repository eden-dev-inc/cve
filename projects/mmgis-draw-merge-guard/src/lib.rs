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

/// Pause MMGIS Draw file merges at the documented operation.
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
    // Compare /api/draw/merge once, up to its path boundary.
    if target.len() < 15
        || target[0] != b'/'
        || target[1] != b'a'
        || target[2] != b'p'
        || target[3] != b'i'
        || target[4] != b'/'
        || target[5] != b'd'
        || target[6] != b'r'
        || target[7] != b'a'
        || target[8] != b'w'
        || target[9] != b'/'
        || target[10] != b'm'
        || target[11] != b'e'
        || target[12] != b'r'
        || target[13] != b'g'
        || target[14] != b'e'
    {
        return Ok(Decision::Continue);
    }
    if target.len() == 15 || target[15] == b'?' {
        return Ok(Decision::Refuse);
    }
    if target[15] == b'/' && (target.len() == 16 || target[16] == b'?') {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}
