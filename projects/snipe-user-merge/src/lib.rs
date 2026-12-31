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

/// Pause user merges on this Snipe-IT listener.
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
    // Compare /users/merge once, up to its path boundary.
    if target.len() < 12
        || target[0] != b'/'
        || target[1] != b'u'
        || target[2] != b's'
        || target[3] != b'e'
        || target[4] != b'r'
        || target[5] != b's'
        || target[6] != b'/'
        || target[7] != b'm'
        || target[8] != b'e'
        || target[9] != b'r'
        || target[10] != b'g'
        || target[11] != b'e'
    {
        return Ok(Decision::Continue);
    }
    if target.len() == 12 || target[12] == b'?' {
        return Ok(Decision::Refuse);
    }
    if target[12] == b'/' && (target.len() == 13 || target[13] == b'?') {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}
