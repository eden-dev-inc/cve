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

/// Isolate OpenStack Ironic hardware lookup at the public edge.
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
    // Compare /v1/lookup once, up to its path boundary.
    if target.len() < 10
        || target[0] != b'/'
        || target[1] != b'v'
        || target[2] != b'1'
        || target[3] != b'/'
        || target[4] != b'l'
        || target[5] != b'o'
        || target[6] != b'o'
        || target[7] != b'k'
        || target[8] != b'u'
        || target[9] != b'p'
    {
        return Ok(Decision::Continue);
    }
    if target.len() == 10 || target[10] == b'?' {
        return Ok(Decision::Refuse);
    }
    if target[10] == b'/' && (target.len() == 11 || target[11] == b'?') {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}
