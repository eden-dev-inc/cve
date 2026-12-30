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

/// Pause GROWI page creation through the v3 API.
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
    // Compare /_api/v3/page once, up to its path boundary.
    if target.len() < 13
        || target[0] != b'/'
        || target[1] != b'_'
        || target[2] != b'a'
        || target[3] != b'p'
        || target[4] != b'i'
        || target[5] != b'/'
        || target[6] != b'v'
        || target[7] != b'3'
        || target[8] != b'/'
        || target[9] != b'p'
        || target[10] != b'a'
        || target[11] != b'g'
        || target[12] != b'e'
    {
        return Ok(Decision::Continue);
    }
    if target.len() == 13 || target[13] == b'?' {
        return Ok(Decision::Refuse);
    }
    if target[13] == b'/' && (target.len() == 14 || target[14] == b'?') {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}
