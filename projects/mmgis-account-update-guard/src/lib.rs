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

/// Pause MMGIS account updates at the documented operation.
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
    // Compare /api/accounts/update once, up to its path boundary.
    if target.len() < 20
        || target[0] != b'/'
        || target[1] != b'a'
        || target[2] != b'p'
        || target[3] != b'i'
        || target[4] != b'/'
        || target[5] != b'a'
        || target[6] != b'c'
        || target[7] != b'c'
        || target[8] != b'o'
        || target[9] != b'u'
        || target[10] != b'n'
        || target[11] != b't'
        || target[12] != b's'
        || target[13] != b'/'
        || target[14] != b'u'
        || target[15] != b'p'
        || target[16] != b'd'
        || target[17] != b'a'
        || target[18] != b't'
        || target[19] != b'e'
    {
        return Ok(Decision::Continue);
    }
    if target.len() == 20 || target[20] == b'?' {
        return Ok(Decision::Refuse);
    }
    if target[20] == b'/' && (target.len() == 21 || target[21] == b'?') {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}
