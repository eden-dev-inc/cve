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

/// Pause MMGIS mission removal at the documented operation.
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
    // Compare /api/configure/destroy once, up to its path boundary.
    if target.len() < 22
        || target[0] != b'/'
        || target[1] != b'a'
        || target[2] != b'p'
        || target[3] != b'i'
        || target[4] != b'/'
        || target[5] != b'c'
        || target[6] != b'o'
        || target[7] != b'n'
        || target[8] != b'f'
        || target[9] != b'i'
        || target[10] != b'g'
        || target[11] != b'u'
        || target[12] != b'r'
        || target[13] != b'e'
        || target[14] != b'/'
        || target[15] != b'd'
        || target[16] != b'e'
        || target[17] != b's'
        || target[18] != b't'
        || target[19] != b'r'
        || target[20] != b'o'
        || target[21] != b'y'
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
