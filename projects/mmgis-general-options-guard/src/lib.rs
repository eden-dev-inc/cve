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

/// Pause MMGIS general option changes at the documented operation.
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
    // Compare /api/configure/updateGeneralOptions once, up to its path boundary.
    if target.len() < 35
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
        || target[15] != b'u'
        || target[16] != b'p'
        || target[17] != b'd'
        || target[18] != b'a'
        || target[19] != b't'
        || target[20] != b'e'
        || target[21] != b'G'
        || target[22] != b'e'
        || target[23] != b'n'
        || target[24] != b'e'
        || target[25] != b'r'
        || target[26] != b'a'
        || target[27] != b'l'
        || target[28] != b'O'
        || target[29] != b'p'
        || target[30] != b't'
        || target[31] != b'i'
        || target[32] != b'o'
        || target[33] != b'n'
        || target[34] != b's'
    {
        return Ok(Decision::Continue);
    }
    if target.len() == 35 || target[35] == b'?' {
        return Ok(Decision::Refuse);
    }
    if target[35] == b'/' && (target.len() == 36 || target[36] == b'?') {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}
