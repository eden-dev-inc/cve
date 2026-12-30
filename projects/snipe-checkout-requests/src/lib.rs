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

/// Pause request listing and bulk cancellation on multi-company listeners.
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
    let post = method.len() == 4
        && method[0] == b'P'
        && method[1] == b'O'
        && method[2] == b'S'
        && method[3] == b'T';
    if !get && !head && !post {
        return Ok(Decision::Continue);
    }
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if post {
        // Compare /requests/bulk-cancel once, up to its path boundary.
        if target.len() < 21
            || target[0] != b'/'
            || target[1] != b'r'
            || target[2] != b'e'
            || target[3] != b'q'
            || target[4] != b'u'
            || target[5] != b'e'
            || target[6] != b's'
            || target[7] != b't'
            || target[8] != b's'
            || target[9] != b'/'
            || target[10] != b'b'
            || target[11] != b'u'
            || target[12] != b'l'
            || target[13] != b'k'
            || target[14] != b'-'
            || target[15] != b'c'
            || target[16] != b'a'
            || target[17] != b'n'
            || target[18] != b'c'
            || target[19] != b'e'
            || target[20] != b'l'
        {
            return Ok(Decision::Continue);
        }
        if target.len() == 21 || target[21] == b'?' {
            return Ok(Decision::Refuse);
        }
        if target[21] == b'/' && (target.len() == 22 || target[22] == b'?') {
            return Ok(Decision::Refuse);
        }
        return Ok(Decision::Continue);
    }
    // Compare /api/v1/requests once, up to its path boundary.
    if target.len() < 16
        || target[0] != b'/'
        || target[1] != b'a'
        || target[2] != b'p'
        || target[3] != b'i'
        || target[4] != b'/'
        || target[5] != b'v'
        || target[6] != b'1'
        || target[7] != b'/'
        || target[8] != b'r'
        || target[9] != b'e'
        || target[10] != b'q'
        || target[11] != b'u'
        || target[12] != b'e'
        || target[13] != b's'
        || target[14] != b't'
        || target[15] != b's'
    {
        return Ok(Decision::Continue);
    }
    if target.len() == 16 || target[16] == b'?' {
        return Ok(Decision::Refuse);
    }
    if target[16] == b'/' && (target.len() == 17 || target[17] == b'?') {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}
