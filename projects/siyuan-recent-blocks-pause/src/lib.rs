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

/// Pause SiYuan recent block lists.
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
    // Compare /api/block/getRecentUpdatedBlocks once, up to its path boundary.
    if target.len() < 33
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
        || target[14] != b'R'
        || target[15] != b'e'
        || target[16] != b'c'
        || target[17] != b'e'
        || target[18] != b'n'
        || target[19] != b't'
        || target[20] != b'U'
        || target[21] != b'p'
        || target[22] != b'd'
        || target[23] != b'a'
        || target[24] != b't'
        || target[25] != b'e'
        || target[26] != b'd'
        || target[27] != b'B'
        || target[28] != b'l'
        || target[29] != b'o'
        || target[30] != b'c'
        || target[31] != b'k'
        || target[32] != b's'
    {
        return Ok(Decision::Continue);
    }
    if target.len() == 33 || target[33] == b'?' {
        return Ok(Decision::Refuse);
    }
    if target[33] == b'/' && (target.len() == 34 || target[34] == b'?') {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}
