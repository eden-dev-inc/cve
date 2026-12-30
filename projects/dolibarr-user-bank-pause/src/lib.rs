// SPDX-License-Identifier: MIT

use eden_gateway_remediation::http1::Request;
use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE};

/// Each request is independent.
pub const STATE_BYTES: u32 = 0;
/// Wait for the request head, then forward or refuse without edits.
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
/// Only the HTTP/1 target is needed.
pub const REQUIRED_INPUTS: u64 = 0;

/// Temporarily suspend Dolibarr user bank details.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    // Compare /user/bank.php once, up to its path boundary.
    if target.len() < 14
        || target[0] != b'/'
        || target[1] != b'u'
        || target[2] != b's'
        || target[3] != b'e'
        || target[4] != b'r'
        || target[5] != b'/'
        || target[6] != b'b'
        || target[7] != b'a'
        || target[8] != b'n'
        || target[9] != b'k'
        || target[10] != b'.'
        || target[11] != b'p'
        || target[12] != b'h'
        || target[13] != b'p'
    {
        return Ok(Decision::Continue);
    }
    if target.len() == 14 || target[14] == b'?' {
        return Ok(Decision::Refuse);
    }
    if target[14] == b'/' && (target.len() == 15 || target[15] == b'?') {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}
