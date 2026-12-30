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

/// Temporarily suspend Trigger.dev single sign-on.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    // Compare /auth/sso once, up to its path boundary.
    if target.len() < 9
        || target[0] != b'/'
        || target[1] != b'a'
        || target[2] != b'u'
        || target[3] != b't'
        || target[4] != b'h'
        || target[5] != b'/'
        || target[6] != b's'
        || target[7] != b's'
        || target[8] != b'o'
    {
        return Ok(Decision::Continue);
    }
    if target.len() == 9 || target[9] == b'?' {
        return Ok(Decision::Refuse);
    }
    if target[9] == b'/' && (target.len() == 10 || target[10] == b'?') {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}
