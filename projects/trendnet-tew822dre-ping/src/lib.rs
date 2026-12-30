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

/// Pause TRENDnet TEW-822DRE ping tests.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let method = match request.method()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    let post = method.len() == 4
        && method[0] == b'P'
        && method[1] == b'O'
        && method[2] == b'S'
        && method[3] == b'T';
    if post && matches_trendnet_tew822dre_ping(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_trendnet_tew822dre_ping(target: &[u8]) -> bool {
    // Match /admin_ping.htm.
    let mut index = 0;
    if target.len() - index < 15
        || target[index] != b'/'
        || target[index + 1] != b'a'
        || target[index + 2] != b'd'
        || target[index + 3] != b'm'
        || target[index + 4] != b'i'
        || target[index + 5] != b'n'
        || target[index + 6] != b'_'
        || target[index + 7] != b'p'
        || target[index + 8] != b'i'
        || target[index + 9] != b'n'
        || target[index + 10] != b'g'
        || target[index + 11] != b'.'
        || target[index + 12] != b'h'
        || target[index + 13] != b't'
        || target[index + 14] != b'm'
    {
        return false;
    }
    index += 15;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
