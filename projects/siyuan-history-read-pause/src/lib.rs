// SPDX-License-Identifier: MIT
//! Temporary HTTP/1 restriction for SiYuan (CVE-2026-134249).

use eden_gateway_remediation::http1::Request;
use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{Decision, Edits, Failure, CONTINUE, NEED_MORE, REFUSE};

/// No retained state or body buffer.
pub const STATE_BYTES: u32 = 0;
/// Only wait, forward and refuse are possible.
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
/// Read the standard HTTP/1 head.
pub const REQUIRED_INPUTS: u64 = 0;

/// Require complete fields before deciding and leave accepted requests unchanged.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Err(Failure),
    };
    let mut end = 0;
    while end < target.len() && target[end] != b'?' {
        end += 1;
    }
    let mut path = &target[..end];
    if path.last() == Some(&b'/') {
        path = &path[..path.len() - 1];
    }
    // Match /history with bounded reads.
    if path.len() < 8
        || path[0] != b'/'
        || path[1] != b'h'
        || path[2] != b'i'
        || path[3] != b's'
        || path[4] != b't'
        || path[5] != b'o'
        || path[6] != b'r'
        || path[7] != b'y'
    {
        return Ok(Decision::Continue);
    }
    if path.len() > 8 && path[8] != b'/' {
        return Ok(Decision::Continue);
    }
    Ok(Decision::Refuse)
}
