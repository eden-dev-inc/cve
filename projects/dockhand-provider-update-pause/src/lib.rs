// SPDX-License-Identifier: MIT
//! Temporary HTTP/1 restriction for Dockhand (CVE-2026-134451).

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
    match request.method()? {
        Availability::Ready(method) if method != b"PUT" => return Ok(Decision::Continue),
        Availability::Ready(_) => {}
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Err(Failure),
    }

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
    // Match /api/auth/oidc/{provider} with bounded reads.
    if path.len() <= 15
        || path[0] != b'/'
        || path[1] != b'a'
        || path[2] != b'p'
        || path[3] != b'i'
        || path[4] != b'/'
        || path[5] != b'a'
        || path[6] != b'u'
        || path[7] != b't'
        || path[8] != b'h'
        || path[9] != b'/'
        || path[10] != b'o'
        || path[11] != b'i'
        || path[12] != b'd'
        || path[13] != b'c'
        || path[14] != b'/'
    {
        return Ok(Decision::Continue);
    }
    let mut offset = 15;
    while offset < path.len() && path[offset] != b'/' {
        offset += 1;
    }
    if offset == 15 {
        return Ok(Decision::Continue);
    }
    if offset != path.len() {
        return Ok(Decision::Continue);
    }
    Ok(Decision::Refuse)
}
