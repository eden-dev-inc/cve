// SPDX-License-Identifier: MIT
//! Temporary HTTP/1 restriction for AzuraCast (CVE-2026-134355).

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
    // Match /api/station/{station_id}/profile/edit with bounded reads.
    if path.len() <= 26
        || path[0] != b'/'
        || path[1] != b'a'
        || path[2] != b'p'
        || path[3] != b'i'
        || path[4] != b'/'
        || path[5] != b's'
        || path[6] != b't'
        || path[7] != b'a'
        || path[8] != b't'
        || path[9] != b'i'
        || path[10] != b'o'
        || path[11] != b'n'
        || path[12] != b'/'
    {
        return Ok(Decision::Continue);
    }
    let mut offset = 13;
    while offset < path.len() && path[offset] != b'/' {
        offset += 1;
    }
    if offset == 13 {
        return Ok(Decision::Continue);
    }
    let tail = &path[offset..];
    if tail.len() != 13
        || tail[0] != b'/'
        || tail[1] != b'p'
        || tail[2] != b'r'
        || tail[3] != b'o'
        || tail[4] != b'f'
        || tail[5] != b'i'
        || tail[6] != b'l'
        || tail[7] != b'e'
        || tail[8] != b'/'
        || tail[9] != b'e'
        || tail[10] != b'd'
        || tail[11] != b'i'
        || tail[12] != b't'
    {
        return Ok(Decision::Continue);
    }
    Ok(Decision::Refuse)
}
