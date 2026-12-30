// SPDX-License-Identifier: MIT
//! Temporary HTTP/1 restriction for Admidio (CVE-2026-134260).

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
    // Match /modules/profile/profile_new.php with bounded reads.
    if path.len() != 32
        || path[0] != b'/'
        || path[1] != b'm'
        || path[2] != b'o'
        || path[3] != b'd'
        || path[4] != b'u'
        || path[5] != b'l'
        || path[6] != b'e'
        || path[7] != b's'
        || path[8] != b'/'
        || path[9] != b'p'
        || path[10] != b'r'
        || path[11] != b'o'
        || path[12] != b'f'
        || path[13] != b'i'
        || path[14] != b'l'
        || path[15] != b'e'
        || path[16] != b'/'
        || path[17] != b'p'
        || path[18] != b'r'
        || path[19] != b'o'
        || path[20] != b'f'
        || path[21] != b'i'
        || path[22] != b'l'
        || path[23] != b'e'
        || path[24] != b'_'
        || path[25] != b'n'
        || path[26] != b'e'
        || path[27] != b'w'
        || path[28] != b'.'
        || path[29] != b'p'
        || path[30] != b'h'
        || path[31] != b'p'
    {
        return Ok(Decision::Continue);
    }
    Ok(Decision::Refuse)
}
