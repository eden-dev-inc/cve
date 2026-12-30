// SPDX-License-Identifier: MIT
//! Temporary HTTP/1 restriction for Admidio (CVE-2026-134256).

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
    // Match /ckeditor_upload_handler.php with bounded reads.
    if path.len() != 28
        || path[0] != b'/'
        || path[1] != b'c'
        || path[2] != b'k'
        || path[3] != b'e'
        || path[4] != b'd'
        || path[5] != b'i'
        || path[6] != b't'
        || path[7] != b'o'
        || path[8] != b'r'
        || path[9] != b'_'
        || path[10] != b'u'
        || path[11] != b'p'
        || path[12] != b'l'
        || path[13] != b'o'
        || path[14] != b'a'
        || path[15] != b'd'
        || path[16] != b'_'
        || path[17] != b'h'
        || path[18] != b'a'
        || path[19] != b'n'
        || path[20] != b'd'
        || path[21] != b'l'
        || path[22] != b'e'
        || path[23] != b'r'
        || path[24] != b'.'
        || path[25] != b'p'
        || path[26] != b'h'
        || path[27] != b'p'
    {
        return Ok(Decision::Continue);
    }
    Ok(Decision::Refuse)
}
