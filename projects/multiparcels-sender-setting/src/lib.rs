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

/// Restrict the MultiParcels sender location query field.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    // Compare /wp-admin/admin-post.php once, up to its path boundary.
    if target.len() < 24
        || target[0] != b'/'
        || target[1] != b'w'
        || target[2] != b'p'
        || target[3] != b'-'
        || target[4] != b'a'
        || target[5] != b'd'
        || target[6] != b'm'
        || target[7] != b'i'
        || target[8] != b'n'
        || target[9] != b'/'
        || target[10] != b'a'
        || target[11] != b'd'
        || target[12] != b'm'
        || target[13] != b'i'
        || target[14] != b'n'
        || target[15] != b'-'
        || target[16] != b'p'
        || target[17] != b'o'
        || target[18] != b's'
        || target[19] != b't'
        || target[20] != b'.'
        || target[21] != b'p'
        || target[22] != b'h'
        || target[23] != b'p'
    {
        return Ok(Decision::Continue);
    }
    let mut i = 24;
    if i < target.len() && target[i] == b'/' {
        i += 1;
    }
    if i == target.len() || target[i] != b'?' {
        return Ok(Decision::Continue);
    }
    i += 1;
    while i < target.len() {
        let start = i;
        while i < target.len() && target[i] != b'&' && target[i] != b'=' {
            i += 1;
        }
        if i - start == 19
            && target[start] == b's'
            && target[start + 1] == b'e'
            && target[start + 2] == b't'
            && target[start + 3] == b'_'
            && target[start + 4] == b's'
            && target[start + 5] == b'e'
            && target[start + 6] == b'n'
            && target[start + 7] == b'd'
            && target[start + 8] == b'e'
            && target[start + 9] == b'r'
            && target[start + 10] == b'_'
            && target[start + 11] == b'l'
            && target[start + 12] == b'o'
            && target[start + 13] == b'c'
            && target[start + 14] == b'a'
            && target[start + 15] == b't'
            && target[start + 16] == b'i'
            && target[start + 17] == b'o'
            && target[start + 18] == b'n'
        {
            return Ok(Decision::Refuse);
        }
        while i < target.len() && target[i] != b'&' {
            i += 1;
        }
        if i < target.len() {
            i += 1;
        }
    }
    Ok(Decision::Continue)
}
