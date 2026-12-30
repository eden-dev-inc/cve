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

/// Pause Tiandy Integrated Management Platform authority lookups.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_tiandy_platform_authority_read(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_tiandy_platform_authority_read(target: &[u8]) -> bool {
    // Match /rest/user/getAuthorityByUserId.
    let mut index = 0;
    if target.len() - index < 31
        || target[index] != b'/'
        || target[index + 1] != b'r'
        || target[index + 2] != b'e'
        || target[index + 3] != b's'
        || target[index + 4] != b't'
        || target[index + 5] != b'/'
        || target[index + 6] != b'u'
        || target[index + 7] != b's'
        || target[index + 8] != b'e'
        || target[index + 9] != b'r'
        || target[index + 10] != b'/'
        || target[index + 11] != b'g'
        || target[index + 12] != b'e'
        || target[index + 13] != b't'
        || target[index + 14] != b'A'
        || target[index + 15] != b'u'
        || target[index + 16] != b't'
        || target[index + 17] != b'h'
        || target[index + 18] != b'o'
        || target[index + 19] != b'r'
        || target[index + 20] != b'i'
        || target[index + 21] != b't'
        || target[index + 22] != b'y'
        || target[index + 23] != b'B'
        || target[index + 24] != b'y'
        || target[index + 25] != b'U'
        || target[index + 26] != b's'
        || target[index + 27] != b'e'
        || target[index + 28] != b'r'
        || target[index + 29] != b'I'
        || target[index + 30] != b'd'
    {
        return false;
    }
    index += 31;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
