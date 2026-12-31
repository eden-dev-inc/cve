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

/// Pause Fineract advanced search.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_advance_0(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_advance_0(target: &[u8]) -> bool {
    // Match /fineract-provider/api/v1/search/advance.
    let mut index = 0;
    if target.len() - index < 40
        || target[index] != b'/'
        || target[index + 1] != b'f'
        || target[index + 2] != b'i'
        || target[index + 3] != b'n'
        || target[index + 4] != b'e'
        || target[index + 5] != b'r'
        || target[index + 6] != b'a'
        || target[index + 7] != b'c'
        || target[index + 8] != b't'
        || target[index + 9] != b'-'
        || target[index + 10] != b'p'
        || target[index + 11] != b'r'
        || target[index + 12] != b'o'
        || target[index + 13] != b'v'
        || target[index + 14] != b'i'
        || target[index + 15] != b'd'
        || target[index + 16] != b'e'
        || target[index + 17] != b'r'
        || target[index + 18] != b'/'
        || target[index + 19] != b'a'
        || target[index + 20] != b'p'
        || target[index + 21] != b'i'
        || target[index + 22] != b'/'
        || target[index + 23] != b'v'
        || target[index + 24] != b'1'
        || target[index + 25] != b'/'
        || target[index + 26] != b's'
        || target[index + 27] != b'e'
        || target[index + 28] != b'a'
        || target[index + 29] != b'r'
        || target[index + 30] != b'c'
        || target[index + 31] != b'h'
        || target[index + 32] != b'/'
        || target[index + 33] != b'a'
        || target[index + 34] != b'd'
        || target[index + 35] != b'v'
        || target[index + 36] != b'a'
        || target[index + 37] != b'n'
        || target[index + 38] != b'c'
        || target[index + 39] != b'e'
    {
        return false;
    }
    index += 40;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
