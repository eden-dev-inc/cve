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

/// Pause Dokan customer details.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_customers_0(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_customers_0(target: &[u8]) -> bool {
    // Match /wp-json/dokan/v1/customers/{customer}.
    let mut index = 0;
    if target.len() - index < 28
        || target[index] != b'/'
        || target[index + 1] != b'w'
        || target[index + 2] != b'p'
        || target[index + 3] != b'-'
        || target[index + 4] != b'j'
        || target[index + 5] != b's'
        || target[index + 6] != b'o'
        || target[index + 7] != b'n'
        || target[index + 8] != b'/'
        || target[index + 9] != b'd'
        || target[index + 10] != b'o'
        || target[index + 11] != b'k'
        || target[index + 12] != b'a'
        || target[index + 13] != b'n'
        || target[index + 14] != b'/'
        || target[index + 15] != b'v'
        || target[index + 16] != b'1'
        || target[index + 17] != b'/'
        || target[index + 18] != b'c'
        || target[index + 19] != b'u'
        || target[index + 20] != b's'
        || target[index + 21] != b't'
        || target[index + 22] != b'o'
        || target[index + 23] != b'm'
        || target[index + 24] != b'e'
        || target[index + 25] != b'r'
        || target[index + 26] != b's'
        || target[index + 27] != b'/'
    {
        return false;
    }
    index += 28;
    if index == target.len() || target[index] == b'/' || target[index] == b'?' {
        return false;
    }
    while index < target.len() && target[index] != b'/' && target[index] != b'?' {
        index += 1;
    }
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
