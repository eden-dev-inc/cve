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

/// Pause Blocks for ACF Fields value requests.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_acf_field_block_values(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_acf_field_block_values(target: &[u8]) -> bool {
    // Match /wp-json/acf-field-blocks/v1/values.
    let mut index = 0;
    if target.len() - index < 35
        || target[index] != b'/'
        || target[index + 1] != b'w'
        || target[index + 2] != b'p'
        || target[index + 3] != b'-'
        || target[index + 4] != b'j'
        || target[index + 5] != b's'
        || target[index + 6] != b'o'
        || target[index + 7] != b'n'
        || target[index + 8] != b'/'
        || target[index + 9] != b'a'
        || target[index + 10] != b'c'
        || target[index + 11] != b'f'
        || target[index + 12] != b'-'
        || target[index + 13] != b'f'
        || target[index + 14] != b'i'
        || target[index + 15] != b'e'
        || target[index + 16] != b'l'
        || target[index + 17] != b'd'
        || target[index + 18] != b'-'
        || target[index + 19] != b'b'
        || target[index + 20] != b'l'
        || target[index + 21] != b'o'
        || target[index + 22] != b'c'
        || target[index + 23] != b'k'
        || target[index + 24] != b's'
        || target[index + 25] != b'/'
        || target[index + 26] != b'v'
        || target[index + 27] != b'1'
        || target[index + 28] != b'/'
        || target[index + 29] != b'v'
        || target[index + 30] != b'a'
        || target[index + 31] != b'l'
        || target[index + 32] != b'u'
        || target[index + 33] != b'e'
        || target[index + 34] != b's'
    {
        return false;
    }
    index += 35;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
