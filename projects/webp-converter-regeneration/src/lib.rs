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

/// Pause Converter for Media for WordPress attachment regeneration.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_webp_converter_regeneration(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_webp_converter_regeneration(target: &[u8]) -> bool {
    // Match /webp-converter/v1/regenerate-attachment.
    let mut index = 0;
    if target.len() - index < 40
        || target[index] != b'/'
        || target[index + 1] != b'w'
        || target[index + 2] != b'e'
        || target[index + 3] != b'b'
        || target[index + 4] != b'p'
        || target[index + 5] != b'-'
        || target[index + 6] != b'c'
        || target[index + 7] != b'o'
        || target[index + 8] != b'n'
        || target[index + 9] != b'v'
        || target[index + 10] != b'e'
        || target[index + 11] != b'r'
        || target[index + 12] != b't'
        || target[index + 13] != b'e'
        || target[index + 14] != b'r'
        || target[index + 15] != b'/'
        || target[index + 16] != b'v'
        || target[index + 17] != b'1'
        || target[index + 18] != b'/'
        || target[index + 19] != b'r'
        || target[index + 20] != b'e'
        || target[index + 21] != b'g'
        || target[index + 22] != b'e'
        || target[index + 23] != b'n'
        || target[index + 24] != b'e'
        || target[index + 25] != b'r'
        || target[index + 26] != b'a'
        || target[index + 27] != b't'
        || target[index + 28] != b'e'
        || target[index + 29] != b'-'
        || target[index + 30] != b'a'
        || target[index + 31] != b't'
        || target[index + 32] != b't'
        || target[index + 33] != b'a'
        || target[index + 34] != b'c'
        || target[index + 35] != b'h'
        || target[index + 36] != b'm'
        || target[index + 37] != b'e'
        || target[index + 38] != b'n'
        || target[index + 39] != b't'
    {
        return false;
    }
    index += 40;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
