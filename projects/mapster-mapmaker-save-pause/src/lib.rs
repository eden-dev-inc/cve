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

/// Pause Mapster mapmaker saving.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_save_mapmaker_0(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_save_mapmaker_0(target: &[u8]) -> bool {
    // Match /wp-json/mapster-wp-maps/save-mapmaker.
    let mut index = 0;
    if target.len() - index < 38
        || target[index] != b'/'
        || target[index + 1] != b'w'
        || target[index + 2] != b'p'
        || target[index + 3] != b'-'
        || target[index + 4] != b'j'
        || target[index + 5] != b's'
        || target[index + 6] != b'o'
        || target[index + 7] != b'n'
        || target[index + 8] != b'/'
        || target[index + 9] != b'm'
        || target[index + 10] != b'a'
        || target[index + 11] != b'p'
        || target[index + 12] != b's'
        || target[index + 13] != b't'
        || target[index + 14] != b'e'
        || target[index + 15] != b'r'
        || target[index + 16] != b'-'
        || target[index + 17] != b'w'
        || target[index + 18] != b'p'
        || target[index + 19] != b'-'
        || target[index + 20] != b'm'
        || target[index + 21] != b'a'
        || target[index + 22] != b'p'
        || target[index + 23] != b's'
        || target[index + 24] != b'/'
        || target[index + 25] != b's'
        || target[index + 26] != b'a'
        || target[index + 27] != b'v'
        || target[index + 28] != b'e'
        || target[index + 29] != b'-'
        || target[index + 30] != b'm'
        || target[index + 31] != b'a'
        || target[index + 32] != b'p'
        || target[index + 33] != b'm'
        || target[index + 34] != b'a'
        || target[index + 35] != b'k'
        || target[index + 36] != b'e'
        || target[index + 37] != b'r'
    {
        return false;
    }
    index += 38;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
