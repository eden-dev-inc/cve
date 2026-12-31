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

/// Pause Chengdu Flash Flood Disaster Monitoring and Warning System file handler access.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_chengdu_flood_file_handler(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_chengdu_flood_file_handler(target: &[u8]) -> bool {
    // Match /Service/FileHandler.ashx.
    let mut index = 0;
    if target.len() - index < 25
        || target[index] != b'/'
        || target[index + 1] != b'S'
        || target[index + 2] != b'e'
        || target[index + 3] != b'r'
        || target[index + 4] != b'v'
        || target[index + 5] != b'i'
        || target[index + 6] != b'c'
        || target[index + 7] != b'e'
        || target[index + 8] != b'/'
        || target[index + 9] != b'F'
        || target[index + 10] != b'i'
        || target[index + 11] != b'l'
        || target[index + 12] != b'e'
        || target[index + 13] != b'H'
        || target[index + 14] != b'a'
        || target[index + 15] != b'n'
        || target[index + 16] != b'd'
        || target[index + 17] != b'l'
        || target[index + 18] != b'e'
        || target[index + 19] != b'r'
        || target[index + 20] != b'.'
        || target[index + 21] != b'a'
        || target[index + 22] != b's'
        || target[index + 23] != b'h'
        || target[index + 24] != b'x'
    {
        return false;
    }
    index += 25;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
