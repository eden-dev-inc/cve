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

/// Pause Tenda A15 online device renaming.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_tenda_a15_online_device_name(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_tenda_a15_online_device_name(target: &[u8]) -> bool {
    // Match /goform/SetOnlineDevName.
    let mut index = 0;
    if target.len() - index < 24
        || target[index] != b'/'
        || target[index + 1] != b'g'
        || target[index + 2] != b'o'
        || target[index + 3] != b'f'
        || target[index + 4] != b'o'
        || target[index + 5] != b'r'
        || target[index + 6] != b'm'
        || target[index + 7] != b'/'
        || target[index + 8] != b'S'
        || target[index + 9] != b'e'
        || target[index + 10] != b't'
        || target[index + 11] != b'O'
        || target[index + 12] != b'n'
        || target[index + 13] != b'l'
        || target[index + 14] != b'i'
        || target[index + 15] != b'n'
        || target[index + 16] != b'e'
        || target[index + 17] != b'D'
        || target[index + 18] != b'e'
        || target[index + 19] != b'v'
        || target[index + 20] != b'N'
        || target[index + 21] != b'a'
        || target[index + 22] != b'm'
        || target[index + 23] != b'e'
    {
        return false;
    }
    index += 24;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
