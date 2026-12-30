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

/// Pause Flexense VX Search Enterprise command action creation.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_vx_search_enterprise_command_action(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_vx_search_enterprise_command_action(target: &[u8]) -> bool {
    // Match /add_command_action.
    let mut index = 0;
    if target.len() - index < 19
        || target[index] != b'/'
        || target[index + 1] != b'a'
        || target[index + 2] != b'd'
        || target[index + 3] != b'd'
        || target[index + 4] != b'_'
        || target[index + 5] != b'c'
        || target[index + 6] != b'o'
        || target[index + 7] != b'm'
        || target[index + 8] != b'm'
        || target[index + 9] != b'a'
        || target[index + 10] != b'n'
        || target[index + 11] != b'd'
        || target[index + 12] != b'_'
        || target[index + 13] != b'a'
        || target[index + 14] != b'c'
        || target[index + 15] != b't'
        || target[index + 16] != b'i'
        || target[index + 17] != b'o'
        || target[index + 18] != b'n'
    {
        return false;
    }
    index += 19;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
