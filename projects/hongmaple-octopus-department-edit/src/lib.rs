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

/// Pause hongmaple Octopus department edits.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_hongmaple_octopus_department_edit(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_hongmaple_octopus_department_edit(target: &[u8]) -> bool {
    // Match /system/dept/edit.
    let mut index = 0;
    if target.len() - index < 17
        || target[index] != b'/'
        || target[index + 1] != b's'
        || target[index + 2] != b'y'
        || target[index + 3] != b's'
        || target[index + 4] != b't'
        || target[index + 5] != b'e'
        || target[index + 6] != b'm'
        || target[index + 7] != b'/'
        || target[index + 8] != b'd'
        || target[index + 9] != b'e'
        || target[index + 10] != b'p'
        || target[index + 11] != b't'
        || target[index + 12] != b'/'
        || target[index + 13] != b'e'
        || target[index + 14] != b'd'
        || target[index + 15] != b'i'
        || target[index + 16] != b't'
    {
        return false;
    }
    index += 17;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
