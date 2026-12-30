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

/// Pause Eclipse Che machine execution setup.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_init_0(target) {
        return Ok(Decision::Refuse);
    }
    if matches_config_1(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_init_0(target: &[u8]) -> bool {
    // Match /exec/init.
    let mut index = 0;
    if target.len() - index < 10
        || target[index] != b'/'
        || target[index + 1] != b'e'
        || target[index + 2] != b'x'
        || target[index + 3] != b'e'
        || target[index + 4] != b'c'
        || target[index + 5] != b'/'
        || target[index + 6] != b'i'
        || target[index + 7] != b'n'
        || target[index + 8] != b'i'
        || target[index + 9] != b't'
    {
        return false;
    }
    index += 10;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}

fn matches_config_1(target: &[u8]) -> bool {
    // Match /exec/config.
    let mut index = 0;
    if target.len() - index < 12
        || target[index] != b'/'
        || target[index + 1] != b'e'
        || target[index + 2] != b'x'
        || target[index + 3] != b'e'
        || target[index + 4] != b'c'
        || target[index + 5] != b'/'
        || target[index + 6] != b'c'
        || target[index + 7] != b'o'
        || target[index + 8] != b'n'
        || target[index + 9] != b'f'
        || target[index + 10] != b'i'
        || target[index + 11] != b'g'
    {
        return false;
    }
    index += 12;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
