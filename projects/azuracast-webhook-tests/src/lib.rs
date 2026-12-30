// SPDX-License-Identifier: MIT

use eden_gateway_remediation::http1::Request;
use eden_gateway_remediation::message::Availability;
use eden_gateway_remediation::module::{CONTINUE, Decision, Edits, Failure, NEED_MORE, REFUSE};

/// Each request is independent.
pub const STATE_BYTES: u32 = 0;
/// Wait for the request head, then forward or refuse without edits.
pub const DECISIONS: u64 = CONTINUE | REFUSE | NEED_MORE;
/// Only the HTTP/1 method and target are needed.
pub const REQUIRED_INPUTS: u64 = 0;

/// Pause AzuraCast station webhook tests.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let method = match request.method()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    let put = method.len() == 3
        && method[0] == b'P'
        && method[1] == b'U'
        && method[2] == b'T';
    if put && matches_test_0(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_test_0(target: &[u8]) -> bool {
    // Match /station/{station}/webhook/{hook}/test.
    let mut index = 0;
    if target.len() - index < 9
        || target[index] != b'/'
        || target[index + 1] != b's'
        || target[index + 2] != b't'
        || target[index + 3] != b'a'
        || target[index + 4] != b't'
        || target[index + 5] != b'i'
        || target[index + 6] != b'o'
        || target[index + 7] != b'n'
        || target[index + 8] != b'/'
    {
        return false;
    }
    index += 9;
    if index == target.len() || target[index] == b'/' || target[index] == b'?' {
        return false;
    }
    while index < target.len() && target[index] != b'/' && target[index] != b'?' {
        index += 1;
    }
    if target.len() - index < 9
        || target[index] != b'/'
        || target[index + 1] != b'w'
        || target[index + 2] != b'e'
        || target[index + 3] != b'b'
        || target[index + 4] != b'h'
        || target[index + 5] != b'o'
        || target[index + 6] != b'o'
        || target[index + 7] != b'k'
        || target[index + 8] != b'/'
    {
        return false;
    }
    index += 9;
    if index == target.len() || target[index] == b'/' || target[index] == b'?' {
        return false;
    }
    while index < target.len() && target[index] != b'/' && target[index] != b'?' {
        index += 1;
    }
    if target.len() - index < 5
        || target[index] != b'/'
        || target[index + 1] != b't'
        || target[index + 2] != b'e'
        || target[index + 3] != b's'
        || target[index + 4] != b't'
    {
        return false;
    }
    index += 5;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
