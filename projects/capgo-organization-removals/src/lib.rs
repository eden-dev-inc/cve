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

/// Pause Capgo organization and membership deletion.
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
    let delete = method.len() == 6
        && method[0] == b'D'
        && method[1] == b'E'
        && method[2] == b'L'
        && method[3] == b'E'
        && method[4] == b'T'
        && method[5] == b'E';
    if delete && matches_capgo_organization_removals(target) {
        return Ok(Decision::Refuse);
    }
    if delete && matches_capgo_organization_removals_2(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_capgo_organization_removals(target: &[u8]) -> bool {
    // Match /organization.
    let mut index = 0;
    if target.len() - index < 13
        || target[index] != b'/'
        || target[index + 1] != b'o'
        || target[index + 2] != b'r'
        || target[index + 3] != b'g'
        || target[index + 4] != b'a'
        || target[index + 5] != b'n'
        || target[index + 6] != b'i'
        || target[index + 7] != b'z'
        || target[index + 8] != b'a'
        || target[index + 9] != b't'
        || target[index + 10] != b'i'
        || target[index + 11] != b'o'
        || target[index + 12] != b'n'
    {
        return false;
    }
    index += 13;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}

fn matches_capgo_organization_removals_2(target: &[u8]) -> bool {
    // Match /organization/members.
    let mut index = 0;
    if target.len() - index < 21
        || target[index] != b'/'
        || target[index + 1] != b'o'
        || target[index + 2] != b'r'
        || target[index + 3] != b'g'
        || target[index + 4] != b'a'
        || target[index + 5] != b'n'
        || target[index + 6] != b'i'
        || target[index + 7] != b'z'
        || target[index + 8] != b'a'
        || target[index + 9] != b't'
        || target[index + 10] != b'i'
        || target[index + 11] != b'o'
        || target[index + 12] != b'n'
        || target[index + 13] != b'/'
        || target[index + 14] != b'm'
        || target[index + 15] != b'e'
        || target[index + 16] != b'm'
        || target[index + 17] != b'b'
        || target[index + 18] != b'e'
        || target[index + 19] != b'r'
        || target[index + 20] != b's'
    {
        return false;
    }
    index += 21;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
