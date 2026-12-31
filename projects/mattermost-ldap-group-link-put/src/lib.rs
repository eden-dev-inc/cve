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

/// Pause Mattermost LDAP group link updates.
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
    if put && matches_mattermost_ldap_group_link_put(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_mattermost_ldap_group_link_put(target: &[u8]) -> bool {
    // Match /api/v4/ldap/groups/{remote_id}/link.
    let mut index = 0;
    if target.len() - index < 20
        || target[index] != b'/'
        || target[index + 1] != b'a'
        || target[index + 2] != b'p'
        || target[index + 3] != b'i'
        || target[index + 4] != b'/'
        || target[index + 5] != b'v'
        || target[index + 6] != b'4'
        || target[index + 7] != b'/'
        || target[index + 8] != b'l'
        || target[index + 9] != b'd'
        || target[index + 10] != b'a'
        || target[index + 11] != b'p'
        || target[index + 12] != b'/'
        || target[index + 13] != b'g'
        || target[index + 14] != b'r'
        || target[index + 15] != b'o'
        || target[index + 16] != b'u'
        || target[index + 17] != b'p'
        || target[index + 18] != b's'
        || target[index + 19] != b'/'
    {
        return false;
    }
    index += 20;
    if index == target.len() || target[index] == b'/' || target[index] == b'?' {
        return false;
    }
    while index < target.len() && target[index] != b'/' && target[index] != b'?' {
        index += 1;
    }
    if target.len() - index < 5
        || target[index] != b'/'
        || target[index + 1] != b'l'
        || target[index + 2] != b'i'
        || target[index + 3] != b'n'
        || target[index + 4] != b'k'
    {
        return false;
    }
    index += 5;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
