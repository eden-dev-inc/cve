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

/// Pause Metabase database creation, edits and setup validation.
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
    let post = method.len() == 4
        && method[0] == b'P'
        && method[1] == b'O'
        && method[2] == b'S'
        && method[3] == b'T';
    let put = method.len() == 3
        && method[0] == b'P'
        && method[1] == b'U'
        && method[2] == b'T';
    if post && matches_metabase_database_configuration(target) {
        return Ok(Decision::Refuse);
    }
    if put && matches_metabase_database_configuration_2(target) {
        return Ok(Decision::Refuse);
    }
    if post && matches_metabase_database_configuration_3(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_metabase_database_configuration(target: &[u8]) -> bool {
    // Match /api/database.
    let mut index = 0;
    if target.len() - index < 13
        || target[index] != b'/'
        || target[index + 1] != b'a'
        || target[index + 2] != b'p'
        || target[index + 3] != b'i'
        || target[index + 4] != b'/'
        || target[index + 5] != b'd'
        || target[index + 6] != b'a'
        || target[index + 7] != b't'
        || target[index + 8] != b'a'
        || target[index + 9] != b'b'
        || target[index + 10] != b'a'
        || target[index + 11] != b's'
        || target[index + 12] != b'e'
    {
        return false;
    }
    index += 13;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}

fn matches_metabase_database_configuration_2(target: &[u8]) -> bool {
    // Match /api/database/{id}.
    let mut index = 0;
    if target.len() - index < 14
        || target[index] != b'/'
        || target[index + 1] != b'a'
        || target[index + 2] != b'p'
        || target[index + 3] != b'i'
        || target[index + 4] != b'/'
        || target[index + 5] != b'd'
        || target[index + 6] != b'a'
        || target[index + 7] != b't'
        || target[index + 8] != b'a'
        || target[index + 9] != b'b'
        || target[index + 10] != b'a'
        || target[index + 11] != b's'
        || target[index + 12] != b'e'
        || target[index + 13] != b'/'
    {
        return false;
    }
    index += 14;
    if index == target.len() || target[index] == b'/' || target[index] == b'?' {
        return false;
    }
    while index < target.len() && target[index] != b'/' && target[index] != b'?' {
        index += 1;
    }
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}

fn matches_metabase_database_configuration_3(target: &[u8]) -> bool {
    // Match /api/setup/validate.
    let mut index = 0;
    if target.len() - index < 19
        || target[index] != b'/'
        || target[index + 1] != b'a'
        || target[index + 2] != b'p'
        || target[index + 3] != b'i'
        || target[index + 4] != b'/'
        || target[index + 5] != b's'
        || target[index + 6] != b'e'
        || target[index + 7] != b't'
        || target[index + 8] != b'u'
        || target[index + 9] != b'p'
        || target[index + 10] != b'/'
        || target[index + 11] != b'v'
        || target[index + 12] != b'a'
        || target[index + 13] != b'l'
        || target[index + 14] != b'i'
        || target[index + 15] != b'd'
        || target[index + 16] != b'a'
        || target[index + 17] != b't'
        || target[index + 18] != b'e'
    {
        return false;
    }
    index += 19;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
