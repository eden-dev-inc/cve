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

/// Pause Fineract center and datatable reads.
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
    let get = method.len() == 3
        && method[0] == b'G'
        && method[1] == b'E'
        && method[2] == b'T';
    let head = method.len() == 4
        && method[0] == b'H'
        && method[1] == b'E'
        && method[2] == b'A'
        && method[3] == b'D';
    if (get || head) && matches_centers_0(target) {
        return Ok(Decision::Refuse);
    }
    if (get || head) && matches_datatables_1(target) {
        return Ok(Decision::Refuse);
    }
    if (get || head) && matches_datatables_2(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_centers_0(target: &[u8]) -> bool {
    // Match /api/v1/centers.
    let mut index = 0;
    if target.len() - index < 15
        || target[index] != b'/'
        || target[index + 1] != b'a'
        || target[index + 2] != b'p'
        || target[index + 3] != b'i'
        || target[index + 4] != b'/'
        || target[index + 5] != b'v'
        || target[index + 6] != b'1'
        || target[index + 7] != b'/'
        || target[index + 8] != b'c'
        || target[index + 9] != b'e'
        || target[index + 10] != b'n'
        || target[index + 11] != b't'
        || target[index + 12] != b'e'
        || target[index + 13] != b'r'
        || target[index + 14] != b's'
    {
        return false;
    }
    index += 15;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}

fn matches_datatables_1(target: &[u8]) -> bool {
    // Match /api/v1/datatables/{datatable}/{table}.
    let mut index = 0;
    if target.len() - index < 19
        || target[index] != b'/'
        || target[index + 1] != b'a'
        || target[index + 2] != b'p'
        || target[index + 3] != b'i'
        || target[index + 4] != b'/'
        || target[index + 5] != b'v'
        || target[index + 6] != b'1'
        || target[index + 7] != b'/'
        || target[index + 8] != b'd'
        || target[index + 9] != b'a'
        || target[index + 10] != b't'
        || target[index + 11] != b'a'
        || target[index + 12] != b't'
        || target[index + 13] != b'a'
        || target[index + 14] != b'b'
        || target[index + 15] != b'l'
        || target[index + 16] != b'e'
        || target[index + 17] != b's'
        || target[index + 18] != b'/'
    {
        return false;
    }
    index += 19;
    if index == target.len() || target[index] == b'/' || target[index] == b'?' {
        return false;
    }
    while index < target.len() && target[index] != b'/' && target[index] != b'?' {
        index += 1;
    }
    if target.len() - index < 1
        || target[index] != b'/'
    {
        return false;
    }
    index += 1;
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

fn matches_datatables_2(target: &[u8]) -> bool {
    // Match /api/v1/datatables/{datatable}/{table}/{row}.
    let mut index = 0;
    if target.len() - index < 19
        || target[index] != b'/'
        || target[index + 1] != b'a'
        || target[index + 2] != b'p'
        || target[index + 3] != b'i'
        || target[index + 4] != b'/'
        || target[index + 5] != b'v'
        || target[index + 6] != b'1'
        || target[index + 7] != b'/'
        || target[index + 8] != b'd'
        || target[index + 9] != b'a'
        || target[index + 10] != b't'
        || target[index + 11] != b'a'
        || target[index + 12] != b't'
        || target[index + 13] != b'a'
        || target[index + 14] != b'b'
        || target[index + 15] != b'l'
        || target[index + 16] != b'e'
        || target[index + 17] != b's'
        || target[index + 18] != b'/'
    {
        return false;
    }
    index += 19;
    if index == target.len() || target[index] == b'/' || target[index] == b'?' {
        return false;
    }
    while index < target.len() && target[index] != b'/' && target[index] != b'?' {
        index += 1;
    }
    if target.len() - index < 1
        || target[index] != b'/'
    {
        return false;
    }
    index += 1;
    if index == target.len() || target[index] == b'/' || target[index] == b'?' {
        return false;
    }
    while index < target.len() && target[index] != b'/' && target[index] != b'?' {
        index += 1;
    }
    if target.len() - index < 1
        || target[index] != b'/'
    {
        return false;
    }
    index += 1;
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
