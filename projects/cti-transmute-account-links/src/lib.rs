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

/// Pause cti-transmute account change links.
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
    if (get || head) && matches_follow_0(target) {
        return Ok(Decision::Refuse);
    }
    if (get || head) && matches_delete_notification_1(target) {
        return Ok(Decision::Refuse);
    }
    if (get || head) && matches_mark_notification_read_2(target) {
        return Ok(Decision::Refuse);
    }
    if (get || head) && matches_mark_all_read_3(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_follow_0(target: &[u8]) -> bool {
    // Match /account/follow.
    let mut index = 0;
    if target.len() - index < 15
        || target[index] != b'/'
        || target[index + 1] != b'a'
        || target[index + 2] != b'c'
        || target[index + 3] != b'c'
        || target[index + 4] != b'o'
        || target[index + 5] != b'u'
        || target[index + 6] != b'n'
        || target[index + 7] != b't'
        || target[index + 8] != b'/'
        || target[index + 9] != b'f'
        || target[index + 10] != b'o'
        || target[index + 11] != b'l'
        || target[index + 12] != b'l'
        || target[index + 13] != b'o'
        || target[index + 14] != b'w'
    {
        return false;
    }
    index += 15;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}

fn matches_delete_notification_1(target: &[u8]) -> bool {
    // Match /account/delete_notification.
    let mut index = 0;
    if target.len() - index < 28
        || target[index] != b'/'
        || target[index + 1] != b'a'
        || target[index + 2] != b'c'
        || target[index + 3] != b'c'
        || target[index + 4] != b'o'
        || target[index + 5] != b'u'
        || target[index + 6] != b'n'
        || target[index + 7] != b't'
        || target[index + 8] != b'/'
        || target[index + 9] != b'd'
        || target[index + 10] != b'e'
        || target[index + 11] != b'l'
        || target[index + 12] != b'e'
        || target[index + 13] != b't'
        || target[index + 14] != b'e'
        || target[index + 15] != b'_'
        || target[index + 16] != b'n'
        || target[index + 17] != b'o'
        || target[index + 18] != b't'
        || target[index + 19] != b'i'
        || target[index + 20] != b'f'
        || target[index + 21] != b'i'
        || target[index + 22] != b'c'
        || target[index + 23] != b'a'
        || target[index + 24] != b't'
        || target[index + 25] != b'i'
        || target[index + 26] != b'o'
        || target[index + 27] != b'n'
    {
        return false;
    }
    index += 28;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}

fn matches_mark_notification_read_2(target: &[u8]) -> bool {
    // Match /account/mark_notification_read.
    let mut index = 0;
    if target.len() - index < 31
        || target[index] != b'/'
        || target[index + 1] != b'a'
        || target[index + 2] != b'c'
        || target[index + 3] != b'c'
        || target[index + 4] != b'o'
        || target[index + 5] != b'u'
        || target[index + 6] != b'n'
        || target[index + 7] != b't'
        || target[index + 8] != b'/'
        || target[index + 9] != b'm'
        || target[index + 10] != b'a'
        || target[index + 11] != b'r'
        || target[index + 12] != b'k'
        || target[index + 13] != b'_'
        || target[index + 14] != b'n'
        || target[index + 15] != b'o'
        || target[index + 16] != b't'
        || target[index + 17] != b'i'
        || target[index + 18] != b'f'
        || target[index + 19] != b'i'
        || target[index + 20] != b'c'
        || target[index + 21] != b'a'
        || target[index + 22] != b't'
        || target[index + 23] != b'i'
        || target[index + 24] != b'o'
        || target[index + 25] != b'n'
        || target[index + 26] != b'_'
        || target[index + 27] != b'r'
        || target[index + 28] != b'e'
        || target[index + 29] != b'a'
        || target[index + 30] != b'd'
    {
        return false;
    }
    index += 31;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}

fn matches_mark_all_read_3(target: &[u8]) -> bool {
    // Match /account/mark_all_read.
    let mut index = 0;
    if target.len() - index < 22
        || target[index] != b'/'
        || target[index + 1] != b'a'
        || target[index + 2] != b'c'
        || target[index + 3] != b'c'
        || target[index + 4] != b'o'
        || target[index + 5] != b'u'
        || target[index + 6] != b'n'
        || target[index + 7] != b't'
        || target[index + 8] != b'/'
        || target[index + 9] != b'm'
        || target[index + 10] != b'a'
        || target[index + 11] != b'r'
        || target[index + 12] != b'k'
        || target[index + 13] != b'_'
        || target[index + 14] != b'a'
        || target[index + 15] != b'l'
        || target[index + 16] != b'l'
        || target[index + 17] != b'_'
        || target[index + 18] != b'r'
        || target[index + 19] != b'e'
        || target[index + 20] != b'a'
        || target[index + 21] != b'd'
    {
        return false;
    }
    index += 22;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
