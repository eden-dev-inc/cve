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

/// Pause cti-transmute event fetch and search.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_fetch_misp_event_0(target) {
        return Ok(Decision::Refuse);
    }
    if matches_misp_search_events_1(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_fetch_misp_event_0(target: &[u8]) -> bool {
    // Match /fetch_misp_event.
    let mut index = 0;
    if target.len() - index < 17
        || target[index] != b'/'
        || target[index + 1] != b'f'
        || target[index + 2] != b'e'
        || target[index + 3] != b't'
        || target[index + 4] != b'c'
        || target[index + 5] != b'h'
        || target[index + 6] != b'_'
        || target[index + 7] != b'm'
        || target[index + 8] != b'i'
        || target[index + 9] != b's'
        || target[index + 10] != b'p'
        || target[index + 11] != b'_'
        || target[index + 12] != b'e'
        || target[index + 13] != b'v'
        || target[index + 14] != b'e'
        || target[index + 15] != b'n'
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

fn matches_misp_search_events_1(target: &[u8]) -> bool {
    // Match /misp_search_events.
    let mut index = 0;
    if target.len() - index < 19
        || target[index] != b'/'
        || target[index + 1] != b'm'
        || target[index + 2] != b'i'
        || target[index + 3] != b's'
        || target[index + 4] != b'p'
        || target[index + 5] != b'_'
        || target[index + 6] != b's'
        || target[index + 7] != b'e'
        || target[index + 8] != b'a'
        || target[index + 9] != b'r'
        || target[index + 10] != b'c'
        || target[index + 11] != b'h'
        || target[index + 12] != b'_'
        || target[index + 13] != b'e'
        || target[index + 14] != b'v'
        || target[index + 15] != b'e'
        || target[index + 16] != b'n'
        || target[index + 17] != b't'
        || target[index + 18] != b's'
    {
        return false;
    }
    index += 19;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
