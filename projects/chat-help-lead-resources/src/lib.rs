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

/// Pause Chat Help lead records.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_chat_help_lead_resources(target) {
        return Ok(Decision::Refuse);
    }
    if matches_chat_help_lead_resources_2(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_chat_help_lead_resources(target: &[u8]) -> bool {
    // Match /wp-json/chat-help/v1/leads.
    let mut index = 0;
    if target.len() - index < 27
        || target[index] != b'/'
        || target[index + 1] != b'w'
        || target[index + 2] != b'p'
        || target[index + 3] != b'-'
        || target[index + 4] != b'j'
        || target[index + 5] != b's'
        || target[index + 6] != b'o'
        || target[index + 7] != b'n'
        || target[index + 8] != b'/'
        || target[index + 9] != b'c'
        || target[index + 10] != b'h'
        || target[index + 11] != b'a'
        || target[index + 12] != b't'
        || target[index + 13] != b'-'
        || target[index + 14] != b'h'
        || target[index + 15] != b'e'
        || target[index + 16] != b'l'
        || target[index + 17] != b'p'
        || target[index + 18] != b'/'
        || target[index + 19] != b'v'
        || target[index + 20] != b'1'
        || target[index + 21] != b'/'
        || target[index + 22] != b'l'
        || target[index + 23] != b'e'
        || target[index + 24] != b'a'
        || target[index + 25] != b'd'
        || target[index + 26] != b's'
    {
        return false;
    }
    index += 27;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}

fn matches_chat_help_lead_resources_2(target: &[u8]) -> bool {
    // Match /wp-json/chat-help/v1/leads/{lead}.
    let mut index = 0;
    if target.len() - index < 28
        || target[index] != b'/'
        || target[index + 1] != b'w'
        || target[index + 2] != b'p'
        || target[index + 3] != b'-'
        || target[index + 4] != b'j'
        || target[index + 5] != b's'
        || target[index + 6] != b'o'
        || target[index + 7] != b'n'
        || target[index + 8] != b'/'
        || target[index + 9] != b'c'
        || target[index + 10] != b'h'
        || target[index + 11] != b'a'
        || target[index + 12] != b't'
        || target[index + 13] != b'-'
        || target[index + 14] != b'h'
        || target[index + 15] != b'e'
        || target[index + 16] != b'l'
        || target[index + 17] != b'p'
        || target[index + 18] != b'/'
        || target[index + 19] != b'v'
        || target[index + 20] != b'1'
        || target[index + 21] != b'/'
        || target[index + 22] != b'l'
        || target[index + 23] != b'e'
        || target[index + 24] != b'a'
        || target[index + 25] != b'd'
        || target[index + 26] != b's'
        || target[index + 27] != b'/'
    {
        return false;
    }
    index += 28;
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
