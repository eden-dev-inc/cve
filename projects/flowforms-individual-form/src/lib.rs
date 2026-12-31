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

/// Pause FlowForms individual form access.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_flowforms_individual_form(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_flowforms_individual_form(target: &[u8]) -> bool {
    // Match /flowforms/v1/forms/{form}.
    let mut index = 0;
    if target.len() - index < 20
        || target[index] != b'/'
        || target[index + 1] != b'f'
        || target[index + 2] != b'l'
        || target[index + 3] != b'o'
        || target[index + 4] != b'w'
        || target[index + 5] != b'f'
        || target[index + 6] != b'o'
        || target[index + 7] != b'r'
        || target[index + 8] != b'm'
        || target[index + 9] != b's'
        || target[index + 10] != b'/'
        || target[index + 11] != b'v'
        || target[index + 12] != b'1'
        || target[index + 13] != b'/'
        || target[index + 14] != b'f'
        || target[index + 15] != b'o'
        || target[index + 16] != b'r'
        || target[index + 17] != b'm'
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
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
