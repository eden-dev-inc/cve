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

/// Pause Visualizer chart actions.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_visualizer_chart_actions(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_visualizer_chart_actions(target: &[u8]) -> bool {
    // Match /wp-json/visualizer/v1/action/{chart}/{kind}.
    let mut index = 0;
    if target.len() - index < 30
        || target[index] != b'/'
        || target[index + 1] != b'w'
        || target[index + 2] != b'p'
        || target[index + 3] != b'-'
        || target[index + 4] != b'j'
        || target[index + 5] != b's'
        || target[index + 6] != b'o'
        || target[index + 7] != b'n'
        || target[index + 8] != b'/'
        || target[index + 9] != b'v'
        || target[index + 10] != b'i'
        || target[index + 11] != b's'
        || target[index + 12] != b'u'
        || target[index + 13] != b'a'
        || target[index + 14] != b'l'
        || target[index + 15] != b'i'
        || target[index + 16] != b'z'
        || target[index + 17] != b'e'
        || target[index + 18] != b'r'
        || target[index + 19] != b'/'
        || target[index + 20] != b'v'
        || target[index + 21] != b'1'
        || target[index + 22] != b'/'
        || target[index + 23] != b'a'
        || target[index + 24] != b'c'
        || target[index + 25] != b't'
        || target[index + 26] != b'i'
        || target[index + 27] != b'o'
        || target[index + 28] != b'n'
        || target[index + 29] != b'/'
    {
        return false;
    }
    index += 30;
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
