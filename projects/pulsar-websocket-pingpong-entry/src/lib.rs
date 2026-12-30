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

/// Pause Apache Pulsar WebSocket Proxy pingpong connection setup.
pub fn evaluate(request: &Request<'_>, _edits: &mut Edits<'_>) -> Result<Decision, Failure> {
    let target = match request.target()? {
        Availability::Ready(bytes) => bytes,
        Availability::NeedMore => return Ok(Decision::NeedMore),
        Availability::Unavailable => return Ok(Decision::Refuse),
    };
    if matches_pulsar_websocket_pingpong_entry(target) {
        return Ok(Decision::Refuse);
    }
    Ok(Decision::Continue)
}

fn matches_pulsar_websocket_pingpong_entry(target: &[u8]) -> bool {
    // Match /pingpong.
    let mut index = 0;
    if target.len() - index < 9
        || target[index] != b'/'
        || target[index + 1] != b'p'
        || target[index + 2] != b'i'
        || target[index + 3] != b'n'
        || target[index + 4] != b'g'
        || target[index + 5] != b'p'
        || target[index + 6] != b'o'
        || target[index + 7] != b'n'
        || target[index + 8] != b'g'
    {
        return false;
    }
    index += 9;
    if index == target.len() || target[index] == b'?' {
        return true;
    }
    target[index] == b'/' && (index + 1 == target.len() || target[index + 1] == b'?')
}
